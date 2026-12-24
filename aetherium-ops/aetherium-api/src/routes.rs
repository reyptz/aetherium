use std::fmt::Write as _;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{OriginalUri, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use tower::ServiceExt;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::SetResponseHeaderLayer;

use crate::auth::{
    self, AuthUser, Claims, ClientAddress, IdentitySource, authenticate_password, bearer_token,
};
use crate::error::ApiError;
use crate::extract::Json;
use crate::oidc;
use crate::proxy::{self, upstream_json};
use crate::shinra;
use crate::state::{AppState, UpstreamKind};

/// Durée maximale d'une requête, hors flux et création de conteneurs.
const REQUEST_LIMIT: Duration = Duration::from_secs(75);

const CSP: &str = "default-src 'self'; script-src 'self'; \
    style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; \
    font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; \
    frame-ancestors 'self'; base-uri 'none'; form-action 'self'; object-src 'none'";

/// La spécification du KEM affiche ses formules avec MathJax.
const KEM_SPEC: &str = "/kem-spec.html";
const KEM_SPEC_CSP: &str = "default-src 'self'; \
    script-src 'self' https://cdnjs.cloudflare.com/ajax/libs/mathjax/3.2.2/; \
    style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; \
    font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com/ajax/libs/mathjax/3.2.2/; \
    img-src 'self' data:; connect-src 'self'; \
    frame-ancestors 'self'; base-uri 'none'; form-action 'self'; object-src 'none'";

pub fn router(state: AppState) -> Router {
    let bounded = Router::new()
        .route("/auth/login", post(login))
        .route("/auth/me", get(me))
        .route("/auth/refresh", post(refresh))
        .route("/auth/oidc/config", get(oidc::config))
        .route("/auth/oidc/login", get(oidc::login))
        .route("/auth/oidc/callback", get(oidc::callback))
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/v1/overview", get(overview))
        .route("/v1/services", get(services))
        // `nest_service` plutôt qu'une route `{*path}` : un paramètre de chemin
        // externe serait transmis au routeur interne, dont les extracteurs
        // `Path` recevraient alors un argument de trop.
        .nest_service("/v1/socle", engine_service(state.clone(), socle))
        .route("/v1/sentry", any(proxy::sentry))
        .route("/v1/sentry/{*path}", any(proxy::sentry))
        .route("/v1/observability/prometheus", any(proxy::prometheus))
        .route(
            "/v1/observability/prometheus/{*path}",
            any(proxy::prometheus),
        )
        .route("/v1/observability/grafana", any(proxy::grafana))
        .route("/v1/observability/grafana/{*path}", any(proxy::grafana))
        .route("/v1/observability/alertmanager", any(proxy::alertmanager))
        .route(
            "/v1/observability/alertmanager/{*path}",
            any(proxy::alertmanager),
        )
        .layer(middleware::from_fn(time_limit));
    let api = bounded
        // Sans limite de durée : flux WebSocket, téléchargement d'images.
        .nest_service("/v1/shinra", engine_service(state.clone(), shinra))
        // Sans ce repli, une route inconnue renverrait la page de la console.
        .fallback(|| async { ApiError::not_found("route d'API inconnue") })
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ));

    let app = Router::new().nest("/api", api);
    let app = match state.config.web_dist.clone() {
        Some(dist) => {
            let index = dist.join("index.html");
            app.fallback_service(ServeDir::new(dist).fallback(ServeFile::new(index)))
        }
        None => app.fallback(|| async { ApiError::not_found("ressource") }),
    };

    app.layer(cors_layer(&state))
        .layer(middleware::from_fn(response_headers))
        .with_state(state)
}

/// Métriques Prometheus, sur une écoute séparée du point d'entrée public.
pub fn metrics_router(state: AppState) -> Router {
    Router::new()
        .route("/metrics", get(metrics))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(state)
}

async fn time_limit(request: Request, next: Next) -> Response {
    tokio::time::timeout(REQUEST_LIMIT, next.run(request))
        .await
        .unwrap_or_else(|_| {
            ApiError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "la requête a pris trop de temps",
            )
            .into_response()
        })
}

/// En-têtes de sécurité, et cache des fichiers de la console : les noms sous
/// `/assets/` changent avec leur contenu, les pages sont toujours revalidées.
async fn response_headers(request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let csp = if path == KEM_SPEC { KEM_SPEC_CSP } else { CSP };
    let hashed_asset = path.starts_with("/assets/");
    let mut response = next.run(request).await;
    let is_page = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|kind| kind.as_bytes().starts_with(b"text/html"));
    let cache = if hashed_asset && !is_page && response.status().is_success() {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CONTENT_SECURITY_POLICY, csp),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        // La console affiche sa propre page `/kem-spec.html` dans un cadre.
        (header::X_FRAME_OPTIONS, "SAMEORIGIN"),
        (header::REFERRER_POLICY, "no-referrer"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static(cache));
    response
}

fn cors_layer(state: &AppState) -> CorsLayer {
    let origins = &state.config.cors_origins;
    if origins.iter().any(|origin| origin.trim() == "*") {
        return CorsLayer::permissive();
    }
    let origins = origins
        .iter()
        .filter_map(|origin| origin.parse::<HeaderValue>().ok());
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ])
        // `*` ne couvre pas `Authorization` : il faut le nommer.
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE, header::ACCEPT])
        .expose_headers([header::CONTENT_DISPOSITION, header::RETRY_AFTER])
}

// ---------- Moteurs embarqués ----------

/// Service qui confie la requête à un moteur embarqué (socle, shinra).
fn engine_service<F, Fut>(
    state: AppState,
    handler: F,
) -> impl tower::Service<
    Request,
    Response = Response,
    Error = std::convert::Infallible,
    Future = impl Future<Output = Result<Response, std::convert::Infallible>> + Send,
> + Clone
+ Send
+ 'static
where
    F: Fn(AppState, Request) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    tower::service_fn(move |request: Request| {
        let handler = handler(state.clone(), request);
        async move { Ok(handler.await) }
    })
}

/// Requête confiée au routeur d'un moteur ; `nest_service` a déjà retiré le
/// préfixe externe de son chemin.
async fn dispatch(router: &Router<()>, request: Request) -> Response {
    match router.clone().oneshot(request).await {
        Ok(response) => response,
        Err(never) => match never {},
    }
}

/// Moteur configuré, mais pas (encore) démarré : le motif est dans les
/// journaux, et un nouvel essai est en cours.
fn not_started(engine: &str) -> ApiError {
    ApiError::service_unavailable(format!(
        "le moteur {engine} n'a pas démarré (voir les journaux de l'API), nouvel essai en cours"
    ))
}

/// Socle : moteur embarqué si `socle.yaml` est chargé, sinon relais vers
/// `SOCLE_URL`. Dans les deux cas l'appelant est authentifié (JWT de la
/// passerelle ; jetons `socle_pat_` pour le moteur embarqué).
async fn socle(state: AppState, mut request: Request) -> Response {
    if let Some(runtime) = state.socle() {
        return dispatch(&runtime.api, request).await;
    }
    let caller = match auth::socle_relay_caller(&state.config, request.headers()) {
        Ok(caller) => caller,
        Err(error) => return error.into_response(),
    };
    if state.config.socle.is_some() {
        return not_started("socle").into_response();
    }
    // `nest_service` a retiré le préfixe : le relais attend le chemin complet.
    if let Some(OriginalUri(uri)) = request.extensions().get::<OriginalUri>().cloned() {
        *request.uri_mut() = uri;
    }
    proxy::socle(State(state), caller, request).await
}

/// Shinra : seule la sonde de santé est publique ; tout le reste (données,
/// flux, écritures) passe par [`shinra::authorize`].
async fn shinra(state: AppState, mut request: Request) -> Response {
    let (method, path) = (request.method(), request.uri().path());
    let probe = path == "/health" && matches!(*method, Method::GET | Method::HEAD);
    if !probe {
        let allowed = auth::shinra_caller(&state.config, request.headers()).and_then(|caller| {
            shinra::authorize(&state.config.write_roles, &caller, method, path)?;
            Ok(caller)
        });
        match allowed {
            Ok(caller) => request.extensions_mut().insert(caller),
            Err(error) => return error.into_response(),
        };
    }
    match state.shinra() {
        Some(runtime) => dispatch(&runtime.api, request).await,
        None if state.config.mongodb_url.is_some() => not_started("shinra").into_response(),
        None => ApiError::not_configured("Shinra demande AETHERIUM_MONGODB_URL").into_response(),
    }
}

// ---------- Sessions ----------

#[derive(Debug, Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

async fn login(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    Json(body): Json<LoginRequest>,
) -> Result<axum::Json<Value>, ApiError> {
    let LoginRequest { username, password } = body;
    // Au-delà, ce n'est ni un nom ni un mot de passe plausible.
    if username.len() > 256 || password.len() > 1024 {
        return Err(ApiError::bad_request("identifiants trop longs"));
    }
    let origin = address.map_or_else(|| "inconnue".to_string(), |address| address.to_string());
    if let Err(wait) = state
        .login_guard
        .attempt(&username, address, Instant::now())
    {
        let seconds = wait.as_secs().max(1);
        tracing::warn!(utilisateur = ?username, adresse = %origin, "connexion bloquée après trop d'échecs");
        return Err(ApiError::too_many_requests(
            format!("trop d'échecs de connexion, réessayez dans {seconds} s"),
            seconds,
        ));
    }
    let slot = state.login_guard.slot().await;
    let account = authenticate_password(&state.config, username.clone(), password).await;
    drop(slot);
    let Some(account) = account else {
        tracing::warn!(utilisateur = ?username, adresse = %origin, "identifiants refusés");
        return Err(ApiError::unauthorized("identifiants invalides"));
    };
    state.login_guard.success(&username, address);
    let user = AuthUser {
        name: account.username.clone(),
        username: account.username,
        roles: account.roles,
    };
    let (token, expires_in) = auth::issue_token(&state.config, &user, IdentitySource::Local)?;
    Ok(session_body(&user, &token, expires_in))
}

async fn me(user: AuthUser) -> axum::Json<Value> {
    axum::Json(json!({
        "username": user.username,
        "name": user.name,
        "roles": user.roles,
    }))
}

async fn refresh(
    State(state): State<AppState>,
    claims: Claims,
) -> Result<axum::Json<Value>, ApiError> {
    let (user, token, expires_in) = auth::renew_token(&state.config, claims)?;
    Ok(session_body(&user, &token, expires_in))
}

fn session_body(user: &AuthUser, token: &str, expires_in: u64) -> axum::Json<Value> {
    axum::Json(json!({
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": expires_in,
        "user": {
            "username": user.username,
            "roles": user.roles,
        }
    }))
}

// ---------- État ----------

fn socle_available(state: &AppState) -> bool {
    state.socle().is_some() || state.config.socle_remote.is_some()
}

async fn health(State(state): State<AppState>) -> axum::Json<Value> {
    let mongodb = state.mongodb_up().await;
    let degraded = mongodb == Some(false) || !state.missing_engines().is_empty();
    axum::Json(json!({
        "status": if degraded { "degraded" } else { "ok" },
        "service": "aetherium-api",
        "version": env!("CARGO_PKG_VERSION"),
        "upstreams": {
            "socle": socle_available(&state),
            "mongodb": mongodb.unwrap_or(false),
            "shinra": state.shinra().is_some(),
            "sentry": state.config.sentry.is_some(),
            "prometheus": state.config.prometheus.is_some(),
            "grafana": state.config.grafana.is_some(),
            "alertmanager": state.config.alertmanager.is_some(),
        }
    }))
}

/// Prête à recevoir du trafic : moteurs configurés démarrés, MongoDB joint.
async fn ready(State(state): State<AppState>) -> Response {
    let mut missing = state.missing_engines();
    if state.mongodb_up().await == Some(false) {
        missing.push("mongodb");
    }
    let code = if missing.is_empty() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let body = json!({ "ready": missing.is_empty(), "missing": missing });
    (code, axum::Json(body)).into_response()
}

async fn metrics(State(state): State<AppState>) -> Result<Response, ApiError> {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# HELP aetherium_build_info Version de la passerelle.\n\
         # TYPE aetherium_build_info gauge\n\
         aetherium_build_info{{version=\"{}\"}} 1\n\
         # HELP aetherium_engine_up 1 si le moteur embarqué configuré est démarré.\n\
         # TYPE aetherium_engine_up gauge",
        env!("CARGO_PKG_VERSION")
    );
    for (engine, configured, started) in [
        (
            "socle",
            state.config.socle.is_some(),
            state.socle().is_some(),
        ),
        (
            "shinra",
            state.config.mongodb_url.is_some(),
            state.shinra().is_some(),
        ),
    ] {
        if configured {
            let up = u8::from(started);
            let _ = writeln!(out, "aetherium_engine_up{{engine=\"{engine}\"}} {up}");
        }
    }
    if let Some(shinra) = state.shinra() {
        out.push_str(&shinra.engine.render_metrics().await?);
    }
    if let Some(socle) = state.socle() {
        let rendered = socle::api::render_metrics(&socle.engine)
            .await
            .map_err(anyhow::Error::from)?;
        out.push_str(&rendered);
    }
    let kind = [(header::CONTENT_TYPE, socle::api::METRICS_CONTENT_TYPE)];
    Ok((kind, out).into_response())
}

async fn overview(
    State(state): State<AppState>,
    _user: AuthUser,
    headers: HeaderMap,
) -> axum::Json<Value> {
    let socle_overview = match state.socle() {
        Some(runtime) => internal_get(&runtime.api, "/overview", &headers).await,
        None if state.config.socle.is_some() => Err(not_started("socle").message),
        None => upstream_json(&state, UpstreamKind::Socle, "overview").await,
    };
    axum::Json(json!({
        "generated_at": Utc::now().to_rfc3339(),
        "socle": wrap(socle_overview),
        "database": {
            "engine": "mongodb",
            "configured": state.config.mongodb_url.is_some(),
        },
    }))
}

async fn services(State(state): State<AppState>, _user: AuthUser) -> axum::Json<Value> {
    let entry = |configured: bool, entrypoint: &str| json!({ "configured": configured, "entrypoint": entrypoint });
    let config = &state.config;
    axum::Json(json!({
        "services": {
            "socle": entry(socle_available(&state), "/api/v1/socle"),
            "shinra": entry(state.shinra().is_some(), "/api/v1/shinra"),
            "sentry": entry(config.sentry.is_some(), "/api/v1/sentry"),
            "prometheus": entry(
                config.prometheus.is_some(),
                "/api/v1/observability/prometheus",
            ),
            "grafana": entry(config.grafana.is_some(), "/api/v1/observability/grafana"),
            "alertmanager": entry(
                config.alertmanager.is_some(),
                "/api/v1/observability/alertmanager",
            ),
        }
    }))
}

/// Appel interne à un moteur embarqué : rejoue la requête entrante (avec son
/// jeton Bearer) vers `path` et renvoie le corps JSON.
async fn internal_get(
    router: &Router<()>,
    path: &str,
    headers: &HeaderMap,
) -> Result<Value, String> {
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(header::ACCEPT, "application/json");
    if let Ok(token) = bearer_token(headers) {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let request = builder
        .body(Body::empty())
        .map_err(|e| format!("requête interne invalide : {e}"))?;
    let response = dispatch(router, request).await;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .map_err(|e| format!("lecture réponse socle : {e}"))?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| format!("réponse socle non JSON (HTTP {status})"))?;
    if !status.is_success() {
        return Err(value
            .pointer("/error/message")
            .and_then(Value::as_str)
            .unwrap_or("erreur socle")
            .to_string());
    }
    Ok(value)
}

fn wrap(result: Result<Value, String>) -> Value {
    match result {
        Ok(data) => json!({ "ok": true, "data": data }),
        Err(error) => json!({ "ok": false, "error": error }),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::config::{Config, UserConfig};

    const AGENT_TOKEN: &str = "8d1f6b0c9e27a4538d1f6b0c9e27a453";

    /// MongoDB de test (`AETHERIUM_TEST_MONGODB_URL`), une base par test.
    fn test_mongodb_url() -> String {
        let base = std::env::var("AETHERIUM_TEST_MONGODB_URL")
            .ok()
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| "mongodb://127.0.0.1:27017/?directConnection=true".into());
        let db = format!("api_test_{}", uuid::Uuid::new_v4().simple());
        match base.split_once("/?") {
            Some((host, query)) => format!("{host}/{db}?{query}"),
            None => format!("{}/{db}", base.trim_end_matches('/')),
        }
    }

    /// Passerelle de test, avec Shinra sur une base neuve si demandé. Aucun
    /// conteneur n'est créé.
    async fn app(with_mongodb: bool) -> TestApp {
        let mut config = Config::for_tests();
        config.shinra.auto_provision = false;
        config.shinra.agent_token = Some(AGENT_TOKEN.to_string());
        config.users = vec![UserConfig {
            username: "alice".to_string(),
            password_hash: bcrypt::hash("correct horse", 4).unwrap(),
            roles: vec!["admin".to_string()],
        }];
        if with_mongodb {
            config.mongodb_url = Some(test_mongodb_url());
        }
        let state = AppState::new(config).unwrap();
        state.start_engines().await;
        TestApp {
            router: router(state.clone()),
            state,
        }
    }

    struct TestApp {
        router: Router,
        state: AppState,
    }

    struct Reply {
        status: StatusCode,
        headers: HeaderMap,
        body: Value,
    }

    impl TestApp {
        fn token(&self, role: &str) -> String {
            let user = AuthUser {
                username: format!("{role}-test"),
                name: role.to_string(),
                roles: vec![role.to_string()],
            };
            auth::issue_token(&self.state.config, &user, IdentitySource::Oidc)
                .unwrap()
                .0
        }

        async fn call(&self, method: Method, path: &str, token: &str, body: &str) -> Reply {
            let mut request = Request::builder().method(method).uri(path);
            if !token.is_empty() {
                request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            if !body.is_empty() {
                request = request.header(header::CONTENT_TYPE, "application/json");
            }
            let request = request.body(Body::from(body.to_string())).unwrap();
            let response = self.router.clone().oneshot(request).await.unwrap();
            let (parts, body) = response.into_parts();
            let bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap();
            Reply {
                status: parts.status,
                headers: parts.headers,
                body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            }
        }

        async fn get(&self, path: &str, token: &str) -> Reply {
            self.call(Method::GET, path, token, "").await
        }

        async fn login(&self, username: &str, password: &str) -> Reply {
            let body = json!({ "username": username, "password": password }).to_string();
            self.call(Method::POST, "/api/auth/login", "", &body).await
        }
    }

    #[tokio::test]
    async fn unknown_api_routes_answer_in_json() {
        let app = app(false).await;
        let reply = app
            .get("/api/v1/coolify/applications", &app.token("admin"))
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND);
        assert_eq!(reply.body["error"]["message"], "route d'API inconnue");
        assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(reply.headers[header::X_FRAME_OPTIONS], "SAMEORIGIN");
        // Les métriques ne sont pas servies par le point d'entrée public.
        assert_eq!(app.get("/metrics", "").await.status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn refusals_follow_the_error_format() {
        let app = app(false).await;
        let login = |body: &'static str| app.call(Method::POST, "/api/auth/login", "", body);
        for body in ["{", r#"{"username":"alice"}"#] {
            let reply = login(body).await;
            assert!(reply.status.is_client_error(), "{body}");
            assert!(reply.body["error"]["message"].is_string(), "{body}");
        }
    }

    #[tokio::test]
    async fn repeated_failures_lock_the_login() {
        let app = app(false).await;
        for _ in 0..5 {
            let reply = app.login("alice", "faux").await;
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        }
        // Même le bon mot de passe doit attendre.
        let reply = app.login("alice", "correct horse").await;
        assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(reply.body["error"]["code"], "too_many_requests");
        let wait: u64 = reply.headers[header::RETRY_AFTER]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=60).contains(&wait), "{wait}");
        // Un autre compte n'est pas concerné.
        let reply = app.login("bob", "faux").await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_session_opens_and_renews() {
        let app = app(false).await;
        let reply = app.login("alice", "correct horse").await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        let token = reply.body["access_token"].as_str().unwrap().to_string();
        let me = app.get("/api/auth/me", &token).await;
        assert_eq!(me.body["username"], "alice");
        let renewed = app
            .call(Method::POST, "/api/auth/refresh", &token, "{}")
            .await;
        assert_eq!(renewed.status, StatusCode::OK, "{}", renewed.body);
        assert_eq!(renewed.body["user"]["roles"], json!(["admin"]));
    }

    #[tokio::test]
    async fn health_tells_when_mongodb_is_unreachable() {
        let nothing_configured = app(false).await;
        let reply = nothing_configured.get("/api/health", "").await;
        assert_eq!(reply.body["status"], "ok");
        assert_eq!(reply.body["upstreams"]["mongodb"], false);
        assert_eq!(
            nothing_configured.get("/api/ready", "").await.status,
            StatusCode::OK
        );

        let mut config = Config::for_tests();
        // Port fermé : le moteur ne démarre pas, la passerelle répond.
        config.mongodb_url =
            Some("mongodb://127.0.0.1:9/x?serverSelectionTimeoutMS=200".to_string());
        let state = AppState::new(config).unwrap();
        state.start_engines().await;
        let down = TestApp {
            router: router(state.clone()),
            state,
        };
        let reply = down.get("/api/health", "").await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.body["status"], "degraded");
        let reply = down.get("/api/ready", "").await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(reply.body["missing"], json!(["shinra", "mongodb"]));
        let reply = down
            .get("/api/v1/shinra/honeypots", &down.token("admin"))
            .await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn shinra_persists_to_mongodb() {
        let app = app(true).await;
        let token = app.token("admin");
        let event = r#"{"pid":42,"uid":0,"comm":"sh","syscall":"execve","target":"/bin/sh"}"#;
        let reply = app
            .call(Method::POST, "/api/v1/shinra/events", &token, event)
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        let reply = app.get("/api/v1/shinra/events/1", &token).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        assert_eq!(reply.body["comm"], "sh");
        assert_eq!(reply.body["id"], 1);
        assert_eq!(reply.body["event_type"], "detection");
    }

    #[tokio::test]
    async fn embedded_engine_routes_receive_a_single_path_parameter() {
        let app = app(true).await;
        let token = app.token("viewer");
        // Avant correctif : « Wrong number of path arguments for `Path` ».
        let reply = app.get("/api/v1/shinra/honeypots/999", &token).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{}", reply.body);
        assert_eq!(reply.body["error"]["message"], "honeypot introuvable");
        let reply = app.get("/api/v1/shinra/honeypots/abc", &token).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert!(reply.body["error"]["message"].is_string());
        let reply = app.get("/api/v1/shinra/honeypots", &token).await;
        assert_eq!(reply.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn only_the_shinra_probe_is_public() {
        let app = app(true).await;
        let probe = app.get("/api/v1/shinra/health", "").await;
        assert_eq!(probe.status, StatusCode::OK);
        assert!(probe.body.get("active_honeypots").is_none());
        // Avant correctif, tout chemin finissant par « /health » était ouvert.
        for (method, path) in [
            (Method::DELETE, "/rag/artifacts/health"),
            (Method::GET, "/containers/x/health"),
            (Method::POST, "/health"),
            (Method::GET, "/health/"),
            (Method::GET, "/honeypots"),
            (Method::GET, "/ws"),
        ] {
            let path = format!("/api/v1/shinra{path}");
            let reply = app.call(method.clone(), &path, "", "").await;
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{method} {path}");
        }
    }

    #[tokio::test]
    async fn a_viewer_cannot_change_shinra() {
        let app = app(true).await;
        let (viewer, admin) = (app.token("viewer"), app.token("admin"));
        for (method, path, body) in [
            (
                Method::POST,
                "/honeypots",
                r#"{"type":"ssh","endpoint":"127.0.0.1:2222"}"#,
            ),
            (Method::DELETE, "/honeypots/1", ""),
            (Method::DELETE, "/rag/artifacts", ""),
            (Method::POST, "/containers/cleanup", ""),
        ] {
            let path = format!("/api/v1/shinra{path}");
            let reply = app.call(method.clone(), &path, &viewer, body).await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method} {path}");
        }
        let query = r#"{"query":"wget"}"#;
        let reply = app
            .call(Method::POST, "/api/v1/shinra/rag/query", &viewer, query)
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        let reply = app
            .call(Method::DELETE, "/api/v1/shinra/rag/artifacts", &admin, "")
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    }

    #[tokio::test]
    async fn the_agent_token_only_opens_ingestion() {
        let app = app(true).await;
        let batch = json!({ "events": [
            {"pid": 7, "uid": 1000, "comm": "curl", "syscall": "connect",
             "target": "198.51.100.7:80", "syscall_type": 2},
            {"pid": 7, "uid": 1000, "comm": "curl", "syscall": "openat",
             "target": "/honeypot/smb/x", "event_type": "alert"},
        ]});
        let events = "/api/v1/shinra/events";
        let reply = app
            .call(
                Method::POST,
                &format!("{events}/batch"),
                AGENT_TOKEN,
                &batch.to_string(),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        assert_eq!(reply.body["ids"], json!([1, 2]));
        assert_eq!(
            app.get(events, AGENT_TOKEN).await.status,
            StatusCode::FORBIDDEN
        );
        // Hors de Shinra, ce jeton ne vaut rien.
        assert_eq!(
            app.get("/api/auth/me", AGENT_TOKEN).await.status,
            StatusCode::UNAUTHORIZED
        );
        let alerts = app
            .get(&format!("{events}?event_type=alert"), &app.token("viewer"))
            .await;
        assert_eq!(alerts.body.as_array().unwrap().len(), 1);
        assert_eq!(alerts.body[0]["target"], "/honeypot/smb/x");
    }

    #[tokio::test]
    async fn metrics_list_engines_and_shinra_counters() {
        let app = app(true).await;
        let response = metrics_router(app.state.clone())
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(text.contains("aetherium_engine_up{engine=\"shinra\"} 1"));
        assert!(text.contains("shinra_honeypots_active 0"), "{text}");
    }
}
