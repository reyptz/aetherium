use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::SetResponseHeaderLayer;

use crate::auth::{
    AuthUser, authenticate_password, bearer_token, issue_token, issue_token_for_user, verify_token,
};
use crate::coolify;
use crate::error::ApiError;
use crate::oidc;
use crate::proxy::{self, upstream_json};
use crate::shinra;
use crate::state::{AppState, UpstreamKind};

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

pub fn router(state: AppState) -> Router {
    let api = Router::new()
        .route("/auth/login", post(login))
        .route("/auth/me", get(me))
        .route("/auth/refresh", post(refresh))
        .route("/auth/oidc/config", get(oidc::config))
        .route("/auth/oidc/login", get(oidc::login))
        .route("/auth/oidc/callback", get(oidc::callback))
        .route("/health", get(health))
        .route("/v1/overview", get(overview))
        .route("/v1/services", get(services))
        .route("/v1/coolify/health", get(coolify::health))
        .route(
            "/v1/coolify/projects",
            get(coolify::projects).post(coolify::create_project),
        )
        .route(
            "/v1/coolify/projects/{uuid}",
            get(coolify::project_by_uuid)
                .patch(coolify::patch_project)
                .delete(coolify::delete_project),
        )
        .route(
            "/v1/coolify/servers",
            get(coolify::servers).post(coolify::create_server),
        )
        .route(
            "/v1/coolify/servers/{uuid}",
            get(coolify::server_by_uuid)
                .patch(coolify::patch_server)
                .delete(coolify::delete_server),
        )
        .route("/v1/coolify/applications", get(coolify::applications))
        .route(
            "/v1/coolify/applications/{uuid}",
            get(coolify::application_by_uuid),
        )
        .route("/v1/coolify/deployments", get(coolify::deployments))
        .route(
            "/v1/coolify/deployments/{uuid}",
            get(coolify::deployment_by_uuid),
        )
        .route(
            "/v1/coolify/deployments/{uuid}/cancel",
            post(coolify::cancel_deployment),
        )
        .route("/v1/coolify", any(proxy::coolify))
        .route("/v1/coolify/{*path}", any(proxy::coolify))
        .route("/v1/socle", any(socle))
        .route("/v1/socle/{*path}", any(socle))
        .route("/v1/shinra", any(shinra))
        .route("/v1/shinra/{*path}", any(shinra))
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
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'self'; object-src 'none'",
            ),
        ))
        .layer(SetResponseHeaderLayer::overriding(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")))
        .layer(SetResponseHeaderLayer::overriding(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")))
        .layer(SetResponseHeaderLayer::overriding(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer")))
        .with_state(state)
}

/// Relais vers le routeur interne d'un moteur embarqué : le chemin externe
/// `/api/v1/<prefix>/…` est réécrit en `/…` avant d'entrer dans le routeur.
async fn dispatch_to<S>(router: Router<S>, state: S, prefix: &str, mut request: Request) -> Response
where
    S: Clone + Send + Sync + 'static,
{
    // Le routeur externe est niché sous `/api` : axum retire ce préfixe avant
    // d'appeler le handler, on le retire donc à nouveau si présent.
    let uri_path = request.uri().path();
    let uri_path = uri_path.strip_prefix("/api").unwrap_or(uri_path);
    let stripped = uri_path.strip_prefix(prefix).unwrap_or(uri_path);
    let new_path = if stripped.is_empty() { "/" } else { stripped };
    let new_uri = match request.uri().query() {
        Some(query) => format!("{new_path}?{query}"),
        None => new_path.to_string(),
    };
    match new_uri.parse::<axum::http::Uri>() {
        Ok(uri) => *request.uri_mut() = uri,
        Err(_) => return ApiError::bad_request("URI de requête invalide").into_response(),
    }
    match router.with_state(state).oneshot(request).await {
        Ok(response) => response,
        Err(_) => ApiError::service_unavailable("moteur embarqué indisponible").into_response(),
    }
}

/// Socle : moteur embarqué si `socle.yaml` est chargé, sinon repli proxy vers
/// `SOCLE_URL`/`SOCLE_TOKEN`. Dans les deux cas l'authentification est
/// vérifiée (JWT passerelle + PAT `socle_pat_` pour l'embarqué).
async fn socle(State(state): State<AppState>, request: Request) -> Response {
    if let Some(runtime) = state.socle.clone() {
        return dispatch_to(runtime.api.clone(), (), "/v1/socle", request).await;
    }
    let auth = match authenticate_request(&state, &request) {
        Ok(auth) => auth,
        Err(error) => return error.into_response(),
    };
    proxy::socle(State(state), auth, request).await
}

async fn shinra(State(state): State<AppState>, request: Request) -> Response {
    // Seule la sonde de santé reste ouverte ; toutes les autres routes
    // (données, WebSocket, écritures) exigent un jeton Aetherium valide.
    let open = request.uri().path().ends_with("/health");
    if !open && let Err(error) = authenticate_request(&state, &request) {
        return error.into_response();
    }
    match &state.shinra {
        Some(engine) => {
            dispatch_to(shinra::router(), Arc::clone(engine), "/v1/shinra", request).await
        }
        None => ApiError::service_unavailable("moteur shinra indisponible").into_response(),
    }
}

fn authenticate_request(state: &AppState, request: &Request) -> Result<AuthUser, ApiError> {
    let token = bearer_token(request.headers())?;
    if let Some(remote) = &state.config.socle_remote
        && remote.token == token
    {
        return Ok(AuthUser {
            username: "socle-service".to_string(),
            name: "Socle service".to_string(),
            roles: vec!["admin".to_string()],
        });
    }
    Ok(AuthUser::from_claims(verify_token(&state.config, &token)?))
}

fn cors_layer(state: &AppState) -> CorsLayer {
    if state
        .config
        .cors_origins
        .iter()
        .any(|origin| origin.trim() == "*")
    {
        return CorsLayer::permissive();
    }
    let origins = state
        .config
        .cors_origins
        .iter()
        .filter_map(|origin| origin.parse::<HeaderValue>().ok())
        .collect::<Vec<_>>();
    CorsLayer::new()
        .allow_origin(tower_http::cors::AllowOrigin::list(origins))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers(Any)
}

async fn login(
    State(state): State<AppState>,
    Json(body): Json<LoginRequest>,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate_password(&state.config, &body.username, &body.password)
        .ok_or_else(|| ApiError::unauthorized("identifiants invalides"))?;
    let (access_token, expires_in) = issue_token(&state.config, &user)?;
    Ok(Json(json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": expires_in,
        "user": {
            "username": user.username,
            "roles": user.roles,
        }
    })))
}

async fn me(user: AuthUser) -> Json<Value> {
    Json(json!({
        "username": user.username,
        "name": user.name,
        "roles": user.roles,
    }))
}

async fn refresh(State(state): State<AppState>, user: AuthUser) -> Result<Json<Value>, ApiError> {
    let (access_token, expires_in) =
        issue_token_for_user(&state.config, &user.username, &user.name, &user.roles)?;
    Ok(Json(json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": expires_in,
        "user": {
            "username": user.username,
            "roles": user.roles,
        }
    })))
}

async fn health(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "aetherium-api",
        "version": env!("CARGO_PKG_VERSION"),
        "upstreams": {
            "socle": state.socle.is_some() || state.config.socle_remote.is_some(),
            "coolify": state.config.coolify.is_some(),
            "shinra": state.shinra.is_some(),
            "sentry": state.config.sentry.is_some(),
            "prometheus": state.config.prometheus.is_some(),
            "grafana": state.config.grafana.is_some(),
            "alertmanager": state.config.alertmanager.is_some(),
        }
    }))
}

async fn overview(
    State(state): State<AppState>,
    _user: AuthUser,
    headers: axum::http::HeaderMap,
) -> Json<Value> {
    let socle_overview = if let Some(runtime) = &state.socle {
        internal_get(&runtime.api, "/overview", &headers).await
    } else {
        upstream_json(&state, UpstreamKind::Socle, "overview", &[]).await
    };
    let coolify_applications =
        upstream_json(&state, UpstreamKind::Coolify, "applications", &[]).await;
    let coolify_deployments =
        upstream_json(&state, UpstreamKind::Coolify, "deployments", &[]).await;
    let coolify_projects = upstream_json(&state, UpstreamKind::Coolify, "projects", &[]).await;

    Json(json!({
        "generated_at": Utc::now().to_rfc3339(),
        "socle": wrap(socle_overview),
        "coolify": {
            "applications": wrap(coolify_applications),
            "deployments": wrap(coolify_deployments),
            "projects": wrap(coolify_projects),
        }
    }))
}

async fn services(State(state): State<AppState>, _user: AuthUser) -> Json<Value> {
    Json(json!({
        "services": {
            "socle": {
                "configured": state.socle.is_some() || state.config.socle_remote.is_some(),
                "entrypoint": "/api/v1/socle"
            },
            "shinra": {
                "configured": state.shinra.is_some(),
                "entrypoint": "/api/v1/shinra"
            },
            "coolify": {
                "configured": state.config.coolify.is_some(),
                "entrypoint": "/api/v1/coolify"
            },
            "sentry": {
                "configured": state.config.sentry.is_some(),
                "entrypoint": "/api/v1/sentry"
            },
            "prometheus": {
                "configured": state.config.prometheus.is_some(),
                "entrypoint": "/api/v1/observability/prometheus"
            },
            "grafana": {
                "configured": state.config.grafana.is_some(),
                "entrypoint": "/api/v1/observability/grafana"
            },
            "alertmanager": {
                "configured": state.config.alertmanager.is_some(),
                "entrypoint": "/api/v1/observability/alertmanager"
            }
        },
        "platform": {
            "gitops": "Managed through socle",
            "infrastructure": "Managed through socle",
            "security": "Managed through socle and shinra",
            "docs": "See /api/v1/services"
        }
    }))
}

/// Appel interne à un moteur embarqué : rejoue la requête entrante (avec son
/// jeton Bearer) vers `path` et renvoie le corps JSON.
async fn internal_get(
    router: &Router<()>,
    path: &str,
    headers: &axum::http::HeaderMap,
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
    let response = router
        .clone()
        .oneshot(request)
        .await
        .map_err(|_| "moteur socle indisponible".to_string())?;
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
