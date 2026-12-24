use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, header};
use axum::response::{IntoResponse, Response};
use serde_json::Value;

use crate::auth::{self, AuthUser};
use crate::error::ApiError;
use crate::state::{AppState, UpstreamKind};

const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

/// En-têtes de requête transmis à l'amont.
const FORWARDED: [HeaderName; 3] = [
    header::CONTENT_TYPE,
    header::CONTENT_ENCODING,
    header::ACCEPT,
];

/// En-têtes de réponse transmis au client, en plus du type de contenu.
const RETURNED: [HeaderName; 5] = [
    header::CONTENT_DISPOSITION,
    header::CONTENT_ENCODING,
    header::LOCATION,
    header::RETRY_AFTER,
    header::SET_COOKIE,
];

/// Routes d'ingestion Sentry : `/{projet}/{point d'entrée}/`.
const SENTRY_INGEST: [&str; 8] = [
    "store", "envelope", "minidump", "security", "event", "chromium", "nel", "profile",
];

/// Qui appelle un amont.
enum Caller<'a> {
    User(&'a AuthUser),
    /// SDK Sentry : authentifié par la clé publique du projet, jamais par le
    /// jeton du serveur.
    SentrySdk,
}

pub async fn socle(State(state): State<AppState>, auth: AuthUser, request: Request) -> Response {
    relay(&state, &auth, UpstreamKind::Socle, "/api/v1/socle", request).await
}

pub async fn sentry(State(state): State<AppState>, request: Request) -> Response {
    const PREFIX: &str = "/api/v1/sentry";
    if is_sentry_ingest(request.method(), request.uri().path(), PREFIX) {
        let caller = Caller::SentrySdk;
        return forward(&state, caller, UpstreamKind::Sentry, PREFIX, request).await;
    }
    match auth::session(&state.config, request.headers()).map(AuthUser::from) {
        Ok(user) => relay(&state, &user, UpstreamKind::Sentry, PREFIX, request).await,
        Err(error) => error.into_response(),
    }
}

/// Seul l'envoi d'événements d'un projet est public. L'identifiant du projet
/// est numérique : `/organizations/security/…` reste une route d'API.
fn is_sentry_ingest(method: &Method, path: &str, prefix: &str) -> bool {
    if !matches!(*method, Method::POST | Method::OPTIONS) {
        return false;
    }
    let Some(relative) = path.strip_prefix(prefix) else {
        return false;
    };
    let segments: Vec<&str> = relative.trim_matches('/').split('/').collect();
    let [project, endpoint] = segments[..] else {
        return false;
    };
    !project.is_empty()
        && project.bytes().all(|b| b.is_ascii_digit())
        && SENTRY_INGEST.contains(&endpoint)
}

pub async fn prometheus(
    State(state): State<AppState>,
    auth: AuthUser,
    request: Request,
) -> Response {
    let prefix = "/api/v1/observability/prometheus";
    relay(&state, &auth, UpstreamKind::Prometheus, prefix, request).await
}

pub async fn grafana(State(state): State<AppState>, auth: AuthUser, request: Request) -> Response {
    let prefix = "/api/v1/observability/grafana";
    relay(&state, &auth, UpstreamKind::Grafana, prefix, request).await
}

pub async fn alertmanager(
    State(state): State<AppState>,
    auth: AuthUser,
    request: Request,
) -> Response {
    let prefix = "/api/v1/observability/alertmanager";
    relay(&state, &auth, UpstreamKind::Alertmanager, prefix, request).await
}

async fn relay(
    state: &AppState,
    user: &AuthUser,
    kind: UpstreamKind,
    prefix: &str,
    request: Request,
) -> Response {
    forward(state, Caller::User(user), kind, prefix, request).await
}

async fn forward(
    state: &AppState,
    caller: Caller<'_>,
    kind: UpstreamKind,
    prefix: &str,
    request: Request,
) -> Response {
    match forward_inner(state, caller, kind, prefix, request).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

async fn forward_inner(
    state: &AppState,
    caller: Caller<'_>,
    kind: UpstreamKind,
    prefix: &str,
    request: Request,
) -> Result<Response, ApiError> {
    let method = request.method().clone();
    if let Caller::User(user) = &caller
        && !is_safe_method(&method)
    {
        ensure_can_write(user, &state.config.write_roles)?;
    }

    let path = extract_path(request.uri().path(), prefix)?;
    let query = request.uri().query().unwrap_or_default().to_string();
    let headers = request_headers(request.headers(), &caller);
    let body = to_bytes(request.into_body(), MAX_BODY_BYTES)
        .await
        .map_err(|error| ApiError::bad_request(format!("corps de requête illisible : {error}")))?;

    let upstream = state.upstream(kind).ok_or_else(|| {
        ApiError::not_configured(format!("l'API {} n'est pas configurée", kind.label()))
    })?;

    let url = upstream_url(upstream, &path, &query);
    let mut builder = state.http.request(method, &url).headers(headers);
    if matches!(caller, Caller::User(_)) && !upstream.token.trim().is_empty() {
        builder = builder.bearer_auth(&upstream.token);
    }
    if !body.is_empty() {
        builder = builder.body(body);
    }

    let upstream_response = builder
        .send()
        .await
        .map_err(|error| unreachable_upstream(kind, &error))?;

    let status = upstream_response.status();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        upstream_response
            .headers()
            .get(header::CONTENT_TYPE)
            .cloned()
            .unwrap_or_else(|| HeaderValue::from_static("application/json")),
    );
    copy_headers(upstream_response.headers(), &RETURNED, &mut headers);
    let bytes = upstream_response
        .bytes()
        .await
        .map_err(|error| unreachable_upstream(kind, &error))?;
    Ok((status, headers, Body::from(bytes)).into_response())
}

/// L'URL de l'amont est une adresse interne : elle reste dans les journaux.
fn unreachable_upstream(kind: UpstreamKind, error: &reqwest::Error) -> ApiError {
    tracing::warn!(amont = kind.label(), "relais impossible : {error}");
    let reason = if error.is_timeout() {
        "n'a pas répondu à temps"
    } else {
        "est injoignable"
    };
    ApiError::bad_gateway(format!("{} {reason}", kind.label()))
}

fn request_headers(incoming: &HeaderMap, caller: &Caller) -> HeaderMap {
    let mut headers = HeaderMap::new();
    copy_headers(incoming, &FORWARDED, &mut headers);
    match caller {
        Caller::User(_) => copy_headers(incoming, &[header::COOKIE], &mut headers),
        // Clé du projet, filtrage par origine et version du SDK.
        Caller::SentrySdk => copy_headers(
            incoming,
            &[
                HeaderName::from_static("x-sentry-auth"),
                header::ORIGIN,
                header::REFERER,
                header::USER_AGENT,
            ],
            &mut headers,
        ),
    }
    headers
}

fn copy_headers(from: &HeaderMap, names: &[HeaderName], to: &mut HeaderMap) {
    for name in names {
        for value in from.get_all(name) {
            to.append(name.clone(), value.clone());
        }
    }
}

pub fn is_safe_method(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Une écriture exige un des rôles de `AETHERIUM_WRITE_ROLES`.
pub fn ensure_can_write(user: &AuthUser, write_roles: &[String]) -> Result<(), ApiError> {
    if user.can_write(write_roles) {
        return Ok(());
    }
    Err(ApiError::forbidden(format!(
        "le rôle « {} » ne permet pas les opérations d'écriture",
        user.roles.join(", ")
    )))
}

fn extract_path(uri_path: &str, prefix: &str) -> Result<String, ApiError> {
    let path = uri_path
        .strip_prefix(prefix)
        .unwrap_or(uri_path)
        .trim_start_matches('/');
    if path.contains("..") || path.contains('\\') || path.contains('%') {
        return Err(ApiError::bad_request("chemin de proxy invalide"));
    }
    Ok(path.to_string())
}

fn upstream_url(upstream: &crate::config::UpstreamConfig, path: &str, query: &str) -> String {
    let base = upstream.base_url.trim_end_matches('/');
    let prefix = upstream.api_prefix.trim_matches('/');
    let path = path.trim_start_matches('/');
    let mut url = if prefix.is_empty() {
        format!("{base}/{path}")
    } else {
        format!("{base}/{prefix}/{path}")
    };
    if !query.is_empty() {
        url.push('?');
        url.push_str(query);
    }
    url
}

pub async fn upstream_json(
    state: &AppState,
    kind: UpstreamKind,
    path: &str,
) -> Result<Value, String> {
    let upstream = state
        .upstream(kind)
        .ok_or_else(|| format!("l'API {} n'est pas configurée", kind.label()))?;
    let mut request = state.http.get(upstream_url(upstream, path, ""));
    if !upstream.token.trim().is_empty() {
        request = request.bearer_auth(&upstream.token);
    }
    let response = request
        .send()
        .await
        .map_err(|error| unreachable_upstream(kind, &error).message)?;
    let status = response.status();
    let body = response
        .text()
        .await
        .map_err(|error| unreachable_upstream(kind, &error).message)?;
    if !status.is_success() {
        return Err(format!(
            "{} a répondu {} : {}",
            kind.label(),
            status.as_u16(),
            body.chars().take(300).collect::<String>()
        ));
    }
    serde_json::from_str(&body)
        .map_err(|error| format!("réponse {} non JSON : {error}", kind.label()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn upstream(prefix: &str) -> crate::config::UpstreamConfig {
        crate::config::UpstreamConfig {
            base_url: "http://upstream:8080".to_string(),
            token: "tok".to_string(),
            api_prefix: prefix.to_string(),
        }
    }

    #[test]
    fn upstream_url_uses_configured_api_prefix() {
        assert_eq!(
            upstream_url(&upstream("api/v1"), "overview", ""),
            "http://upstream:8080/api/v1/overview"
        );
        assert_eq!(
            upstream_url(&upstream("api/v1"), "overview", "a=1"),
            "http://upstream:8080/api/v1/overview?a=1"
        );
        assert_eq!(
            upstream_url(&upstream("api"), "events", "limit=5"),
            "http://upstream:8080/api/events?limit=5"
        );
        assert_eq!(
            upstream_url(
                &crate::config::UpstreamConfig {
                    base_url: "http://prometheus:9090".to_string(),
                    token: String::new(),
                    api_prefix: String::new(),
                },
                "api/v1/query",
                "",
            ),
            "http://prometheus:9090/api/v1/query"
        );
    }

    #[test]
    fn path_rejects_traversal() {
        assert!(extract_path("/api/v1/sentry/../secret", "/api/v1/sentry").is_err());
        assert_eq!(
            extract_path("/api/v1/sentry/organizations", "/api/v1/sentry").unwrap(),
            "organizations"
        );
    }

    #[test]
    fn only_project_ingestion_is_public() {
        let public = |method: Method, path: &str| {
            is_sentry_ingest(&method, &format!("/api/v1/sentry{path}"), "/api/v1/sentry")
        };
        assert!(public(Method::POST, "/42/envelope/"));
        assert!(public(Method::POST, "/42/store"));
        assert!(public(Method::OPTIONS, "/42/envelope/"));
        // Une organisation nommée « security » ou « event » reste protégée.
        assert!(!public(Method::GET, "/organizations/security/"));
        assert!(!public(Method::POST, "/organizations/security/"));
        assert!(!public(Method::POST, "/teams/event/members/"));
        assert!(!public(Method::GET, "/42/envelope/"));
        assert!(!public(Method::DELETE, "/42/store/"));
        assert!(!public(Method::POST, "/42/store/autre"));
        assert!(!public(Method::POST, "//store"));
    }

    #[test]
    fn sentry_sdk_keeps_its_own_credentials() {
        let mut incoming = HeaderMap::new();
        incoming.insert("x-sentry-auth", HeaderValue::from_static("Sentry cle=1"));
        incoming.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        incoming.insert(header::COOKIE, HeaderValue::from_static("session=1"));
        incoming.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer x"));
        let sdk = request_headers(&incoming, &Caller::SentrySdk);
        assert!(sdk.contains_key("x-sentry-auth"));
        assert!(sdk.contains_key(header::CONTENT_ENCODING));
        assert!(!sdk.contains_key(header::COOKIE));
        assert!(!sdk.contains_key(header::AUTHORIZATION));
    }
}
