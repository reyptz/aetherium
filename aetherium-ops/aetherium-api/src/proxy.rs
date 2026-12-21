use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::Value;

use crate::auth::{AuthUser, bearer_token, verify_token};
use crate::error::ApiError;
use crate::state::{AppState, UpstreamKind};

const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

pub async fn coolify(State(state): State<AppState>, auth: AuthUser, request: Request) -> Response {
    forward(
        &state,
        &auth,
        UpstreamKind::Coolify,
        "/api/v1/coolify",
        request,
    )
    .await
}

pub async fn socle(State(state): State<AppState>, auth: AuthUser, request: Request) -> Response {
    forward(&state, &auth, UpstreamKind::Socle, "/api/v1/socle", request).await
}

pub async fn sentry(State(state): State<AppState>, request: Request) -> Response {
    let auth = if is_sentry_ingest_path(request.uri().path()) {
        AuthUser {
            username: "sentry-ingest".to_string(),
            name: "Sentry ingest".to_string(),
            roles: vec!["admin".to_string()],
        }
    } else {
        match bearer_token(request.headers())
            .and_then(|token| verify_token(&state.config, &token))
            .map(AuthUser::from_claims)
        {
            Ok(auth) => auth,
            Err(error) => return error.into_response(),
        }
    };
    forward(
        &state,
        &auth,
        UpstreamKind::Sentry,
        "/api/v1/sentry",
        request,
    )
    .await
}

fn is_sentry_ingest_path(path: &str) -> bool {
    let relative = path
        .strip_prefix("/api/v1/sentry/")
        .unwrap_or_default()
        .trim_start_matches('/');
    let mut segments = relative.split('/');
    let _project = segments.next();
    matches!(
        segments.next(),
        Some(
            "store"
                | "envelope"
                | "minidump"
                | "security"
                | "event"
                | "chromium"
                | "nel"
                | "profile"
        )
    )
}

pub async fn prometheus(
    State(state): State<AppState>,
    auth: AuthUser,
    request: Request,
) -> Response {
    forward(
        &state,
        &auth,
        UpstreamKind::Prometheus,
        "/api/v1/observability/prometheus",
        request,
    )
    .await
}

pub async fn grafana(State(state): State<AppState>, auth: AuthUser, request: Request) -> Response {
    forward(
        &state,
        &auth,
        UpstreamKind::Grafana,
        "/api/v1/observability/grafana",
        request,
    )
    .await
}

pub async fn alertmanager(
    State(state): State<AppState>,
    auth: AuthUser,
    request: Request,
) -> Response {
    forward(
        &state,
        &auth,
        UpstreamKind::Alertmanager,
        "/api/v1/observability/alertmanager",
        request,
    )
    .await
}

async fn forward(
    state: &AppState,
    auth: &AuthUser,
    kind: UpstreamKind,
    prefix: &str,
    request: Request,
) -> Response {
    match forward_inner(state, auth, kind, prefix, request).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

async fn forward_inner(
    state: &AppState,
    auth: &AuthUser,
    kind: UpstreamKind,
    prefix: &str,
    request: Request,
) -> Result<Response, ApiError> {
    let method = request.method().clone();
    if !is_safe_method(&method) && !auth.can_write(&state.config.write_roles) {
        return Err(ApiError::forbidden(format!(
            "le rôle « {} » ne permet pas les opérations d'écriture ({})",
            auth.roles.join(", "),
            method
        )));
    }

    let path = extract_path(request.uri().path(), prefix)?;
    let query = request.uri().query().unwrap_or_default().to_string();
    let content_type = request.headers().get(header::CONTENT_TYPE).cloned();
    let cookie = request.headers().get(header::COOKIE).cloned();
    let body = to_bytes(request.into_body(), MAX_BODY_BYTES)
        .await
        .map_err(|error| ApiError::bad_request(format!("corps de requête illisible : {error}")))?;

    let upstream = state.upstream(kind).ok_or_else(|| {
        ApiError::service_unavailable(format!("l'API {} n'est pas configurée", kind.label()))
    })?;

    let url = upstream_url(upstream, &path, &query);
    let mut builder = state.http.request(method.clone(), &url);
    if !upstream.token.trim().is_empty() {
        builder = builder.bearer_auth(&upstream.token);
    }
    if let Some(content_type) = content_type {
        builder = builder.header(header::CONTENT_TYPE, content_type);
    }
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    if !body.is_empty() {
        builder = builder.body(body);
    }

    let upstream_response = builder.send().await.map_err(|error| {
        ApiError::bad_gateway(format!("{} injoignable : {error}", kind.label()))
    })?;

    let status = StatusCode::from_u16(upstream_response.status().as_u16())
        .unwrap_or(StatusCode::BAD_GATEWAY);
    let response_content_type = upstream_response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("application/json")
        .to_string();
    let content_disposition = upstream_response
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let location = upstream_response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let set_cookies = upstream_response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(str::to_string)
        .collect::<Vec<_>>();
    let bytes = upstream_response.bytes().await.map_err(|error| {
        ApiError::bad_gateway(format!("réponse {} illisible : {error}", kind.label()))
    })?;

    let mut response = Response::builder()
        .status(status)
        .body(Body::from(bytes))
        .map_err(|error| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("réponse impossible : {error}"),
            )
        })?;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&response_content_type)
            .unwrap_or_else(|_| HeaderValue::from_static("application/json")),
    );
    if let Some(disposition) = content_disposition
        && let Ok(value) = HeaderValue::from_str(&disposition)
    {
        response
            .headers_mut()
            .insert(header::CONTENT_DISPOSITION, value);
    }
    if let Some(location) = location
        && let Ok(value) = HeaderValue::from_str(&location)
    {
        response.headers_mut().insert(header::LOCATION, value);
    }
    for cookie in set_cookies {
        if let Ok(value) = HeaderValue::from_str(&cookie) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    Ok(response)
}

fn is_safe_method(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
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
    query: &[(&str, String)],
) -> Result<Value, String> {
    let upstream = state
        .upstream(kind)
        .ok_or_else(|| format!("l'API {} n'est pas configurée", kind.label()))?;
    let url = upstream_url(upstream, path, "");
    let mut request = state.http.get(url);
    if !upstream.token.trim().is_empty() {
        request = request.bearer_auth(&upstream.token);
    }
    if !query.is_empty() {
        request = request.query(query);
    }
    let response = request
        .send()
        .await
        .map_err(|error| format!("{} injoignable : {error}", kind.label()))?;
    let status = response.status();
    let body = response
        .text()
        .await
        .map_err(|error| format!("réponse {} illisible : {error}", kind.label()))?;
    if !status.is_success() {
        return Err(format!(
            "{} a répondu {} : {}",
            kind.label(),
            status.as_u16(),
            truncate(&body, 300)
        ));
    }
    serde_json::from_str(&body)
        .map_err(|error| format!("réponse {} non JSON : {error}", kind.label()))
}

fn truncate(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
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
        assert!(extract_path("/api/v1/coolify/../secret", "/api/v1/coolify").is_err());
        assert_eq!(
            extract_path("/api/v1/coolify/applications", "/api/v1/coolify").unwrap(),
            "applications"
        );
    }
}
