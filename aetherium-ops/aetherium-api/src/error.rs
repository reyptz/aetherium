use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
    /// Code stable lisible par les clients (ex. `not_configured`).
    pub code: Option<&'static str>,
    /// Délai conseillé avant un nouvel essai, en secondes.
    pub retry_after: Option<u64>,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
            code: None,
            retry_after: None,
        }
    }

    /// Intégration optionnelle absente de la configuration : ce n'est pas une
    /// panne, le client peut l'afficher comme « non configuré ».
    pub fn not_configured(message: impl Into<String>) -> Self {
        Self {
            code: Some("not_configured"),
            ..Self::new(StatusCode::SERVICE_UNAVAILABLE, message)
        }
    }

    /// Trop de tentatives : réessayer dans `seconds` secondes.
    pub fn too_many_requests(message: impl Into<String>, seconds: u64) -> Self {
        Self {
            code: Some("too_many_requests"),
            retry_after: Some(seconds),
            ..Self::new(StatusCode::TOO_MANY_REQUESTS, message)
        }
    }

    /// Erreur interne : le détail va dans les journaux, le client ne reçoit
    /// qu'une référence pour le retrouver.
    pub fn internal(error: &anyhow::Error) -> Self {
        let reference = &uuid::Uuid::new_v4().simple().to_string()[..12];
        tracing::error!(référence = reference, "erreur interne : {error:#}");
        Self {
            code: Some("internal"),
            ..Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("erreur interne (référence {reference})"),
            )
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    pub fn service_unavailable(message: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, message)
    }

    pub fn bad_gateway(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_GATEWAY, message)
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ApiError {}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = match self.code {
            Some(code) => json!({ "error": { "message": self.message, "code": code } }),
            None => json!({ "error": { "message": self.message } }),
        };
        let mut response = (self.status, Json(body)).into_response();
        if self.status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        if let Some(seconds) = self.retry_after {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        response
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> Self {
        Self::internal(&error)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn internal_details_stay_in_the_logs() {
        // Identifiants factices, au format que les détecteurs de secrets ignorent.
        let error: ApiError = anyhow::anyhow!("mongodb://user:pass@db:27017 injoignable").into();
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(text.contains("référence"), "{text}");
        assert!(
            !text.contains("mongodb") && !text.contains("user:pass"),
            "{text}"
        );
    }
}
