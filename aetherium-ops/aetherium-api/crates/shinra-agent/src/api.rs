//! Échanges avec aetherium-api.

use std::time::Duration;

use anyhow::{Context, Result};
use reqwest::{Client, StatusCode, Url};
use serde::Deserialize;
use serde_json::json;

use crate::event::NewEvent;

/// Maximum accepté par `POST /events/batch`.
pub const MAX_BATCH: usize = 500;

#[derive(Debug, Clone, Deserialize)]
pub struct Honeypot {
    pub id: i64,
    pub container_id: Option<String>,
}

pub enum Delivery {
    Accepted,
    /// Panne passagère, ou jeton refusé que l'exploitant peut corriger.
    Retry(String),
    /// L'API ne prendra jamais ce lot.
    Refused(String),
}

pub struct Api {
    client: Client,
    base: Url,
    token: String,
}

impl Api {
    pub fn new(base: Url, token: String) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(10))
            // Une redirection emporterait les événements ailleurs.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("client HTTP")?;
        Ok(Self {
            client,
            base,
            token,
        })
    }

    pub async fn honeypots(&self) -> Result<Vec<Honeypot>> {
        let response = self
            .client
            .get(self.base.join("honeypots")?)
            .bearer_auth(&self.token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json().await?)
    }

    pub async fn send(&self, events: &[NewEvent]) -> Delivery {
        let url = self.base.join("events/batch").expect("chemin valide");
        let sent = self
            .client
            .post(url)
            .bearer_auth(&self.token)
            .json(&json!({ "events": events }))
            .send()
            .await;
        let response = match sent {
            Ok(response) => response,
            Err(e) => return Delivery::Retry(e.to_string()),
        };
        let status = response.status();
        if status.is_success() {
            return Delivery::Accepted;
        }
        let detail = format!(
            "HTTP {status} {}",
            response.text().await.unwrap_or_default()
        );
        if is_permanent(status) {
            Delivery::Refused(detail)
        } else {
            Delivery::Retry(detail)
        }
    }
}

fn is_permanent(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::BAD_REQUEST | StatusCode::PAYLOAD_TOO_LARGE | StatusCode::UNPROCESSABLE_ENTITY
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_malformed_batch_is_abandoned() {
        assert!(is_permanent(StatusCode::BAD_REQUEST));
        for passing in [
            StatusCode::UNAUTHORIZED,
            StatusCode::NOT_FOUND,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::BAD_GATEWAY,
        ] {
            assert!(!is_permanent(passing), "{passing}");
        }
    }
}
