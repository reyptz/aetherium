use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, header};
use chrono::{DateTime, Utc};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};

use crate::config::{Config, UserConfig};
use crate::error::ApiError;
use crate::state::AppState;

const ISSUER: &str = "aetherium-api";
const AUDIENCE: &str = "aetherium-console";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub name: String,
    pub roles: Vec<String>,
    pub iss: String,
    pub aud: String,
    pub iat: usize,
    pub exp: usize,
}

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub username: String,
    pub name: String,
    pub roles: Vec<String>,
}

impl AuthUser {
    pub fn can_write(&self, allowed: &[String]) -> bool {
        self.roles
            .iter()
            .any(|role| allowed.iter().any(|allowed| allowed == role))
    }
}

pub fn issue_token(config: &Config, user: &UserConfig) -> Result<(String, u64), ApiError> {
    issue_token_for_user(config, &user.username, &user.username, &user.roles)
}

pub fn issue_token_for_user(
    config: &Config,
    username: &str,
    name: &str,
    roles: &[String],
) -> Result<(String, u64), ApiError> {
    let now = Utc::now().timestamp() as usize;
    let ttl = config.jwt_ttl_secs as usize;
    let claims = Claims {
        sub: username.to_string(),
        name: name.to_string(),
        roles: roles.to_vec(),
        iss: ISSUER.to_string(),
        aud: AUDIENCE.to_string(),
        iat: now,
        exp: now + ttl,
    };
    let token = encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(config.jwt_secret.as_bytes()),
    )
    .map_err(|error| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("signature JWT impossible : {error}"),
        )
    })?;
    Ok((token, config.jwt_ttl_secs))
}

pub fn verify_token(config: &Config, token: &str) -> Result<Claims, ApiError> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[AUDIENCE]);
    validation.leeway = 30;
    let data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(config.jwt_secret.as_bytes()),
        &validation,
    )
    .map_err(|error| ApiError::unauthorized(format!("jeton invalide : {error}")))?;
    Ok(data.claims)
}

pub fn authenticate_password(
    config: &Config,
    username: &str,
    password: &str,
) -> Option<UserConfig> {
    config
        .users
        .iter()
        .find(|user| user.username == username)
        .filter(|user| bcrypt::verify(password, &user.password_hash).unwrap_or(false))
        .cloned()
}

impl AuthUser {
    pub fn from_claims(claims: Claims) -> Self {
        Self {
            username: claims.sub,
            name: claims.name,
            roles: claims.roles,
        }
    }
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = bearer_token(&parts.headers)?;
        if let Some(socle) = &state.config.socle_remote
            && socle.token == token
        {
            return Ok(Self {
                username: "socle-service".to_string(),
                name: "Socle service".to_string(),
                roles: vec!["admin".to_string()],
            });
        }
        let claims = verify_token(&state.config, &token)?;
        Ok(Self::from_claims(claims))
    }
}

pub(crate) fn bearer_token(headers: &HeaderMap) -> Result<String, ApiError> {
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("en-tête Authorization: Bearer manquant"))?;
    value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(str::to_string)
        .ok_or_else(|| ApiError::unauthorized("jeton Bearer absent"))
}

#[allow(dead_code)]
pub fn token_expires_at(config: &Config) -> DateTime<Utc> {
    Utc::now() + chrono::Duration::seconds(config.jwt_ttl_secs as i64)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn config() -> Config {
        Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            jwt_secret: "test-secret".to_string(),
            jwt_ttl_secs: 60,
            users: vec![],
            write_roles: vec!["admin".to_string()],
            cors_origins: vec![],
            socle: None,
            socle_remote: None,
            coolify: None,
            sentry: None,
            prometheus: None,
            grafana: None,
            alertmanager: None,
            coolify_database_url: None,
            coolify_team_id: None,
            shinra_database_url: None,
            shinra_data_dir: None,
            web_dist: None,
            public_url: "http://localhost:8080".to_string(),
            frontend_url: "http://localhost:5173".to_string(),
            oidc: None,
        }
    }

    #[test]
    fn issued_token_round_trip() {
        let config = config();
        let user = UserConfig {
            username: "admin".to_string(),
            password_hash: "x".to_string(),
            roles: vec!["admin".to_string()],
        };
        let (token, _) = issue_token(&config, &user).unwrap();
        let claims = verify_token(&config, &token).unwrap();
        assert_eq!(claims.sub, "admin");
        assert!(claims.exp > claims.iat);
    }
}
