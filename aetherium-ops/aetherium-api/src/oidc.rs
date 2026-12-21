use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Query, State};
use axum::response::Redirect;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use url::Url;

use crate::auth::issue_token_for_user;
use crate::config::{Config, OidcConfig};
use crate::error::ApiError;
use crate::state::AppState;

const ISSUER: &str = "aetherium-api";
const STATE_AUDIENCE: &str = "aetherium-oidc-state";
const STATE_TTL_SECS: u64 = 600;

const ALLOWED_ALGS: [Algorithm; 8] = [
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
];

#[derive(Debug, Serialize, Deserialize)]
struct StateClaims {
    nonce: String,
    iss: String,
    aud: String,
    iat: usize,
    exp: usize,
}

#[derive(Debug, Clone, Deserialize)]
struct Discovery {
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

#[derive(Debug, Clone)]
struct KeyCache {
    fetched: Option<Instant>,
    keys: JwkSet,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    id_token: Option<String>,
    #[allow(dead_code)]
    access_token: Option<String>,
    #[allow(dead_code)]
    token_type: Option<String>,
    #[allow(dead_code)]
    expires_in: Option<u64>,
    error: Option<String>,
    error_description: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

pub struct OidcClient {
    cfg: OidcConfig,
    http: reqwest::Client,
    discovery: RwLock<Option<Discovery>>,
    jwks: RwLock<KeyCache>,
}

impl OidcClient {
    pub fn new(cfg: OidcConfig) -> Self {
        Self {
            cfg,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap_or_default(),
            discovery: RwLock::new(None),
            jwks: RwLock::new(KeyCache {
                fetched: None,
                keys: JwkSet { keys: Vec::new() },
            }),
        }
    }

    async fn discovery(&self) -> Result<Discovery, ApiError> {
        if let Some(discovery) = self.discovery.read().await.clone() {
            return Ok(discovery);
        }
        let url = format!("{}/.well-known/openid-configuration", self.cfg.issuer);
        let discovery: Discovery = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|error| {
                ApiError::bad_gateway(format!("découverte OIDC impossible : {error}"))
            })?
            .error_for_status()
            .map_err(|error| ApiError::bad_gateway(format!("découverte OIDC refusée : {error}")))?
            .json()
            .await
            .map_err(|error| ApiError::bad_gateway(format!("document OIDC illisible : {error}")))?;
        *self.discovery.write().await = Some(discovery.clone());
        Ok(discovery)
    }

    async fn jwks_url(&self) -> Result<String, ApiError> {
        if let Some(url) = &self.cfg.jwks_url {
            return Ok(url.clone());
        }
        Ok(self.discovery().await?.jwks_uri)
    }

    async fn refresh_jwks(&self) -> Result<(), ApiError> {
        let url = self.jwks_url().await?;
        let keys: JwkSet = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|error| ApiError::bad_gateway(format!("JWKS injoignable : {error}")))?
            .error_for_status()
            .map_err(|error| ApiError::bad_gateway(format!("JWKS refusé : {error}")))?
            .json()
            .await
            .map_err(|error| ApiError::bad_gateway(format!("JWKS illisible : {error}")))?;
        let mut cache = self.jwks.write().await;
        cache.keys = keys;
        cache.fetched = Some(Instant::now());
        Ok(())
    }

    async fn verify_id_token(&self, token: &str, expected_nonce: &str) -> Result<Value, ApiError> {
        let header =
            decode_header(token).map_err(|_| ApiError::unauthorized("jeton OIDC malformé"))?;
        if !ALLOWED_ALGS.contains(&header.alg) {
            return Err(ApiError::unauthorized(
                "algorithme de signature OIDC refusé",
            ));
        }
        let kid = header
            .kid
            .clone()
            .ok_or_else(|| ApiError::unauthorized("jeton OIDC sans identifiant de clé"))?;
        let stale = self
            .jwks
            .read()
            .await
            .fetched
            .is_none_or(|at| at.elapsed() > Duration::from_secs(600));
        if stale || self.jwks.read().await.keys.find(&kid).is_none() {
            self.refresh_jwks().await?;
        }
        let cache = self.jwks.read().await;
        let jwk = cache
            .keys
            .find(&kid)
            .ok_or_else(|| ApiError::unauthorized("clé de signature OIDC inconnue"))?;
        let key = DecodingKey::from_jwk(jwk)
            .map_err(|_| ApiError::unauthorized("clé de signature OIDC inutilisable"))?;
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[self.cfg.issuer.as_str()]);
        validation.set_audience(&[self.cfg.client_id.as_str()]);
        validation.leeway = 60;
        let claims = decode::<Value>(token, &key, &validation)
            .map_err(|error| ApiError::unauthorized(format!("jeton OIDC refusé : {error}")))?
            .claims;
        let nonce = claims
            .get("nonce")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if nonce != expected_nonce {
            return Err(ApiError::unauthorized("nonce OIDC invalide"));
        }
        Ok(claims)
    }

    async fn exchange_code(&self, code: &str) -> Result<String, ApiError> {
        let discovery = self.discovery().await?;
        let form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.cfg.redirect_uri.as_str()),
            ("client_id", self.cfg.client_id.as_str()),
            ("client_secret", self.cfg.client_secret.as_str()),
        ];
        let response = self
            .http
            .post(&discovery.token_endpoint)
            .form(&form)
            .send()
            .await
            .map_err(|error| ApiError::bad_gateway(format!("jeton OIDC injoignable : {error}")))?;
        let status = response.status();
        let body = response
            .text()
            .await
            .map_err(|error| ApiError::bad_gateway(format!("réponse OIDC illisible : {error}")))?;
        if !status.is_success() {
            return Err(ApiError::bad_gateway(format!(
                "échange OIDC refusé ({}): {}",
                status.as_u16(),
                body
            )));
        }
        let token: TokenResponse = serde_json::from_str(&body)
            .map_err(|error| ApiError::bad_gateway(format!("réponse OIDC non JSON : {error}")))?;
        if let Some(error) = token.error {
            let detail = token
                .error_description
                .unwrap_or_else(|| "échange refusé".to_string());
            return Err(ApiError::bad_gateway(format!(
                "échange OIDC refusé : {error} ({detail})"
            )));
        }
        token
            .id_token
            .ok_or_else(|| ApiError::bad_gateway("le fournisseur OIDC n'a pas renvoyé d'id_token"))
    }

    pub fn roles_for_groups(&self, groups: &[String]) -> Vec<String> {
        let mut roles = Vec::new();
        for group in groups {
            if let Some(role) = self.cfg.role_map.get(group)
                && !roles.contains(role)
            {
                roles.push(role.clone());
            }
        }
        if roles.is_empty()
            && let Some(role) = self.cfg.role_map.get("*")
        {
            roles.push(role.clone());
        }
        if roles.is_empty() {
            roles.push(self.cfg.default_role.clone());
        }
        roles
    }
}

fn issue_state(config: &Config, nonce: &str) -> Result<String, ApiError> {
    let now = chrono::Utc::now().timestamp() as usize;
    let claims = StateClaims {
        nonce: nonce.to_string(),
        iss: ISSUER.to_string(),
        aud: STATE_AUDIENCE.to_string(),
        iat: now,
        exp: now + STATE_TTL_SECS as usize,
    };
    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(config.jwt_secret.as_bytes()),
    )
    .map_err(|error| {
        ApiError::new(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            format!("signature d'état OIDC impossible : {error}"),
        )
    })
}

fn verify_state(config: &Config, token: &str) -> Result<String, ApiError> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[STATE_AUDIENCE]);
    validation.leeway = 30;
    let claims = decode::<StateClaims>(
        token,
        &jsonwebtoken::DecodingKey::from_secret(config.jwt_secret.as_bytes()),
        &validation,
    )
    .map_err(|_| ApiError::unauthorized("état OIDC invalide"))?
    .claims;
    Ok(claims.nonce)
}

fn oidc_client(state: &AppState) -> Result<&OidcClient, ApiError> {
    state
        .oidc
        .as_deref()
        .ok_or_else(|| ApiError::not_found("OIDC n'est pas configuré"))
}

pub async fn config(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "oidc_enabled": state.oidc.is_some(),
        "local_enabled": !state.config.users.is_empty(),
        "public_url": state.config.public_url,
        "login_url": if state.oidc.is_some() { Some("/api/auth/oidc/login") } else { None },
    }))
}

pub async fn login(State(state): State<AppState>) -> Result<Redirect, ApiError> {
    let client = oidc_client(&state)?;
    let discovery = client.discovery().await?;
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let state_token = issue_state(&state.config, &nonce)?;
    let mut url = Url::parse(&discovery.authorization_endpoint).map_err(|error| {
        ApiError::bad_gateway(format!("URL d'autorisation OIDC invalide : {error}"))
    })?;
    {
        let mut query = url.query_pairs_mut();
        query.append_pair("response_type", "code");
        query.append_pair("client_id", &client.cfg.client_id);
        query.append_pair("redirect_uri", &client.cfg.redirect_uri);
        query.append_pair("scope", &client.cfg.scopes.join(" "));
        query.append_pair("state", &state_token);
        query.append_pair("nonce", &nonce);
    }
    Ok(Redirect::to(url.as_str()))
}

pub async fn callback(
    State(state): State<AppState>,
    Query(params): Query<CallbackParams>,
) -> Result<Redirect, ApiError> {
    if let Some(error) = params.error {
        let detail = params
            .error_description
            .unwrap_or_else(|| "connexion OIDC refusée".to_string());
        return Err(ApiError::unauthorized(format!("OIDC : {error} ({detail})")));
    }
    let code = params
        .code
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| ApiError::bad_request("paramètre code OIDC manquant"))?;
    let state_token = params
        .state
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| ApiError::bad_request("paramètre state OIDC manquant"))?;
    let nonce = verify_state(&state.config, &state_token)?;
    let client = oidc_client(&state)?;
    let id_token = client.exchange_code(&code).await?;
    let claims = client.verify_id_token(&id_token, &nonce).await?;

    let username = claims
        .get("preferred_username")
        .or_else(|| claims.get("email"))
        .or_else(|| claims.get("sub"))
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::unauthorized("sujet OIDC absent"))?
        .to_string();
    let name = claims
        .get("name")
        .or_else(|| claims.get("preferred_username"))
        .and_then(Value::as_str)
        .unwrap_or(&username)
        .to_string();
    let groups = claims
        .get(&client.cfg.groups_claim)
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let roles = client.roles_for_groups(&groups);
    let (access_token, expires_in) = issue_token_for_user(&state.config, &username, &name, &roles)?;

    let redirect = format!(
        "{}/#/auth/callback?access_token={}&token_type=Bearer&expires_in={}",
        state.config.frontend_url.trim_end_matches('/'),
        access_token,
        expires_in
    );
    Ok(Redirect::to(&redirect))
}
