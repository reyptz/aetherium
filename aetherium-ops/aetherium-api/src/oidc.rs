//! Connexion par un fournisseur OIDC (Entra ID, Keycloak, Okta, Google…),
//! flux « authorization code » avec PKCE.
//!
//! L'état de la connexion (state, nonce, vérificateur PKCE) voyage dans un
//! cookie signé du navigateur : un code obtenu dans un autre navigateur ne
//! peut pas être rejoué ici, et l'API ne garde rien en mémoire.

use std::time::{Duration, Instant};

use anyhow::Context;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use url::Url;

use crate::auth::{AuthUser, IdentitySource, issue_token, same_secret};
use crate::config::{Config, OidcConfig};
use crate::error::ApiError;
use crate::extract::Query;
use crate::state::AppState;

const ISSUER: &str = "aetherium-api";
const LOGIN_AUDIENCE: &str = "aetherium-oidc-state";
const LOGIN_TTL_SECS: i64 = 600;
const COOKIE: &str = "aetherium_oidc";
const KEYS_TTL: Duration = Duration::from_secs(600);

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

/// Connexion en cours, conservée dans le cookie du navigateur.
#[derive(Debug, Serialize, Deserialize)]
struct PendingLogin {
    state: String,
    nonce: String,
    verifier: String,
    iss: String,
    aud: String,
    exp: i64,
}

impl PendingLogin {
    fn new() -> Result<Self, ApiError> {
        Ok(Self {
            state: random_token()?,
            nonce: random_token()?,
            verifier: random_token()?,
            iss: ISSUER.to_string(),
            aud: LOGIN_AUDIENCE.to_string(),
            exp: chrono::Utc::now().timestamp() + LOGIN_TTL_SECS,
        })
    }

    /// Défi PKCE : seul le détenteur du vérificateur peut utiliser le code.
    fn challenge(&self) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(self.verifier.as_bytes()))
    }

    fn seal(&self, config: &Config) -> Result<String, ApiError> {
        encode(
            &Header::new(Algorithm::HS256),
            self,
            &EncodingKey::from_secret(config.jwt_secret.as_bytes()),
        )
        .map_err(|error| ApiError::internal(&anyhow::anyhow!("signature de l'état : {error}")))
    }

    fn open(config: &Config, sealed: &str) -> Option<Self> {
        let mut validation = Validation::new(Algorithm::HS256);
        validation.set_issuer(&[ISSUER]);
        validation.set_audience(&[LOGIN_AUDIENCE]);
        validation.leeway = 0;
        let key = DecodingKey::from_secret(config.jwt_secret.as_bytes());
        decode(sealed, &key, &validation)
            .ok()
            .map(|data| data.claims)
    }
}

/// 256 bits aléatoires, en base64 sans caractère réservé.
fn random_token() -> Result<String, ApiError> {
    let mut raw = [0_u8; 32];
    getrandom::fill(&mut raw)
        .map_err(|error| ApiError::internal(&anyhow::anyhow!("aléa système : {error}")))?;
    Ok(URL_SAFE_NO_PAD.encode(raw))
}

#[derive(Debug, Clone, Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

#[derive(Debug, Default)]
struct KeyCache {
    fetched: Option<Instant>,
    keys: Vec<Jwk>,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    id_token: Option<String>,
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
    /// Dossier de l'URL de retour, et si elle est en HTTPS.
    cookie_path: String,
    cookie_secure: bool,
    discovery: RwLock<Option<Discovery>>,
    jwks: RwLock<KeyCache>,
}

impl OidcClient {
    pub fn new(cfg: OidcConfig) -> anyhow::Result<Self> {
        let redirect = Url::parse(&cfg.redirect_uri).context("AETHERIUM_OIDC_REDIRECT_URI")?;
        let directory = redirect.path().rsplit_once('/').map_or("", |(dir, _)| dir);
        Ok(Self {
            cookie_path: if directory.is_empty() {
                "/".to_string()
            } else {
                directory.to_string()
            },
            cookie_secure: redirect.scheme() == "https",
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .context("client HTTP OIDC")?,
            cfg,
            discovery: RwLock::default(),
            jwks: RwLock::default(),
        })
    }

    /// Cookie de la connexion en cours ; vide, il efface le précédent.
    fn cookie(&self, value: &str) -> Result<HeaderValue, ApiError> {
        let max_age = if value.is_empty() { 0 } else { LOGIN_TTL_SECS };
        let secure = if self.cookie_secure { "; Secure" } else { "" };
        // `Lax` : le cookie doit revenir quand le fournisseur redirige ici.
        HeaderValue::try_from(format!(
            "{COOKIE}={value}; Path={}; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}",
            self.cookie_path
        ))
        .map_err(|error| ApiError::internal(&anyhow::anyhow!("cookie OIDC : {error}")))
    }

    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        what: &str,
        url: &str,
    ) -> Result<T, ApiError> {
        let response = self.http.get(url).send().await;
        let value = match response.and_then(reqwest::Response::error_for_status) {
            Ok(response) => response.json().await,
            Err(error) => Err(error),
        };
        value.map_err(|error| provider_error(&format!("{what} : {error}")))
    }

    async fn discovery(&self) -> Result<Discovery, ApiError> {
        if let Some(discovery) = self.discovery.read().await.clone() {
            return Ok(discovery);
        }
        let url = format!("{}/.well-known/openid-configuration", self.cfg.issuer);
        let discovery: Discovery = self.get_json("découverte", &url).await?;
        if discovery.issuer.trim_end_matches('/') != self.cfg.issuer {
            return Err(provider_error(&format!(
                "le fournisseur se nomme « {} », pas « {} »",
                discovery.issuer, self.cfg.issuer
            )));
        }
        *self.discovery.write().await = Some(discovery.clone());
        Ok(discovery)
    }

    /// Clé de signature `kid`. Si le fournisseur ne répond pas, la clé déjà
    /// connue reste utilisable.
    async fn signing_key(&self, kid: &str) -> Result<Jwk, ApiError> {
        let (cached, fresh) = {
            let cache = self.jwks.read().await;
            let fresh = cache.fetched.is_some_and(|at| at.elapsed() < KEYS_TTL);
            (find_key(&cache.keys, kid), fresh)
        };
        if let Some(key) = &cached
            && fresh
        {
            return Ok(key.clone());
        }
        match self.fetch_keys().await {
            Ok(keys) => {
                let found = find_key(&keys, kid);
                *self.jwks.write().await = KeyCache {
                    fetched: Some(Instant::now()),
                    keys,
                };
                found.ok_or_else(|| ApiError::unauthorized("clé de signature OIDC inconnue"))
            }
            Err(error) => cached.ok_or(error),
        }
    }

    async fn fetch_keys(&self) -> Result<Vec<Jwk>, ApiError> {
        let url = match &self.cfg.jwks_url {
            Some(url) => url.clone(),
            None => self.discovery().await?.jwks_uri,
        };
        let set: JwkSet = self.get_json("clés de signature", &url).await?;
        Ok(set.keys)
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
            .as_deref()
            .ok_or_else(|| ApiError::unauthorized("jeton OIDC sans identifiant de clé"))?;
        let key = DecodingKey::from_jwk(&self.signing_key(kid).await?)
            .map_err(|_| ApiError::unauthorized("clé de signature OIDC inutilisable"))?;
        let mut validation = Validation::new(header.alg);
        // Certains fournisseurs terminent leur identifiant par « / ».
        let with_slash = format!("{}/", self.cfg.issuer);
        validation.set_issuer(&[self.cfg.issuer.as_str(), with_slash.as_str()]);
        validation.set_audience(&[self.cfg.client_id.as_str()]);
        validation.leeway = 60;
        let claims = decode::<Value>(token, &key, &validation)
            .map_err(|error| ApiError::unauthorized(format!("jeton OIDC refusé : {error}")))?
            .claims;
        if claims.get("nonce").and_then(Value::as_str) != Some(expected_nonce) {
            return Err(ApiError::unauthorized("nonce OIDC invalide"));
        }
        Ok(claims)
    }

    async fn exchange_code(&self, code: &str, verifier: &str) -> Result<String, ApiError> {
        let discovery = self.discovery().await?;
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("code_verifier", verifier),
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
            .map_err(|error| provider_error(&format!("échange du code : {error}")))?;
        let status = response.status();
        let token: TokenResponse = response
            .json()
            .await
            .map_err(|error| provider_error(&format!("échange du code ({status}) : {error}")))?;
        if let Some(error) = token.error {
            return Err(provider_error(&format!(
                "échange du code refusé ({status}) : {error} {}",
                token.error_description.unwrap_or_default()
            )));
        }
        token
            .id_token
            .ok_or_else(|| provider_error(&format!("réponse sans id_token ({status})")))
    }

    fn roles_for_groups(&self, groups: &[String]) -> Vec<String> {
        let mut roles = Vec::new();
        for group in groups {
            if let Some(role) = self.cfg.role_map.get(group)
                && !roles.contains(role)
            {
                roles.push(role.clone());
            }
        }
        if roles.is_empty() {
            let fallback = self.cfg.role_map.get("*");
            roles.push(fallback.unwrap_or(&self.cfg.default_role).clone());
        }
        roles
    }

    /// Nom de connexion : la claim choisie, sinon la première utilisable. Une
    /// adresse que le fournisseur dit non vérifiée ne prouve pas une identité.
    fn username(&self, claims: &Value) -> Result<String, ApiError> {
        let text = |name: &str| {
            claims
                .get(name)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
        };
        if let Some(claim) = &self.cfg.username_claim {
            return text(claim).map(str::to_string).ok_or_else(|| {
                ApiError::unauthorized(format!("le jeton OIDC ne contient pas « {claim} »"))
            });
        }
        let verified = claims.get("email_verified") != Some(&Value::Bool(false));
        text("preferred_username")
            .or_else(|| text("email").filter(|_| verified))
            .or_else(|| text("sub"))
            .map(str::to_string)
            .ok_or_else(|| ApiError::unauthorized("sujet OIDC absent"))
    }

    fn user(&self, claims: &Value) -> Result<AuthUser, ApiError> {
        let username = self.username(claims)?;
        let groups: Vec<String> = claims
            .get(&self.cfg.groups_claim)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        Ok(AuthUser {
            name: claims
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(&username)
                .to_string(),
            roles: self.roles_for_groups(&groups),
            username,
        })
    }
}

fn find_key(keys: &[Jwk], kid: &str) -> Option<Jwk> {
    keys.iter()
        .find(|key| key.common.key_id.as_deref() == Some(kid))
        .cloned()
}

/// Le détail peut contenir une URL interne ou la réponse du fournisseur : il
/// reste dans les journaux.
fn provider_error(detail: &str) -> ApiError {
    tracing::warn!("OIDC : {detail}");
    ApiError::bad_gateway("le fournisseur d'identité n'a pas répondu comme attendu")
}

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value)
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
        "login_url": state.oidc.is_some().then_some("/api/auth/oidc/login"),
    }))
}

pub async fn login(State(state): State<AppState>) -> Result<Response, ApiError> {
    let client = oidc_client(&state)?;
    let discovery = client.discovery().await?;
    let pending = PendingLogin::new()?;
    let mut url = Url::parse(&discovery.authorization_endpoint)
        .map_err(|error| provider_error(&format!("URL d'autorisation : {error}")))?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &client.cfg.client_id)
        .append_pair("redirect_uri", &client.cfg.redirect_uri)
        .append_pair("scope", &client.cfg.scopes.join(" "))
        .append_pair("state", &pending.state)
        .append_pair("nonce", &pending.nonce)
        .append_pair("code_challenge", &pending.challenge())
        .append_pair("code_challenge_method", "S256");
    let cookie = client.cookie(&pending.seal(&state.config)?)?;
    Ok(([(header::SET_COOKIE, cookie)], Redirect::to(url.as_str())).into_response())
}

/// Retour du fournisseur. L'utilisateur est dans son navigateur : un échec le
/// ramène à la console, qui affiche le motif correspondant au code d'erreur.
pub async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<CallbackParams>,
) -> Result<Response, ApiError> {
    let client = oidc_client(&state)?;
    let fragment = match complete_login(&state, client, &headers, params).await {
        Ok((token, expires_in)) => {
            format!("access_token={token}&token_type=Bearer&expires_in={expires_in}")
        }
        Err((code, error)) => {
            tracing::warn!("connexion OIDC refusée ({code}) : {error}");
            format!("error={code}")
        }
    };
    let target = format!("{}/#/auth/callback?{fragment}", state.config.frontend_url);
    let cookies = [(header::SET_COOKIE, client.cookie("")?)];
    Ok((cookies, Redirect::to(&target)).into_response())
}

/// L'erreur porte un code connu de la console : `denied` (refus du
/// fournisseur), `expired` (cookie absent ou périmé) ou `failed`.
async fn complete_login(
    state: &AppState,
    client: &OidcClient,
    headers: &HeaderMap,
    params: CallbackParams,
) -> Result<(String, u64), (&'static str, ApiError)> {
    let failed = |error: ApiError| ("failed", error);
    if let Some(error) = params.error {
        let detail = params.error_description.unwrap_or_default();
        let refusal = ApiError::unauthorized(format!("{error} {detail}"));
        return Err(("denied", refusal));
    }
    let pending = cookie_value(headers, COOKIE)
        .and_then(|sealed| PendingLogin::open(&state.config, sealed))
        .filter(|pending| {
            params
                .state
                .as_deref()
                .is_some_and(|state| same_secret(state, &pending.state))
        })
        .ok_or_else(|| {
            let hint = format!(
                "connexion commencée ailleurs ou expirée ; ouvrez la console à l'adresse {}",
                state.config.public_url
            );
            ("expired", ApiError::unauthorized(hint))
        })?;
    let code = params
        .code
        .filter(|code| !code.trim().is_empty())
        .ok_or_else(|| failed(ApiError::bad_request("paramètre code absent")))?;
    let id_token = client
        .exchange_code(&code, &pending.verifier)
        .await
        .map_err(failed)?;
    let claims = client
        .verify_id_token(&id_token, &pending.nonce)
        .await
        .map_err(failed)?;
    let user = client.user(&claims).map_err(failed)?;
    issue_token(&state.config, &user, IdentitySource::Oidc).map_err(failed)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn client(username_claim: Option<&str>, redirect_uri: &str) -> OidcClient {
        OidcClient::new(OidcConfig {
            issuer: "https://idp.example".into(),
            client_id: "aetherium".into(),
            client_secret: "secret".into(),
            redirect_uri: redirect_uri.into(),
            scopes: vec!["openid".into()],
            groups_claim: "groups".into(),
            username_claim: username_claim.map(str::to_string),
            role_map: [("ops".to_string(), "operator".to_string())].into(),
            default_role: "viewer".into(),
            jwks_url: None,
        })
        .unwrap()
    }

    #[test]
    fn a_pending_login_only_opens_with_the_right_key() {
        let config = Config::for_tests();
        let pending = PendingLogin::new().unwrap();
        let sealed = pending.seal(&config).unwrap();
        let opened = PendingLogin::open(&config, &sealed).unwrap();
        assert_eq!(opened.state, pending.state);
        assert_eq!(opened.challenge(), pending.challenge());
        assert!(PendingLogin::open(&Config::for_tests(), &sealed).is_none());
        // Une session de console n'est pas une connexion en cours.
        let user = AuthUser {
            username: "a".into(),
            name: "a".into(),
            roles: vec![],
        };
        let (session, _) = issue_token(&config, &user, IdentitySource::Local).unwrap();
        assert!(PendingLogin::open(&config, &session).is_none());
        // Ni l'inverse.
        assert!(crate::auth::verify_token(&config, &sealed).is_err());
    }

    #[test]
    fn pkce_challenge_matches_the_specification() {
        // Exemple de la RFC 7636, annexe B.
        let mut pending = PendingLogin::new().unwrap();
        pending.verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".into();
        assert_eq!(
            pending.challenge(),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn the_cookie_follows_the_callback_address() {
        let local = client(None, "http://localhost:8080/api/auth/oidc/callback");
        let cookie = local.cookie("x").unwrap();
        let cookie = cookie.to_str().unwrap();
        assert!(cookie.starts_with("aetherium_oidc=x; Path=/api/auth/oidc;"));
        assert!(cookie.contains("HttpOnly") && !cookie.contains("Secure"));
        let public = client(None, "https://ops.example/console/api/auth/oidc/callback");
        let cookie = public.cookie("").unwrap();
        let cookie = cookie.to_str().unwrap();
        assert!(cookie.contains("Path=/console/api/auth/oidc;"), "{cookie}");
        assert!(cookie.contains("Max-Age=0") && cookie.ends_with("; Secure"));
    }

    #[test]
    fn cookies_are_found_by_exact_name() {
        let mut headers = HeaderMap::new();
        let raw = "autre=1; x_aetherium_oidc=2; aetherium_oidc=3";
        headers.insert(header::COOKIE, HeaderValue::from_static(raw));
        assert_eq!(cookie_value(&headers, COOKIE), Some("3"));
        assert_eq!(cookie_value(&headers, "absent"), None);
    }

    #[test]
    fn usernames_come_from_trustworthy_claims() {
        let default = client(None, "https://ops.example/cb");
        let name = |claims: Value| default.username(&claims).unwrap();
        assert_eq!(
            name(json!({"preferred_username": "alice", "sub": "1"})),
            "alice"
        );
        assert_eq!(name(json!({"email": "a@ex.org", "sub": "1"})), "a@ex.org");
        assert_eq!(
            name(json!({"email": "a@ex.org", "email_verified": false, "sub": "1"})),
            "1"
        );
        let chosen = client(Some("oid"), "https://ops.example/cb");
        let claims = json!({"preferred_username": "alice", "oid": "42"});
        assert_eq!(chosen.username(&claims).unwrap(), "42");
        // La claim choisie est absente : pas de repli silencieux.
        assert!(
            chosen
                .username(&json!({"preferred_username": "alice"}))
                .is_err()
        );
    }

    #[test]
    fn groups_give_roles() {
        let client = client(None, "https://ops.example/cb");
        let user = client
            .user(&json!({"sub": "1", "groups": ["ops", "inconnu"]}))
            .unwrap();
        assert_eq!(user.roles, ["operator"]);
        assert_eq!(client.user(&json!({"sub": "1"})).unwrap().roles, ["viewer"]);
    }
}
