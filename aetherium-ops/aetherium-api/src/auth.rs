use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{HeaderMap, header};
use chrono::Utc;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{Config, UserConfig};
use crate::error::ApiError;
use crate::state::AppState;

const ISSUER: &str = "aetherium-api";
const AUDIENCE: &str = "aetherium-console";

/// Rôle de l'agent eBPF : il ne donne accès qu'à l'ingestion Shinra et ne
/// peut pas être porté par un JWT de session.
pub const AGENT_ROLE: &str = "shinra-agent";

/// Origine de l'identité d'une session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentitySource {
    /// Compte déclaré dans `AETHERIUM_USERS`.
    #[default]
    Local,
    Oidc,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub name: String,
    pub roles: Vec<String>,
    pub iss: String,
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
    /// Date de la connexion : un rafraîchissement ne la change pas.
    #[serde(default)]
    pub auth_time: i64,
    #[serde(default)]
    pub idp: IdentitySource,
}

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub username: String,
    pub name: String,
    pub roles: Vec<String>,
}

impl AuthUser {
    pub fn can_write(&self, allowed: &[String]) -> bool {
        self.roles.iter().any(|role| allowed.contains(role))
    }

    fn service(username: &str, name: &str, role: &str) -> Self {
        Self {
            username: username.to_string(),
            name: name.to_string(),
            roles: vec![role.to_string()],
        }
    }
}

impl From<Claims> for AuthUser {
    fn from(claims: Claims) -> Self {
        Self {
            username: claims.sub,
            name: claims.name,
            roles: claims.roles,
        }
    }
}

/// Ouvre une session.
pub fn issue_token(
    config: &Config,
    user: &AuthUser,
    idp: IdentitySource,
) -> Result<(String, u64), ApiError> {
    let now = Utc::now().timestamp();
    sign(config, user, idp, now, now)
}

/// Prolonge une session, dans la limite de `AETHERIUM_SESSION_MAX_SECS`. Les
/// rôles d'un compte local sont relus dans la configuration.
pub fn renew_token(config: &Config, claims: Claims) -> Result<(AuthUser, String, u64), ApiError> {
    let now = Utc::now().timestamp();
    // Jeton émis avant l'ajout de `auth_time` : on part de son émission.
    let started = if claims.auth_time > 0 {
        claims.auth_time
    } else {
        claims.iat
    };
    let idp = claims.idp;
    let mut user = AuthUser::from(claims);
    if idp == IdentitySource::Local {
        let account = config
            .users
            .iter()
            .find(|account| account.username == user.username)
            .ok_or_else(|| ApiError::unauthorized("ce compte n'existe plus"))?;
        user.roles.clone_from(&account.roles);
    }
    let (token, expires_in) = sign(config, &user, idp, started, now)?;
    Ok((user, token, expires_in))
}

fn sign(
    config: &Config,
    user: &AuthUser,
    idp: IdentitySource,
    started: i64,
    now: i64,
) -> Result<(String, u64), ApiError> {
    let session_end = started.saturating_add_unsigned(config.session_max_secs);
    let exp = session_end.min(now.saturating_add_unsigned(config.jwt_ttl_secs));
    let expires_in = u64::try_from(exp - now)
        .ok()
        .filter(|left| *left > 0)
        .ok_or_else(|| {
            ApiError::unauthorized("durée maximale de session atteinte, reconnectez-vous")
        })?;
    let claims = Claims {
        sub: user.username.clone(),
        name: user.name.clone(),
        roles: user.roles.clone(),
        iss: ISSUER.to_string(),
        aud: AUDIENCE.to_string(),
        iat: now,
        exp,
        auth_time: started,
        idp,
    };
    let token = encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(config.jwt_secret.as_bytes()),
    )
    .map_err(|error| ApiError::internal(&anyhow::anyhow!("signature JWT : {error}")))?;
    Ok((token, expires_in))
}

pub fn verify_token(config: &Config, token: &str) -> Result<Claims, ApiError> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[AUDIENCE]);
    validation.leeway = 30;
    let mut claims = decode::<Claims>(
        token,
        &DecodingKey::from_secret(config.jwt_secret.as_bytes()),
        &validation,
    )
    .map_err(|error| ApiError::unauthorized(format!("jeton invalide : {error}")))?
    .claims;
    claims.roles.retain(|role| role != AGENT_ROLE);
    Ok(claims)
}

/// Vérifie un mot de passe hors de l'exécuteur asynchrone : bcrypt occupe un
/// cœur pendant plusieurs centaines de millisecondes.
pub async fn authenticate_password(
    config: &Arc<Config>,
    username: String,
    password: String,
) -> Option<UserConfig> {
    let config = Arc::clone(config);
    tokio::task::spawn_blocking(move || check_password(&config, &username, &password))
        .await
        .ok()
        .flatten()
}

fn check_password(config: &Config, username: &str, password: &str) -> Option<UserConfig> {
    let account = config.users.iter().find(|user| user.username == username);
    // Compte inconnu : on vérifie quand même un hash, sans quoi la durée de
    // la réponse révélerait quels comptes existent.
    let reference = account.or_else(|| {
        config.users.iter().max_by_key(|user| {
            user.password_hash
                .parse::<bcrypt::HashParts>()
                .map_or(0, |parts| parts.get_cost())
        })
    })?;
    let valid = bcrypt::verify(password, &reference.password_hash).unwrap_or(false);
    account.filter(|_| valid).cloned()
}

/// Compare deux secrets sans que la durée dépende de leur contenu.
pub fn same_secret(a: &str, b: &str) -> bool {
    Sha256::digest(a.as_bytes()) == Sha256::digest(b.as_bytes())
}

/// Session de console (JWT émis par la passerelle).
pub fn session(config: &Config, headers: &HeaderMap) -> Result<Claims, ApiError> {
    verify_token(config, bearer_token(headers)?)
}

/// Appelant du relais vers un socle distant : une session, ou le jeton de
/// service lui-même (webhook Alertmanager).
pub fn socle_relay_caller(config: &Config, headers: &HeaderMap) -> Result<AuthUser, ApiError> {
    let token = bearer_token(headers)?;
    if let Some(remote) = &config.socle_remote
        && same_secret(&remote.token, token)
    {
        return Ok(AuthUser::service("socle-service", "Socle service", "admin"));
    }
    verify_token(config, token).map(AuthUser::from)
}

/// Appelant de Shinra : une session, ou l'agent eBPF.
pub fn shinra_caller(config: &Config, headers: &HeaderMap) -> Result<AuthUser, ApiError> {
    let token = bearer_token(headers)?;
    if let Some(agent) = &config.shinra.agent_token
        && same_secret(agent, token)
    {
        return Ok(AuthUser::service("shinra-agent", "Agent eBPF", AGENT_ROLE));
    }
    verify_token(config, token).map(AuthUser::from)
}

impl FromRequestParts<AppState> for Claims {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        session(&state.config, &parts.headers)
    }
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        session(&state.config, &parts.headers).map(Self::from)
    }
}

/// Adresse du client : celle de la connexion ou, derrière un reverse proxy
/// déclaré de confiance, la dernière ajoutée à `X-Forwarded-For`.
#[derive(Debug, Clone, Copy)]
pub struct ClientAddress(pub Option<IpAddr>);

impl FromRequestParts<AppState> for ClientAddress {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let forwarded = parts
            .headers
            .get_all("x-forwarded-for")
            .iter()
            .next_back()
            .and_then(|value| value.to_str().ok()?.rsplit(',').next()?.trim().parse().ok());
        if forwarded.is_some() && !state.config.trust_proxy_headers {
            static WARNED: std::sync::Once = std::sync::Once::new();
            WARNED.call_once(|| {
                tracing::warn!(
                    "X-Forwarded-For reçu mais ignoré : si l'API est derrière un reverse proxy, \
                     AETHERIUM_TRUST_PROXY_HEADERS=true distinguera les clients, sinon ils \
                     partagent le même blocage après des échecs de connexion"
                );
            });
        }
        let forwarded = forwarded.filter(|_| state.config.trust_proxy_headers);
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(peer)| peer.ip());
        Ok(Self(forwarded.or(peer)))
    }
}

pub fn bearer_token(headers: &HeaderMap) -> Result<&str, ApiError> {
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("en-tête Authorization: Bearer manquant"))?;
    value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .ok_or_else(|| ApiError::unauthorized("jeton Bearer absent"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn user(name: &str, roles: &[&str]) -> AuthUser {
        AuthUser {
            username: name.to_string(),
            name: name.to_string(),
            roles: roles.iter().map(ToString::to_string).collect(),
        }
    }

    fn account(name: &str, password: &str, roles: &[&str]) -> UserConfig {
        UserConfig {
            username: name.to_string(),
            password_hash: bcrypt::hash(password, 4).unwrap(),
            roles: roles.iter().map(ToString::to_string).collect(),
        }
    }

    #[test]
    fn issued_token_round_trip() {
        let config = Config::for_tests();
        let (token, expires_in) =
            issue_token(&config, &user("admin", &["admin"]), IdentitySource::Oidc).unwrap();
        let claims = verify_token(&config, &token).unwrap();
        assert_eq!(claims.sub, "admin");
        assert_eq!(claims.idp, IdentitySource::Oidc);
        assert_eq!(expires_in, config.jwt_ttl_secs);
        assert_eq!(claims.exp - claims.iat, 3600);
    }

    #[test]
    fn a_session_cannot_be_renewed_forever() {
        let mut config = Config::for_tests();
        config.session_max_secs = 7200;
        let (alice, now) = (user("alice", &["viewer"]), Utc::now().timestamp());
        let renew = |started: i64| {
            let (token, _) = sign(&config, &alice, IdentitySource::Oidc, started, now).unwrap();
            renew_token(&config, verify_token(&config, &token).unwrap())
        };
        // Une heure de session : renouvelée en entier.
        assert_eq!(renew(now - 60).unwrap().2, 3600);
        // Il ne reste que dix minutes : le jeton s'arrête avec la session.
        let left = renew(now - 6600).unwrap().2;
        assert!((590..=600).contains(&left), "{left}");
        // Session terminée.
        let mut expired = Claims {
            sub: "alice".into(),
            name: "alice".into(),
            roles: vec![],
            iss: ISSUER.into(),
            aud: AUDIENCE.into(),
            iat: now,
            exp: now + 60,
            auth_time: now - 7201,
            idp: IdentitySource::Oidc,
        };
        assert!(renew_token(&config, expired.clone()).is_err());
        // Ancien jeton sans `auth_time` : la session part de son émission.
        expired.auth_time = 0;
        assert!(renew_token(&config, expired).is_ok());
    }

    #[test]
    fn renewal_follows_the_current_configuration() {
        let mut config = Config::for_tests();
        config.users = vec![account("alice", "secret", &["admin"])];
        let session = |config: &Config| {
            let (token, _) =
                issue_token(config, &user("alice", &["admin"]), IdentitySource::Local).unwrap();
            verify_token(config, &token).unwrap()
        };
        config.users[0].roles = vec!["viewer".to_string()];
        let (renewed, _, _) = renew_token(&config, session(&config)).unwrap();
        assert_eq!(renewed.roles, ["viewer"]);
        config.users.clear();
        assert!(renew_token(&config, session(&config)).is_err());
    }

    #[test]
    fn passwords_are_checked_even_for_unknown_accounts() {
        let mut config = Config::for_tests();
        assert!(check_password(&config, "alice", "secret").is_none());
        config.users = vec![account("alice", "secret", &["admin"])];
        assert!(check_password(&config, "alice", "secret").is_some());
        assert!(check_password(&config, "alice", "faux").is_none());
        // Le mot de passe d'un autre compte n'ouvre pas un compte inconnu.
        assert!(check_password(&config, "bob", "secret").is_none());
    }

    #[test]
    fn a_session_never_carries_the_agent_role() {
        let config = Config::for_tests();
        let forged = user("alice", &["viewer", AGENT_ROLE]);
        let (token, _) = issue_token(&config, &forged, IdentitySource::Oidc).unwrap();
        assert_eq!(verify_token(&config, &token).unwrap().roles, ["viewer"]);
    }
}
