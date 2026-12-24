//! Authentification : jetons d'API (`socle_pat_…`, stockés hachés) et jetons
//! OIDC (Entra ID, Keycloak, Okta, Google…) vérifiés contre les clés JWKS du
//! fournisseur. Les groupes du jeton OIDC sont mappés sur les équipes de
//! `socle.yaml`, qui portent les rôles.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::Value;
use socle_core::rbac::{self, Principal, PrincipalKind};
use tokio::sync::RwLock;

use crate::engine::Engine;
use crate::error::{Error, Result};

#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub audience: String,
    /// URL JWKS ; découverte via `/.well-known/openid-configuration` si absente.
    pub jwks_url: Option<String>,
    pub groups_claim: String,
    pub subject_claim: String,
}

const KEYS_TTL: Duration = Duration::from_secs(600);
/// Un jeton forgé porte une clé inconnue : il ne doit pas provoquer une
/// requête au fournisseur à chaque appel.
const REFRESH_PAUSE: Duration = Duration::from_secs(30);

struct KeyCache {
    fetched: Option<Instant>,
    attempted: Option<Instant>,
    keys: JwkSet,
}

pub struct OidcVerifier {
    cfg: OidcConfig,
    http: reqwest::Client,
    cache: RwLock<KeyCache>,
}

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

impl OidcVerifier {
    pub fn new(cfg: OidcConfig) -> Self {
        Self {
            cfg,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap_or_default(),
            cache: RwLock::new(KeyCache {
                fetched: None,
                attempted: None,
                keys: JwkSet { keys: Vec::new() },
            }),
        }
    }

    async fn jwks_url(&self) -> Result<String> {
        if let Some(u) = &self.cfg.jwks_url {
            return Ok(u.clone());
        }
        let discovery = format!(
            "{}/.well-known/openid-configuration",
            self.cfg.issuer.trim_end_matches('/')
        );
        let doc: Value = self
            .http
            .get(&discovery)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|e| Error::internal(format!("découverte OIDC impossible : {e}")))?
            .json()
            .await
            .map_err(|e| Error::internal(format!("document OIDC illisible : {e}")))?;
        doc.get("jwks_uri")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| Error::internal("jwks_uri absent du document de découverte OIDC"))
    }

    /// Clé de signature `kid`. Une clé déjà connue reste utilisable quand le
    /// fournisseur ne répond pas.
    async fn signing_key(&self, kid: &str) -> Result<Jwk> {
        let unknown = || Error::Unauthenticated("clé de signature inconnue".into());
        let known = {
            let mut cache = self.cache.write().await;
            let known = cache.keys.find(kid).cloned();
            let recent = |at: Option<Instant>, max| at.is_some_and(|t| t.elapsed() < max);
            if recent(cache.fetched, KEYS_TTL) && known.is_some() {
                return known.ok_or_else(unknown);
            }
            if cache.fetched.is_some() && recent(cache.attempted, REFRESH_PAUSE) {
                return known.ok_or_else(unknown);
            }
            cache.attempted = Some(Instant::now());
            known
        };
        match self.refresh().await {
            Ok(()) => self
                .cache
                .read()
                .await
                .keys
                .find(kid)
                .cloned()
                .ok_or_else(unknown),
            Err(e) => known.ok_or(e),
        }
    }

    async fn refresh(&self) -> Result<()> {
        let url = self.jwks_url().await?;
        let keys: JwkSet = self
            .http
            .get(&url)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|e| Error::internal(format!("JWKS injoignable : {e}")))?
            .json()
            .await
            .map_err(|e| Error::internal(format!("JWKS illisible : {e}")))?;
        let mut cache = self.cache.write().await;
        cache.keys = keys;
        cache.fetched = Some(Instant::now());
        Ok(())
    }

    /// Vérifie signature, émetteur, audience et validité ; renvoie le sujet
    /// et les groupes.
    pub async fn verify(&self, token: &str) -> Result<(String, Vec<String>)> {
        let header = jsonwebtoken::decode_header(token)
            .map_err(|_| Error::Unauthenticated("jeton malformé".into()))?;
        if !ALLOWED_ALGS.contains(&header.alg) {
            return Err(Error::Unauthenticated(
                "algorithme de signature refusé".into(),
            ));
        }
        let kid = header
            .kid
            .clone()
            .ok_or_else(|| Error::Unauthenticated("jeton sans identifiant de clé".into()))?;
        let jwk = self.signing_key(&kid).await?;
        let key = DecodingKey::from_jwk(&jwk)
            .map_err(|_| Error::Unauthenticated("clé de signature inutilisable".into()))?;
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[self.cfg.issuer.as_str()]);
        validation.set_audience(&[self.cfg.audience.as_str()]);
        validation.leeway = 60;
        let data = jsonwebtoken::decode::<Value>(token, &key, &validation)
            .map_err(|e| Error::Unauthenticated(format!("jeton refusé : {e}")))?;
        let claims = data.claims;
        let subject = claims
            .get(&self.cfg.subject_claim)
            .and_then(Value::as_str)
            .or_else(|| claims.get("sub").and_then(Value::as_str))
            .ok_or_else(|| Error::Unauthenticated("sujet absent du jeton".into()))?
            .to_string();
        let groups = claims
            .get(&self.cfg.groups_claim)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        Ok((subject, groups))
    }
}

/// Claims du JWT de la passerelle Aetherium (HS256, secret partagé).
#[derive(Debug, serde::Deserialize)]
struct GatewayClaims {
    sub: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    roles: Vec<String>,
}

pub struct Authenticator {
    engine: Arc<Engine>,
    oidc: Option<OidcVerifier>,
    /// Secret JWT de la passerelle Aetherium : les jetons de console sont
    /// acceptés et leurs `roles` servent de groupes IdP pour résoudre les
    /// équipes déclarées dans `socle.yaml`.
    gateway_secret: Option<String>,
    gateway_role_teams: RoleTeams,
}

/// Rôles des jetons de la passerelle → équipes de `socle.yaml`.
pub type RoleTeams = BTreeMap<String, Vec<String>>;

fn default_role_teams() -> RoleTeams {
    [
        ("admin", "platform"),
        ("operator", "sre"),
        ("approver", "sre"),
        ("deployer", "secops"),
        ("viewer", "audit"),
    ]
    .into_iter()
    .map(|(role, team)| (role.to_string(), vec![team.to_string()]))
    .collect()
}

impl Authenticator {
    pub fn new(engine: Arc<Engine>, oidc: Option<OidcConfig>) -> Self {
        Self {
            engine,
            oidc: oidc.map(OidcVerifier::new),
            gateway_secret: None,
            gateway_role_teams: RoleTeams::new(),
        }
    }

    /// Accepte aussi les jetons de console signés avec `secret`. `role_teams`
    /// remplace la correspondance par défaut entre rôles et équipes.
    #[must_use]
    pub fn with_gateway_jwt(mut self, secret: String, role_teams: Option<RoleTeams>) -> Self {
        self.gateway_secret = Some(secret);
        self.gateway_role_teams = role_teams.unwrap_or_else(default_role_teams);
        self
    }

    pub fn oidc_enabled(&self) -> bool {
        self.oidc.is_some()
    }

    /// Vérifie un jeton JWT Aetherium (HS256) et le traduit en principal socle.
    fn verify_gateway_jwt(&self, token: &str) -> Result<Principal> {
        let secret = self
            .gateway_secret
            .as_deref()
            .ok_or_else(|| Error::Unauthenticated("jeton de passerelle non configuré".into()))?;
        let mut validation = jsonwebtoken::Validation::new(Algorithm::HS256);
        validation.set_issuer(&["aetherium-api"]);
        validation.set_audience(&["aetherium-console"]);
        validation.leeway = 30;
        let data = jsonwebtoken::decode::<GatewayClaims>(
            token,
            &jsonwebtoken::DecodingKey::from_secret(secret.as_bytes()),
            &validation,
        )
        .map_err(|e| Error::Unauthenticated(format!("jeton passerelle refusé : {e}")))?;
        let claims = data.claims;
        let display = if claims.name.is_empty() {
            claims.sub.clone()
        } else {
            claims.name
        };
        let spec = self.engine.spec();
        // Les rôles Aetherium jouent le rôle des groupes IdP : les équipes de
        // socle.yaml peuvent les référencer via `idp_groups`.
        let mut teams = rbac::resolve_teams(&spec, &claims.sub, &claims.roles);
        for role in &claims.roles {
            if spec.teams.contains_key(role) {
                teams.insert(role.clone());
            }
            if let Some(mapped) = self.gateway_role_teams.get(role) {
                for team in mapped {
                    if spec.teams.contains_key(team) {
                        teams.insert(team.clone());
                    }
                }
            }
        }
        Ok(Principal {
            display_name: display,
            teams,
            id: claims.sub,
            kind: PrincipalKind::User,
        })
    }

    /// Authentifie l'en-tête `Authorization: Bearer …`.
    pub async fn authenticate(&self, authorization: Option<&str>) -> Result<Principal> {
        let token = authorization
            .and_then(|h| {
                h.strip_prefix("Bearer ")
                    .or_else(|| h.strip_prefix("bearer "))
            })
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                Error::Unauthenticated("en-tête Authorization: Bearer manquant".into())
            })?;
        if token.starts_with("socle_pat_") {
            return self.engine.authenticate_token(token).await;
        }
        if self.gateway_secret.is_some()
            && let Ok(principal) = self.verify_gateway_jwt(token)
        {
            return Ok(principal);
        }
        let verifier = self.oidc.as_ref().ok_or_else(|| {
            Error::Unauthenticated("OIDC non configuré : utilisez un jeton d'API".into())
        })?;
        let (subject, groups) = verifier.verify(token).await?;
        let spec = self.engine.spec();
        Ok(Principal {
            display_name: subject.clone(),
            teams: rbac::resolve_teams(&spec, &subject, &groups),
            id: subject,
            kind: PrincipalKind::User,
        })
    }
}
