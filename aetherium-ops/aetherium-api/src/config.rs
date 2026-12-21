use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, bail};
use serde::Deserialize;

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: SocketAddr,
    pub jwt_secret: String,
    pub jwt_ttl_secs: u64,
    pub users: Vec<UserConfig>,
    pub write_roles: Vec<String>,
    pub cors_origins: Vec<String>,
    /// Moteur socle embarqué (spec + magasin + workers).
    pub socle: Option<SocleConfig>,
    /// Repli : socle externe relayé en proxy (SOCLE_URL + SOCLE_TOKEN).
    pub socle_remote: Option<UpstreamConfig>,
    pub coolify: Option<UpstreamConfig>,
    pub sentry: Option<UpstreamConfig>,
    pub prometheus: Option<UpstreamConfig>,
    pub grafana: Option<UpstreamConfig>,
    pub alertmanager: Option<UpstreamConfig>,
    pub coolify_database_url: Option<String>,
    pub coolify_team_id: Option<i64>,
    pub shinra_database_url: Option<String>,
    pub shinra_data_dir: Option<PathBuf>,
    pub web_dist: Option<PathBuf>,
    pub public_url: String,
    pub frontend_url: String,
    pub oidc: Option<OidcConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UserConfig {
    pub username: String,
    pub password_hash: String,
    #[serde(default = "default_roles")]
    pub roles: Vec<String>,
}

fn default_roles() -> Vec<String> {
    vec!["viewer".to_string()]
}

#[derive(Debug, Clone)]
pub struct UpstreamConfig {
    pub base_url: String,
    /// Jeton Bearer injecté côté serveur ; vide = amont sans authentification.
    pub token: String,
    /// Préfixe API de l'amont ("api/v1" pour socle/Coolify, "api" pour shinra).
    pub api_prefix: String,
}

/// Configuration du moteur socle embarqué.
#[derive(Debug, Clone)]
pub struct SocleConfig {
    /// Chemin du fichier de spécification YAML (`socle.yaml`).
    pub spec: PathBuf,
    pub database_url: String,
    /// Racine du dépôt pour les runners Ansible/kubectl.
    pub repo_root: PathBuf,
    /// Programmes autorisés (None = tout ce qui est dans le PATH).
    pub allowed_programs: Option<Vec<String>>,
    /// Variables d'environnement transmises aux runners.
    pub env_passthrough: Vec<String>,
    pub public_url: String,
    pub workers: usize,
    pub no_scheduler: bool,
}

#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub groups_claim: String,
    pub role_map: BTreeMap<String, String>,
    pub default_role: String,
    pub jwks_url: Option<String>,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let bind = env_or("AETHERIUM_BIND", "0.0.0.0:8080")
            .parse::<SocketAddr>()
            .context("AETHERIUM_BIND doit être une adresse socket valide")?;

        let jwt_secret = match std::env::var("AETHERIUM_JWT_SECRET") {
            Ok(secret) if !secret.trim().is_empty() => secret,
            _ if env_flag("AETHERIUM_DEV_INSECURE") => {
                tracing::warn!(
                    "AETHERIUM_DEV_INSECURE actif : secret JWT de développement utilisé"
                );
                "aetherium-dev-secret-change-me".to_string()
            }
            _ => bail!(
                "AETHERIUM_JWT_SECRET est requis (ou AETHERIUM_DEV_INSECURE=true pour le développement)"
            ),
        };

        let users_raw = env_or("AETHERIUM_USERS", "[]");
        let users: Vec<UserConfig> =
            serde_json::from_str(&users_raw).context("AETHERIUM_USERS doit être un JSON valide")?;
        if users.is_empty() {
            tracing::warn!("AETHERIUM_USERS est vide : aucune connexion ne sera possible");
        }
        for user in &users {
            if user.username.trim().is_empty() || user.password_hash.trim().is_empty() {
                bail!("AETHERIUM_USERS contient un utilisateur incomplet");
            }
        }

        let write_roles = env_list(
            "AETHERIUM_WRITE_ROLES",
            &["admin", "deployer", "operator", "approver"],
        );
        let cors_origins = env_list(
            "AETHERIUM_CORS_ORIGINS",
            &["http://localhost:5173", "http://127.0.0.1:5173"],
        );
        let public_url = env_or("AETHERIUM_PUBLIC_URL", "http://localhost:8080")
            .trim_end_matches('/')
            .to_string();
        let frontend_url = env_or("AETHERIUM_FRONTEND_URL", &public_url)
            .trim_end_matches('/')
            .to_string();
        let oidc = oidc_from_env(&public_url)?;
        let coolify_database_url = std::env::var("AETHERIUM_COOLIFY_DATABASE_URL")
            .ok()
            .or_else(|| std::env::var("COOLIFY_DATABASE_URL").ok())
            .or_else(|| std::env::var("DATABASE_URL").ok())
            .filter(|value| !value.trim().is_empty());
        let coolify_team_id = std::env::var("AETHERIUM_COOLIFY_TEAM_ID")
            .ok()
            .or_else(|| std::env::var("COOLIFY_TEAM_ID").ok())
            .and_then(|value| value.parse::<i64>().ok());

        Ok(Self {
            bind,
            jwt_secret,
            jwt_ttl_secs: env_or("AETHERIUM_JWT_TTL_SECS", "3600")
                .parse()
                .unwrap_or(3600),
            users,
            write_roles,
            cors_origins,
            socle: socle_from_env(),
            socle_remote: upstream_from_env(
                "SOCLE",
                "AETHERIUM_SOCLE_URL",
                "SOCLE_URL",
                "SOCLE_TOKEN",
                "AETHERIUM_SOCLE_TOKEN",
                "api/v1",
            ),
            coolify: upstream_from_env(
                "COOLIFY",
                "AETHERIUM_COOLIFY_URL",
                "COOLIFY_URL",
                "COOLIFY_TOKEN",
                "AETHERIUM_COOLIFY_TOKEN",
                "api/v1",
            ),
            sentry: sentry_from_env(),
            prometheus: Self::optional_token_upstream_from_env(
                "AETHERIUM_PROMETHEUS_URL",
                "PROMETHEUS_URL",
                "AETHERIUM_PROMETHEUS_TOKEN",
                "PROMETHEUS_TOKEN",
                "",
            ),
            grafana: Self::optional_token_upstream_from_env(
                "AETHERIUM_GRAFANA_URL",
                "GRAFANA_URL",
                "AETHERIUM_GRAFANA_TOKEN",
                "GRAFANA_TOKEN",
                "",
            ),
            alertmanager: Self::optional_token_upstream_from_env(
                "AETHERIUM_ALERTMANAGER_URL",
                "ALERTMANAGER_URL",
                "AETHERIUM_ALERTMANAGER_TOKEN",
                "ALERTMANAGER_TOKEN",
                "",
            ),
            coolify_database_url,
            coolify_team_id,
            shinra_database_url: std::env::var("AETHERIUM_SHINRA_DATABASE_URL")
                .ok()
                .or_else(|| std::env::var("SHINRA_DATABASE_URL").ok())
                .filter(|v| !v.trim().is_empty()),
            shinra_data_dir: std::env::var("AETHERIUM_SHINRA_DATA_DIR")
                .ok()
                .map(PathBuf::from),
            web_dist: std::env::var("AETHERIUM_WEB_DIST").ok().map(PathBuf::from),
            public_url,
            frontend_url,
            oidc,
        })
    }

    fn optional_token_upstream_from_env(
        primary_url: &str,
        fallback_url: &str,
        primary_token: &str,
        fallback_token: &str,
        api_prefix: &str,
    ) -> Option<UpstreamConfig> {
        let base_url = std::env::var(primary_url)
            .ok()
            .or_else(|| std::env::var(fallback_url).ok())?;
        if base_url.trim().is_empty() {
            return None;
        }
        let token = std::env::var(primary_token)
            .ok()
            .or_else(|| std::env::var(fallback_token).ok())
            .unwrap_or_default();
        Some(UpstreamConfig {
            base_url: base_url.trim_end_matches('/').to_string(),
            token,
            api_prefix: api_prefix.to_string(),
        })
    }
}

fn upstream_from_env(
    _name: &str,
    primary_url: &str,
    fallback_url: &str,
    primary_token: &str,
    fallback_token: &str,
    api_prefix: &str,
) -> Option<UpstreamConfig> {
    let base_url = std::env::var(primary_url)
        .ok()
        .or_else(|| std::env::var(fallback_url).ok())?;
    let token = std::env::var(primary_token)
        .ok()
        .or_else(|| std::env::var(fallback_token).ok())?;
    if base_url.trim().is_empty() || token.trim().is_empty() {
        return None;
    }
    Some(UpstreamConfig {
        base_url: base_url.trim_end_matches('/').to_string(),
        token,
        api_prefix: api_prefix.to_string(),
    })
}

/// Moteur socle embarqué : actif si `AETHERIUM_SOCLE_SPEC` pointe vers un
/// fichier de spec existant (ou `socle.yaml` présent à la racine de travail).
fn socle_from_env() -> Option<SocleConfig> {
    // `socle.yaml` vit à la racine du dépôt ; en dev local on cherche aussi
    // le dossier parent (aetherium-api/ est un sous-dossier du dépôt).
    let spec = match std::env::var("AETHERIUM_SOCLE_SPEC") {
        Ok(custom) => PathBuf::from(custom),
        Err(_) => ["socle.yaml", "../socle.yaml"]
            .iter()
            .map(PathBuf::from)
            .find(|p| p.exists())
            .unwrap_or_else(|| PathBuf::from("socle.yaml")),
    };
    if !spec.exists() {
        return None;
    }
    let repo_root = std::env::var("AETHERIUM_SOCLE_REPO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    Some(SocleConfig {
        spec,
        database_url: env_or("AETHERIUM_SOCLE_DATABASE_URL", "sqlite:socle.db?mode=rwc"),
        repo_root,
        allowed_programs: std::env::var("AETHERIUM_SOCLE_PROGRAMS")
            .ok()
            .map(|v| {
                v.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .filter(|v: &Vec<String>| !v.is_empty()),
        env_passthrough: env_list("AETHERIUM_SOCLE_ENV_PASSTHROUGH", &[]),
        public_url: env_or("AETHERIUM_SOCLE_PUBLIC_URL", ""),
        workers: env_or("AETHERIUM_SOCLE_WORKERS", "2")
            .parse()
            .unwrap_or(2)
            .max(1),
        no_scheduler: env_flag("AETHERIUM_SOCLE_NO_SCHEDULER"),
    })
}

fn sentry_from_env() -> Option<UpstreamConfig> {
    let base_url = std::env::var("AETHERIUM_SENTRY_URL")
        .ok()
        .or_else(|| std::env::var("SENTRY_URL").ok())?;
    if base_url.trim().is_empty() {
        return None;
    }
    let token = std::env::var("AETHERIUM_SENTRY_TOKEN")
        .ok()
        .or_else(|| std::env::var("SENTRY_TOKEN").ok())
        .unwrap_or_default();
    Some(UpstreamConfig {
        base_url: base_url.trim_end_matches('/').to_string(),
        token,
        api_prefix: "api".to_string(),
    })
}

fn oidc_from_env(public_url: &str) -> anyhow::Result<Option<OidcConfig>> {
    let issuer = match std::env::var("AETHERIUM_OIDC_ISSUER") {
        Ok(value) if !value.trim().is_empty() => value.trim().trim_end_matches('/').to_string(),
        _ => return Ok(None),
    };
    let client_id = env_or("AETHERIUM_OIDC_CLIENT_ID", "");
    let client_secret = env_or("AETHERIUM_OIDC_CLIENT_SECRET", "");
    if client_id.trim().is_empty() {
        bail!("AETHERIUM_OIDC_CLIENT_ID est requis quand AETHERIUM_OIDC_ISSUER est défini");
    }
    if client_secret.trim().is_empty() {
        bail!("AETHERIUM_OIDC_CLIENT_SECRET est requis quand AETHERIUM_OIDC_ISSUER est défini");
    }
    let redirect_uri = env_or(
        "AETHERIUM_OIDC_REDIRECT_URI",
        &format!("{public_url}/api/auth/oidc/callback"),
    )
    .trim()
    .to_string();
    let mut scopes = env_or("AETHERIUM_OIDC_SCOPES", "openid profile email")
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|scope| !scope.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    if !scopes.iter().any(|scope| scope == "openid") {
        scopes.insert(0, "openid".to_string());
    }
    let role_map = match std::env::var("AETHERIUM_OIDC_ROLE_MAP") {
        Ok(raw) if !raw.trim().is_empty() => serde_json::from_str::<BTreeMap<String, String>>(&raw)
            .context("AETHERIUM_OIDC_ROLE_MAP doit être un objet JSON {\"groupe\": \"role\"}")?,
        _ => BTreeMap::new(),
    };
    let default_role = env_or("AETHERIUM_OIDC_DEFAULT_ROLE", "viewer");
    Ok(Some(OidcConfig {
        issuer,
        client_id,
        client_secret,
        redirect_uri,
        scopes,
        groups_claim: env_or("AETHERIUM_OIDC_GROUPS_CLAIM", "groups"),
        role_map,
        default_role,
        jwks_url: std::env::var("AETHERIUM_OIDC_JWKS_URL")
            .ok()
            .filter(|value| !value.trim().is_empty()),
    }))
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn env_flag(key: &str) -> bool {
    matches!(
        std::env::var(key).as_deref(),
        Ok("1" | "true" | "TRUE" | "yes")
    )
}

fn env_list(key: &str, default: &[&str]) -> Vec<String> {
    std::env::var(key)
        .ok()
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_string)
                .collect()
        })
        .filter(|items: &Vec<String>| !items.is_empty())
        .unwrap_or_else(|| default.iter().map(|item| (*item).to_string()).collect())
}
