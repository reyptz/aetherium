use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use serde::Deserialize;
use url::Url;

/// Longueur minimale d'un secret partagé (256 bits en hexadécimal en font 64).
const MIN_SECRET_LEN: usize = 32;

/// Hash bcrypt du compte `admin` / `admin` fourni par les `.env.example` : il
/// est public, donc toléré seulement en développement local.
const EXAMPLE_PASSWORD_HASH: &str = "$2b$12$IfhjV1MeO5Xo8MawOPlMLuDYh/UvtY.WljHRtqwSpmqXyVJHnPWa2";

const SECRET_HINT: &str = "générez-en un avec « openssl rand -hex 32 »";

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: SocketAddr,
    /// Écoute séparée pour `/metrics` (aucune si absente) : les métriques ne
    /// passent jamais par le point d'entrée public.
    pub metrics_bind: Option<SocketAddr>,
    pub jwt_secret: String,
    pub jwt_ttl_secs: u64,
    /// Durée maximale d'une session, rafraîchissements compris.
    pub session_max_secs: u64,
    pub login: LoginPolicy,
    /// Lire l'adresse du client dans `X-Forwarded-For` (API derrière un
    /// reverse proxy, et joignable uniquement par lui).
    pub trust_proxy_headers: bool,
    pub users: Vec<UserConfig>,
    pub write_roles: Vec<String>,
    pub cors_origins: Vec<String>,
    /// Moteur socle embarqué (spec + magasin + workers).
    pub socle: Option<SocleConfig>,
    /// Repli : socle externe relayé en proxy (SOCLE_URL + SOCLE_TOKEN).
    pub socle_remote: Option<UpstreamConfig>,
    pub sentry: Option<UpstreamConfig>,
    pub prometheus: Option<UpstreamConfig>,
    pub grafana: Option<UpstreamConfig>,
    pub alertmanager: Option<UpstreamConfig>,
    /// Base MongoDB unique (socle et Shinra), en replica set.
    pub mongodb_url: Option<String>,
    pub shinra: ShinraConfig,
    pub web_dist: Option<PathBuf>,
    pub public_url: String,
    pub frontend_url: String,
    pub oidc: Option<OidcConfig>,
}

/// Blocage temporaire des connexions locales après des échecs répétés.
#[derive(Debug, Clone, Copy)]
pub struct LoginPolicy {
    /// Échecs tolérés pour un même compte depuis une même adresse.
    pub max_failures: u32,
    /// Premier blocage ; il double à chaque récidive.
    pub lock: Duration,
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
    /// Préfixe API de l'amont ("api/v1" pour socle).
    pub api_prefix: String,
}

/// Configuration du moteur socle embarqué.
#[derive(Debug, Clone)]
pub struct SocleConfig {
    /// Chemin du fichier de spécification YAML (`socle.yaml`).
    pub spec: PathBuf,
    /// URL MongoDB (identique à `Config::mongodb_url`).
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
    /// Correspondance rôles JWT → équipes socle (`None` = celle par défaut).
    pub role_teams: Option<BTreeMap<String, Vec<String>>>,
    /// Clé du coffre des entrées de stack (valeurs saisies dans la console).
    /// Sans clé, la console ne peut rien enregistrer : jamais de repli en clair.
    pub secrets: Option<Arc<socle::vault::Cipher>>,
}

/// Configuration du moteur Shinra embarqué.
#[derive(Debug, Clone, Default)]
pub struct ShinraConfig {
    /// Dossier des fichiers déposés dans les leurres SMB (`None` = volume du
    /// moteur de conteneurs).
    pub data_dir: Option<PathBuf>,
    /// `docker` (défaut) ou `podman`.
    pub runtime: Option<String>,
    /// Créer les conteneurs des leurres SMB, SSH et HTTP.
    pub auto_provision: bool,
    /// Images des leurres, par type ; celles par défaut sinon.
    pub images: BTreeMap<String, String>,
    /// Jeton de l'agent eBPF : il ne donne accès qu'à l'ingestion.
    pub agent_token: Option<String>,
    /// Suppression automatique des événements après ce délai (`None` = jamais).
    pub event_retention: Option<Duration>,
}

#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub groups_claim: String,
    pub username_claim: Option<String>,
    pub role_map: BTreeMap<String, String>,
    pub default_role: String,
    pub jwks_url: Option<String>,
}

/// Source des variables de configuration : l'environnement du processus, ou
/// une table dans les tests.
struct Env<'a>(&'a dyn Fn(&str) -> Option<String>);

impl Env<'_> {
    /// Valeur non vide : docker compose transmet une chaîne vide pour une
    /// variable absente.
    fn get(&self, key: &str) -> Option<String> {
        (self.0)(key).filter(|value| !value.trim().is_empty())
    }

    /// Première variable définie, dans l'ordre donné.
    fn first(&self, keys: &[&str]) -> Option<String> {
        keys.iter().find_map(|key| self.get(key))
    }

    fn or(&self, key: &str, default: &str) -> String {
        self.get(key).unwrap_or_else(|| default.to_string())
    }

    fn path(&self, key: &str) -> Option<PathBuf> {
        self.get(key).map(PathBuf::from)
    }

    /// Valeur convertie ; une valeur invalide arrête le démarrage au lieu
    /// d'être remplacée en silence par la valeur par défaut.
    fn parse<T>(&self, key: &str, default: T) -> anyhow::Result<T>
    where
        T: FromStr,
        T::Err: std::fmt::Display,
    {
        match self.get(key) {
            None => Ok(default),
            Some(raw) => raw
                .trim()
                .parse()
                .map_err(|e| anyhow::anyhow!("{key} : valeur « {raw} » invalide ({e})")),
        }
    }

    fn in_range(
        &self,
        key: &str,
        default: u64,
        range: std::ops::RangeInclusive<u64>,
    ) -> anyhow::Result<u64> {
        let value = self.parse(key, default)?;
        if !range.contains(&value) {
            bail!(
                "{key} doit être compris entre {} et {} (reçu : {value})",
                range.start(),
                range.end()
            );
        }
        Ok(value)
    }

    fn flag(&self, key: &str, default: bool) -> anyhow::Result<bool> {
        match self.get(key).map(|v| v.trim().to_ascii_lowercase()) {
            None => Ok(default),
            Some(v) if ["1", "true", "yes", "on"].contains(&v.as_str()) => Ok(true),
            Some(v) if ["0", "false", "no", "off"].contains(&v.as_str()) => Ok(false),
            Some(v) => bail!("{key} : « {v} » n'est pas un booléen (true ou false)"),
        }
    }

    fn list(&self, key: &str, default: &[&str]) -> Vec<String> {
        self.get(key)
            .map(|value| split_list(&value))
            .filter(|items| !items.is_empty())
            .unwrap_or_else(|| default.iter().map(|item| (*item).to_string()).collect())
    }
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

/// Refuse un secret publié dans le dépôt, trop court ou trop prévisible.
fn check_secret(name: &str, value: &str) -> anyhow::Result<()> {
    let value = value.trim();
    let lower = value.to_ascii_lowercase();
    if ["change-me", "changeme", "change_me", "example"]
        .iter()
        .any(|marker| lower.contains(marker))
    {
        bail!("{name} est une valeur d'exemple, connue de tous : {SECRET_HINT}");
    }
    if value.len() < MIN_SECRET_LEN {
        bail!(
            "{name} est trop court ({} caractères, {MIN_SECRET_LEN} au minimum) : {SECRET_HINT}",
            value.len()
        );
    }
    if value.chars().collect::<BTreeSet<_>>().len() < 8 {
        bail!("{name} est trop prévisible (presque toujours les mêmes caractères) : {SECRET_HINT}");
    }
    Ok(())
}

/// Secret aléatoire de 256 bits.
fn random_secret() -> anyhow::Result<String> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| anyhow::anyhow!("aléa système indisponible : {e}"))?;
    Ok(hex::encode(raw))
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        Self::load(&|key| std::env::var(key).ok())
    }

    fn load(source: &dyn Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let env = Env(source);
        let bind = env
            .or("AETHERIUM_BIND", "127.0.0.1:8080")
            .parse::<SocketAddr>()
            .context("AETHERIUM_BIND doit être une adresse socket valide (ex. 127.0.0.1:8080)")?;
        let metrics_bind = env
            .get("AETHERIUM_METRICS_BIND")
            .map(|raw| raw.parse::<SocketAddr>())
            .transpose()
            .context("AETHERIUM_METRICS_BIND doit être une adresse socket valide")?;
        let dev_insecure = env.flag("AETHERIUM_DEV_INSECURE", false)?;

        let jwt_secret = match env.get("AETHERIUM_JWT_SECRET") {
            Some(secret) => {
                check_secret("AETHERIUM_JWT_SECRET", &secret)?;
                secret
            }
            None if dev_insecure => {
                tracing::warn!(
                    "AETHERIUM_JWT_SECRET absent : secret aléatoire tiré pour ce démarrage, \
                     les sessions ne survivront pas à un redémarrage"
                );
                random_secret()?
            }
            None => bail!(
                "AETHERIUM_JWT_SECRET est requis : {SECRET_HINT} \
                 (ou AETHERIUM_DEV_INSECURE=true pour un poste de développement)"
            ),
        };

        let users = users_from_env(&env, &bind, dev_insecure)?;
        let public_url = env
            .or("AETHERIUM_PUBLIC_URL", "http://localhost:8080")
            .trim_end_matches('/')
            .to_string();
        Url::parse(&public_url).context("AETHERIUM_PUBLIC_URL doit être une URL complète")?;
        let frontend_url = env
            .or("AETHERIUM_FRONTEND_URL", &public_url)
            .trim_end_matches('/')
            .to_string();
        let oidc = oidc_from_env(&env, &public_url)?;
        if users.is_empty() && oidc.is_none() {
            tracing::warn!(
                "ni AETHERIUM_USERS ni OIDC : aucune connexion à la console ne sera possible"
            );
        }
        let mongodb_url = env.get("AETHERIUM_MONGODB_URL");
        if mongodb_url.is_none() {
            tracing::warn!(
                "AETHERIUM_MONGODB_URL n'est pas défini : socle et Shinra restent indisponibles"
            );
        }
        let jwt_ttl_secs = env.in_range("AETHERIUM_JWT_TTL_SECS", 3600, 60..=86_400)?;

        Ok(Self {
            bind,
            metrics_bind,
            jwt_secret,
            jwt_ttl_secs,
            session_max_secs: env
                .in_range("AETHERIUM_SESSION_MAX_SECS", 43_200, 60..=2_592_000)?
                .max(jwt_ttl_secs),
            login: LoginPolicy {
                max_failures: u32::try_from(env.in_range(
                    "AETHERIUM_LOGIN_MAX_FAILURES",
                    5,
                    1..=100,
                )?)?,
                lock: Duration::from_secs(env.in_range(
                    "AETHERIUM_LOGIN_LOCK_SECS",
                    60,
                    1..=3600,
                )?),
            },
            trust_proxy_headers: env.flag("AETHERIUM_TRUST_PROXY_HEADERS", false)?,
            users,
            write_roles: env.list(
                "AETHERIUM_WRITE_ROLES",
                &["admin", "deployer", "operator", "approver"],
            ),
            cors_origins: env.list(
                "AETHERIUM_CORS_ORIGINS",
                &["http://localhost:5173", "http://127.0.0.1:5173"],
            ),
            socle: match &mongodb_url {
                Some(url) => socle_from_env(&env, url)?,
                None => None,
            },
            socle_remote: upstream(
                &env,
                ["AETHERIUM_SOCLE_URL", "SOCLE_URL"],
                ["AETHERIUM_SOCLE_TOKEN", "SOCLE_TOKEN"],
                "api/v1",
            )
            .filter(|remote| !remote.token.trim().is_empty()),
            sentry: upstream(
                &env,
                ["AETHERIUM_SENTRY_URL", "SENTRY_URL"],
                ["AETHERIUM_SENTRY_TOKEN", "SENTRY_TOKEN"],
                "api",
            ),
            prometheus: upstream(
                &env,
                ["AETHERIUM_PROMETHEUS_URL", "PROMETHEUS_URL"],
                ["AETHERIUM_PROMETHEUS_TOKEN", "PROMETHEUS_TOKEN"],
                "",
            ),
            grafana: upstream(
                &env,
                ["AETHERIUM_GRAFANA_URL", "GRAFANA_URL"],
                ["AETHERIUM_GRAFANA_TOKEN", "GRAFANA_TOKEN"],
                "",
            ),
            alertmanager: upstream(
                &env,
                ["AETHERIUM_ALERTMANAGER_URL", "ALERTMANAGER_URL"],
                ["AETHERIUM_ALERTMANAGER_TOKEN", "ALERTMANAGER_TOKEN"],
                "",
            ),
            mongodb_url,
            shinra: shinra_from_env(&env)?,
            web_dist: env.path("AETHERIUM_WEB_DIST"),
            public_url,
            frontend_url,
            oidc,
        })
    }
}

/// Utilisateurs locaux. Un hash illisible arrête le démarrage : le compte
/// refuserait sinon tous les mots de passe, sans explication.
fn users_from_env(
    env: &Env,
    bind: &SocketAddr,
    dev_insecure: bool,
) -> anyhow::Result<Vec<UserConfig>> {
    let users: Vec<UserConfig> = serde_json::from_str(&env.or("AETHERIUM_USERS", "[]"))
        .context("AETHERIUM_USERS doit être un tableau JSON valide")?;
    let mut seen = BTreeSet::new();
    for user in &users {
        let name = user.username.trim();
        if name.is_empty() || user.password_hash.trim().is_empty() {
            bail!("AETHERIUM_USERS contient un utilisateur incomplet");
        }
        if !seen.insert(name.to_string()) {
            bail!("AETHERIUM_USERS déclare deux fois « {name} »");
        }
        if user.password_hash.parse::<bcrypt::HashParts>().is_err() {
            bail!(
                "AETHERIUM_USERS : le hash de « {name} » n'est pas un hash bcrypt \
                 (vérifiez que les « $ » n'ont pas été interprétés par le shell)"
            );
        }
        if user.password_hash == EXAMPLE_PASSWORD_HASH {
            if !bind.ip().is_loopback() && !dev_insecure {
                bail!(
                    "le compte d'exemple « {name} » (mot de passe public) est refusé quand l'API \
                     écoute sur {bind} : mettez AETHERIUM_BIND=127.0.0.1:{} pour un usage local, \
                     ou changez son mot de passe dans AETHERIUM_USERS pour l'exposer",
                    bind.port()
                );
            }
            tracing::warn!(
                utilisateur = name,
                "compte d'exemple actif, son mot de passe est public : développement local uniquement"
            );
        }
    }
    Ok(users)
}

fn upstream(
    env: &Env,
    urls: [&str; 2],
    tokens: [&str; 2],
    api_prefix: &str,
) -> Option<UpstreamConfig> {
    Some(UpstreamConfig {
        base_url: env.first(&urls)?.trim().trim_end_matches('/').to_string(),
        token: env.first(&tokens).unwrap_or_default(),
        api_prefix: api_prefix.to_string(),
    })
}

/// Moteur socle embarqué : actif si `AETHERIUM_SOCLE_SPEC` est défini, ou si
/// un `socle.yaml` est présent à la racine de travail.
fn socle_from_env(env: &Env, mongodb_url: &str) -> anyhow::Result<Option<SocleConfig>> {
    // `socle.yaml` vit à la racine du dépôt ; en dev local on cherche aussi
    // le dossier parent (aetherium-api/ est un sous-dossier du dépôt).
    let spec = match env.path("AETHERIUM_SOCLE_SPEC") {
        Some(custom) if !custom.exists() => bail!(
            "AETHERIUM_SOCLE_SPEC : « {} » est introuvable",
            custom.display()
        ),
        Some(custom) => Some(custom),
        None => ["socle.yaml", "../socle.yaml"]
            .iter()
            .map(PathBuf::from)
            .find(|path| path.exists()),
    };
    let Some(spec) = spec else {
        return Ok(None);
    };
    let role_teams = env
        .get("AETHERIUM_SOCLE_ROLE_TEAMS")
        .map(|raw| serde_json::from_str(&raw))
        .transpose()
        .context("AETHERIUM_SOCLE_ROLE_TEAMS doit être un objet JSON {\"rôle\": [\"équipe\"]}")?;
    Ok(Some(SocleConfig {
        spec,
        database_url: mongodb_url.to_string(),
        repo_root: env
            .path("AETHERIUM_SOCLE_REPO_ROOT")
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from(".")),
        allowed_programs: env
            .get("AETHERIUM_SOCLE_PROGRAMS")
            .map(|value| split_list(&value))
            .filter(|programs| !programs.is_empty()),
        env_passthrough: env.list("AETHERIUM_SOCLE_ENV_PASSTHROUGH", &[]),
        public_url: env.or("AETHERIUM_SOCLE_PUBLIC_URL", ""),
        workers: usize::try_from(env.in_range("AETHERIUM_SOCLE_WORKERS", 2, 1..=64)?)?,
        no_scheduler: env.flag("AETHERIUM_SOCLE_NO_SCHEDULER", false)?,
        role_teams,
        secrets: socle_secrets(env)?,
    }))
}

/// Clé du coffre des entrées de stack : 32 octets en hexadécimal ou en
/// base64, dans `AETHERIUM_SOCLE_SECRETS_KEY` ou dans le fichier désigné par
/// `AETHERIUM_SOCLE_SECRETS_KEY_FILE` (secret Docker ou Kubernetes). Une clé
/// invalide arrête le démarrage.
fn socle_secrets(env: &Env) -> anyhow::Result<Option<Arc<socle::vault::Cipher>>> {
    const KEY: &str = "AETHERIUM_SOCLE_SECRETS_KEY";
    const FILE: &str = "AETHERIUM_SOCLE_SECRETS_KEY_FILE";
    let inline = env.get(KEY);
    let file = env.path(FILE);
    socle::vault::Cipher::from_sources(inline.as_deref(), file.as_deref(), (KEY, FILE))
        .map(|c| c.map(Arc::new))
        .map_err(anyhow::Error::msg)
}

fn shinra_from_env(env: &Env) -> anyhow::Result<ShinraConfig> {
    let agent_token = env.get("AETHERIUM_SHINRA_AGENT_TOKEN");
    if let Some(token) = &agent_token {
        check_secret("AETHERIUM_SHINRA_AGENT_TOKEN", token)?;
    }
    let days = env.in_range("AETHERIUM_SHINRA_EVENT_RETENTION_DAYS", 0, 0..=3650)?;
    Ok(ShinraConfig {
        data_dir: env.path("AETHERIUM_SHINRA_DATA_DIR"),
        runtime: env.get("SHINRA_RUNTIME"),
        auto_provision: env.flag("SHINRA_AUTO_PROVISION", true)?,
        images: [
            ("smb", "SHINRA_IMAGE_SMB"),
            ("ssh", "SHINRA_IMAGE_SSH"),
            ("http", "SHINRA_IMAGE_HTTP"),
        ]
        .into_iter()
        .filter_map(|(kind, key)| Some((kind.to_string(), env.get(key)?)))
        .collect(),
        agent_token,
        event_retention: (days > 0).then(|| Duration::from_secs(days * 86_400)),
    })
}

fn oidc_from_env(env: &Env, public_url: &str) -> anyhow::Result<Option<OidcConfig>> {
    let Some(issuer) = env.get("AETHERIUM_OIDC_ISSUER") else {
        return Ok(None);
    };
    let required = |key: &str| {
        env.get(key)
            .with_context(|| format!("{key} est requis quand AETHERIUM_OIDC_ISSUER est défini"))
    };
    let client_id = required("AETHERIUM_OIDC_CLIENT_ID")?;
    let client_secret = required("AETHERIUM_OIDC_CLIENT_SECRET")?;
    let redirect_uri = env
        .or(
            "AETHERIUM_OIDC_REDIRECT_URI",
            &format!("{public_url}/api/auth/oidc/callback"),
        )
        .trim()
        .to_string();
    Url::parse(&redirect_uri).context("AETHERIUM_OIDC_REDIRECT_URI doit être une URL complète")?;
    let mut scopes = env
        .or("AETHERIUM_OIDC_SCOPES", "openid profile email")
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|scope| !scope.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    if !scopes.iter().any(|scope| scope == "openid") {
        scopes.insert(0, "openid".to_string());
    }
    let role_map = env
        .get("AETHERIUM_OIDC_ROLE_MAP")
        .map(|raw| serde_json::from_str::<BTreeMap<String, String>>(&raw))
        .transpose()
        .context("AETHERIUM_OIDC_ROLE_MAP doit être un objet JSON {\"groupe\": \"role\"}")?
        .unwrap_or_default();
    Ok(Some(OidcConfig {
        issuer: issuer.trim().trim_end_matches('/').to_string(),
        client_id,
        client_secret,
        redirect_uri,
        scopes,
        groups_claim: env.or("AETHERIUM_OIDC_GROUPS_CLAIM", "groups"),
        username_claim: env.get("AETHERIUM_OIDC_USERNAME_CLAIM"),
        role_map,
        default_role: env.or("AETHERIUM_OIDC_DEFAULT_ROLE", "viewer"),
        jwks_url: env.get("AETHERIUM_OIDC_JWKS_URL"),
    }))
}

#[cfg(test)]
impl Config {
    /// Configuration de test : aucune intégration, un secret aléatoire.
    #[allow(clippy::unwrap_used)]
    pub fn for_tests() -> Self {
        Self::load(&|key| (key == "AETHERIUM_DEV_INSECURE").then(|| "true".to_string())).unwrap()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const STRONG: &str = "b7f3a91c55e2d40886fa17c3e9d2645b01c8aa7f3e90d1b2";

    fn load(vars: &[(&str, &str)]) -> anyhow::Result<Config> {
        Config::load(&|key| {
            vars.iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| (*value).to_string())
        })
    }

    fn refusal(vars: &[(&str, &str)]) -> String {
        format!("{:#}", load(vars).unwrap_err())
    }

    fn example_user() -> String {
        format!(
            r#"[{{"username":"admin","password_hash":"{EXAMPLE_PASSWORD_HASH}","roles":["admin"]}}]"#
        )
    }

    #[test]
    fn a_strong_secret_is_enough_and_the_api_listens_locally() {
        let config = load(&[("AETHERIUM_JWT_SECRET", STRONG)]).unwrap();
        assert_eq!(config.bind.to_string(), "127.0.0.1:8080");
        assert!(config.metrics_bind.is_none());
        assert_eq!(config.jwt_ttl_secs, 3600);
        assert_eq!(config.login.max_failures, 5);
        assert!(config.shinra.auto_provision);
        assert!(config.shinra.event_retention.is_none());
    }

    #[test]
    fn published_short_or_predictable_secrets_are_refused() {
        for (secret, reason) in [
            ("change-me-with-a-long-random-secret", "valeur d'exemple"),
            ("aetherium-dev-secret-change-me", "valeur d'exemple"),
            ("trop-court", "trop court"),
            (
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "trop prévisible",
            ),
        ] {
            let message = refusal(&[("AETHERIUM_JWT_SECRET", secret)]);
            assert!(message.contains(reason), "{secret} : {message}");
            // Le mode développement n'y change rien.
            let message = refusal(&[
                ("AETHERIUM_JWT_SECRET", secret),
                ("AETHERIUM_DEV_INSECURE", "true"),
            ]);
            assert!(message.contains(reason), "{secret} : {message}");
        }
        assert!(refusal(&[]).contains("AETHERIUM_JWT_SECRET est requis"));
        let agent = refusal(&[
            ("AETHERIUM_JWT_SECRET", STRONG),
            ("AETHERIUM_SHINRA_AGENT_TOKEN", "court"),
        ]);
        assert!(agent.contains("AETHERIUM_SHINRA_AGENT_TOKEN est trop court"));
    }

    #[test]
    fn development_mode_draws_a_new_secret_each_time() {
        let vars = [("AETHERIUM_DEV_INSECURE", "true")];
        let (a, b) = (load(&vars).unwrap(), load(&vars).unwrap());
        assert_eq!(a.jwt_secret.len(), 64);
        assert_ne!(a.jwt_secret, b.jwt_secret);
    }

    #[test]
    fn example_account_never_leaves_the_loopback() {
        let users = example_user();
        let base = [
            ("AETHERIUM_JWT_SECRET", STRONG),
            ("AETHERIUM_USERS", users.as_str()),
        ];
        assert!(load(&base).is_ok());
        let exposed = [&base[..], &[("AETHERIUM_BIND", "0.0.0.0:8080")]].concat();
        let message = refusal(&exposed);
        assert!(message.contains("compte d'exemple"));
        assert!(message.contains("AETHERIUM_BIND=127.0.0.1:8080"));
        // docker compose écoute sur 0.0.0.0 dans le conteneur : choix explicite.
        let dev = [&exposed[..], &[("AETHERIUM_DEV_INSECURE", "true")]].concat();
        assert!(load(&dev).is_ok());
    }

    #[test]
    fn users_are_checked_at_startup() {
        let with_users =
            |users: &str| refusal(&[("AETHERIUM_JWT_SECRET", STRONG), ("AETHERIUM_USERS", users)]);
        assert!(
            with_users(r#"[{"username":"a","password_hash":"b2IfhjV1"}]"#)
                .contains("n'est pas un hash bcrypt")
        );
        assert!(with_users(r#"[{"username":" ","password_hash":"x"}]"#).contains("incomplet"));
        let twice = format!(
            r#"[{{"username":"a","password_hash":"{EXAMPLE_PASSWORD_HASH}"}},{{"username":"a","password_hash":"{EXAMPLE_PASSWORD_HASH}"}}]"#
        );
        assert!(with_users(&twice).contains("deux fois"));
    }

    #[test]
    fn invalid_values_stop_the_startup_instead_of_being_ignored() {
        for (key, value) in [
            ("AETHERIUM_JWT_TTL_SECS", "une heure"),
            ("AETHERIUM_JWT_TTL_SECS", "5"),
            ("AETHERIUM_DEV_INSECURE", "peut-être"),
            ("AETHERIUM_BIND", "localhost"),
            ("AETHERIUM_METRICS_BIND", "9464"),
            ("AETHERIUM_PUBLIC_URL", "aetherium.local"),
            ("AETHERIUM_LOGIN_MAX_FAILURES", "0"),
            ("AETHERIUM_SHINRA_EVENT_RETENTION_DAYS", "-1"),
        ] {
            let message = refusal(&[("AETHERIUM_JWT_SECRET", STRONG), (key, value)]);
            assert!(message.contains(key), "{key}={value} : {message}");
        }
        let missing = refusal(&[
            ("AETHERIUM_JWT_SECRET", STRONG),
            ("AETHERIUM_MONGODB_URL", "mongodb://127.0.0.1/x"),
            ("AETHERIUM_SOCLE_SPEC", "/absent/socle.yaml"),
        ]);
        assert!(missing.contains("introuvable"), "{missing}");
    }

    /// `.env.example` démarre tel quel et décrit toutes les variables lues.
    #[test]
    fn the_example_file_starts_and_documents_every_variable() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/.env.example");
        let text = std::fs::read_to_string(path).unwrap();
        let example: BTreeMap<String, String> = dotenvy::from_read_iter(text.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
        let read = std::cell::RefCell::new(BTreeSet::new());
        let load = |extra: &[(&str, &str)]| {
            Config::load(&|key| {
                read.borrow_mut().insert(key.to_string());
                let forced = extra.iter().find(|(name, _)| *name == key);
                forced
                    .map(|(_, value)| (*value).to_string())
                    .or_else(|| example.get(key).cloned())
            })
        };
        let config = load(&[]).unwrap();
        assert!(config.bind.ip().is_loopback());
        assert_eq!(config.users.len(), 1);
        load(&[
            ("AETHERIUM_OIDC_ISSUER", "https://idp.example"),
            ("AETHERIUM_OIDC_CLIENT_ID", "x"),
            ("AETHERIUM_OIDC_CLIENT_SECRET", "x"),
        ])
        .unwrap();
        for name in read.into_inner() {
            let ours = name.starts_with("AETHERIUM_") || name.starts_with("SHINRA_");
            assert!(!ours || text.contains(&name), "{name} n'est pas documentée");
        }
    }

    /// Une clé de coffre inutilisable arrête le démarrage ; une clé valide
    /// n'apparaît jamais dans les traces.
    #[test]
    fn the_vault_key_is_checked_at_startup() {
        const KEY: &str = "4f1c0e9a7b3d25e8c6a1f09b7e2d4c3a5b6e8f0a1c2d3e4f5a6b7c8d9e0f1a2b";
        let spec = concat!(env!("CARGO_MANIFEST_DIR"), "/../socle.yaml");
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut vars = vec![
                ("AETHERIUM_JWT_SECRET", STRONG),
                ("AETHERIUM_MONGODB_URL", "mongodb://127.0.0.1/x"),
                ("AETHERIUM_SOCLE_SPEC", spec),
            ];
            vars.extend_from_slice(extra);
            vars
        };
        let short = refusal(&with(&[("AETHERIUM_SOCLE_SECRETS_KEY", "court")]));
        assert!(short.contains("AETHERIUM_SOCLE_SECRETS_KEY"), "{short}");
        let both = refusal(&with(&[
            ("AETHERIUM_SOCLE_SECRETS_KEY", KEY),
            ("AETHERIUM_SOCLE_SECRETS_KEY_FILE", "/run/secrets/cle"),
        ]));
        assert!(both.contains("tous deux"), "{both}");
        let none = load(&with(&[])).unwrap().socle.unwrap();
        assert!(none.secrets.is_none());
        let socle = load(&with(&[("AETHERIUM_SOCLE_SECRETS_KEY", KEY)]))
            .unwrap()
            .socle
            .unwrap();
        assert!(socle.secrets.is_some());
        assert!(!format!("{socle:?}").contains(KEY));
    }

    #[test]
    fn empty_variables_mean_absent() {
        let config = load(&[
            ("AETHERIUM_JWT_SECRET", STRONG),
            ("AETHERIUM_BIND", ""),
            ("AETHERIUM_USERS", " "),
            ("AETHERIUM_GRAFANA_URL", ""),
            ("AETHERIUM_SHINRA_AGENT_TOKEN", ""),
        ])
        .unwrap();
        assert!(config.users.is_empty());
        assert!(config.grafana.is_none());
        assert!(config.shinra.agent_token.is_none());
    }
}
