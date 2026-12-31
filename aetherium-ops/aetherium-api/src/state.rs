use std::future::Future;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::Context;
use axum::Router;
use socle::runtime::Workers;

use crate::config::{Config, SocleConfig, UpstreamConfig};
use crate::login_guard::LoginGuard;
use crate::oidc::OidcClient;
use crate::shinra;

/// Attente entre deux essais de démarrage d'un moteur.
const FIRST_RETRY: Duration = Duration::from_secs(5);
const MAX_RETRY: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamKind {
    Socle,
    Sentry,
    Prometheus,
    Grafana,
    Alertmanager,
}

impl UpstreamKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Socle => "socle",
            Self::Sentry => "sentry",
            Self::Prometheus => "prometheus",
            Self::Grafana => "grafana",
            Self::Alertmanager => "alertmanager",
        }
    }
}

/// Moteur socle embarqué : spec, magasin, routeur API et exécutants.
pub struct SocleRuntime {
    pub engine: Arc<socle::engine::Engine>,
    pub api: Router<()>,
    workers: Workers,
}

/// Moteur Shinra embarqué.
pub struct ShinraRuntime {
    pub engine: Arc<shinra::ShinraState>,
    pub api: Router<()>,
}

/// Moteurs embarqués. Chacun est absent tant qu'il n'a pas démarré.
#[derive(Default)]
struct Engines {
    socle: OnceLock<SocleRuntime>,
    shinra: OnceLock<ShinraRuntime>,
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub http: reqwest::Client,
    pub oidc: Option<Arc<OidcClient>>,
    pub login_guard: Arc<LoginGuard>,
    engines: Arc<Engines>,
}

impl AppState {
    pub fn new(config: Config) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(60))
            // Une redirection revient au client : la suivre enverrait le jeton
            // du serveur vers une adresse choisie par l'amont.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("client HTTP")?;
        let oidc = config
            .oidc
            .clone()
            .map(OidcClient::new)
            .transpose()?
            .map(Arc::new);
        Ok(Self {
            login_guard: Arc::new(LoginGuard::new(config.login)),
            config: Arc::new(config),
            http,
            oidc,
            engines: Arc::default(),
        })
    }

    pub fn socle(&self) -> Option<&SocleRuntime> {
        self.engines.socle.get()
    }

    pub fn shinra(&self) -> Option<&ShinraRuntime> {
        self.engines.shinra.get()
    }

    /// Démarre les moteurs embarqués configurés : socle si une spec est
    /// présente, Shinra dès que MongoDB est configuré. Un échec (MongoDB pas
    /// encore prêt, spec invalide) ne bloque pas la passerelle : le démarrage
    /// est retenté en arrière-plan.
    pub async fn start_engines(&self) {
        let socle = start("socle", self.clone(), |state| async move {
            let Some(config) = &state.config.socle else {
                return Ok(());
            };
            let runtime = build_socle(config, &state.config.jwt_secret).await?;
            let _ = state.engines.socle.set(runtime);
            tracing::info!("moteur socle démarré");
            Ok(())
        });
        let shinra = start("shinra", self.clone(), |state| async move {
            if state.config.mongodb_url.is_none() {
                return Ok(());
            }
            let engine = Arc::new(shinra::ShinraState::new(&state.config).await?);
            let api = shinra::router().with_state(Arc::clone(&engine));
            let _ = state.engines.shinra.set(ShinraRuntime { engine, api });
            tracing::info!("moteur shinra démarré");
            Ok(())
        });
        tokio::join!(socle, shinra);
    }

    /// Moteurs configurés mais pas encore démarrés.
    pub fn missing_engines(&self) -> Vec<&'static str> {
        let expected = [
            ("socle", self.config.socle.is_some(), self.socle().is_some()),
            (
                "shinra",
                self.config.mongodb_url.is_some(),
                self.shinra().is_some(),
            ),
        ];
        expected
            .into_iter()
            .filter(|(_, configured, started)| *configured && !*started)
            .map(|(name, _, _)| name)
            .collect()
    }

    /// `None` si MongoDB n'est pas configuré, sinon s'il répond.
    pub async fn mongodb_up(&self) -> Option<bool> {
        self.config.mongodb_url.as_ref()?;
        let ping = async {
            if let Some(shinra) = self.shinra() {
                return shinra.engine.ping().await;
            }
            match self.socle() {
                Some(socle) => socle.engine.store().ping().await.is_ok(),
                None => false,
            }
        };
        Some(
            tokio::time::timeout(Duration::from_secs(2), ping)
                .await
                .unwrap_or(false),
        )
    }

    /// Plus aucune opération socle n'est démarrée.
    pub fn stop_accepting_work(&self) {
        if let Some(socle) = self.socle() {
            socle.workers.request_stop();
        }
    }

    /// Attend la fin des opérations socle en cours.
    pub async fn finish_work(&self) {
        if let Some(socle) = self.socle() {
            socle.workers.finish().await;
        }
    }

    pub fn upstream(&self, kind: UpstreamKind) -> Option<&UpstreamConfig> {
        match kind {
            UpstreamKind::Socle => self.config.socle_remote.as_ref(),
            UpstreamKind::Sentry => self.config.sentry.as_ref(),
            UpstreamKind::Prometheus => self.config.prometheus.as_ref(),
            UpstreamKind::Grafana => self.config.grafana.as_ref(),
            UpstreamKind::Alertmanager => self.config.alertmanager.as_ref(),
        }
    }
}

/// Premier essai attendu par l'appelant ; en cas d'échec, les suivants ont
/// lieu en arrière-plan, de plus en plus espacés.
async fn start<F, Fut>(name: &'static str, state: AppState, attempt: F)
where
    F: Fn(AppState) -> Fut + Send + 'static,
    Fut: Future<Output = anyhow::Result<()>> + Send,
{
    let Err(error) = attempt(state.clone()).await else {
        return;
    };
    tracing::error!("moteur {name} indisponible, nouvel essai en arrière-plan : {error:#}");
    tokio::spawn(async move {
        let mut delay = FIRST_RETRY;
        loop {
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(MAX_RETRY);
            match attempt(state.clone()).await {
                Ok(()) => return,
                Err(error) => tracing::error!("moteur {name} toujours indisponible : {error:#}"),
            }
        }
    });
}

async fn build_socle(cfg: &SocleConfig, jwt_secret: &str) -> anyhow::Result<SocleRuntime> {
    let text = tokio::fs::read_to_string(&cfg.spec)
        .await
        .with_context(|| format!("lecture de la spec {}", cfg.spec.display()))?;
    let spec = socle_core::spec::Spec::from_yaml(&text)?;

    let store = socle::store::Store::connect(&cfg.database_url).await?;

    let runner = Arc::new(socle::executor::ProcessRunner::new(
        cfg.repo_root.clone(),
        cfg.allowed_programs.clone(),
        cfg.env_passthrough.clone(),
    ));
    let mut engine_cfg = socle::engine::EngineConfig::new(cfg.repo_root.clone());
    if !cfg.public_url.is_empty() {
        engine_cfg.public_url = Some(cfg.public_url.clone());
    }
    engine_cfg.secrets.clone_from(&cfg.secrets);
    match &cfg.secrets {
        Some(c) => tracing::info!(kid = %c.kid(), "coffre des entrées de stack : clé chargée"),
        None => tracing::warn!(
            "coffre des entrées de stack sans clé (AETHERIUM_SOCLE_SECRETS_KEY) : \
             la console ne peut pas enregistrer de valeurs"
        ),
    }
    let engine = Arc::new(socle::engine::Engine::new(
        spec,
        Some(cfg.spec.clone()),
        store,
        runner,
        engine_cfg,
    ));
    let auth = socle::auth::Authenticator::new(Arc::clone(&engine), None)
        .with_gateway_jwt(jwt_secret.to_string(), cfg.role_teams.clone());
    let api = socle::api::api_router(socle::api::AppState {
        engine: Arc::clone(&engine),
        auth: Arc::new(auth),
    });
    let workers = Workers::spawn(&engine, cfg.workers, !cfg.no_scheduler);
    Ok(SocleRuntime {
        engine,
        api,
        workers,
    })
}
