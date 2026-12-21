use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::Router;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

use crate::config::{Config, SocleConfig, UpstreamConfig};
use crate::oidc::OidcClient;
use crate::shinra;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamKind {
    Socle,
    Coolify,
    Sentry,
    Prometheus,
    Grafana,
    Alertmanager,
}

impl UpstreamKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Socle => "socle",
            Self::Coolify => "coolify",
            Self::Sentry => "sentry",
            Self::Prometheus => "prometheus",
            Self::Grafana => "grafana",
            Self::Alertmanager => "alertmanager",
        }
    }
}

/// Moteur socle embarqué : spec, magasin, routeur API et workers.
pub struct SocleRuntime {
    #[allow(dead_code)]
    pub engine: Arc<socle::engine::Engine>,
    pub api: Router<()>,
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub http: reqwest::Client,
    pub oidc: Option<Arc<OidcClient>>,
    pub database: Option<PgPool>,
    pub socle: Option<Arc<SocleRuntime>>,
    pub shinra: Option<Arc<shinra::ShinraState>>,
}

impl AppState {
    pub fn new(config: Config) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(60))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let oidc = config.oidc.clone().map(OidcClient::new).map(Arc::new);
        let database = match config.coolify_database_url.as_deref() {
            Some(url) => Some(
                PgPoolOptions::new()
                    .max_connections(10)
                    .connect_lazy(url)
                    .context("URL PostgreSQL Coolify invalide")?,
            ),
            None => None,
        };
        Ok(Self {
            config: Arc::new(config),
            http,
            oidc,
            database,
            socle: None,
            shinra: None,
        })
    }

    /// Démarre les moteurs embarqués (socle si `socle.yaml` est présent,
    /// shinra toujours). Les erreurs sont journalisées sans interrompre la
    /// passerelle.
    pub async fn init_engines(&mut self) {
        if let Some(socle_cfg) = self.config.socle.clone() {
            match build_socle(&socle_cfg, &self.config.jwt_secret).await {
                Ok(runtime) => {
                    tracing::info!("moteur socle embarqué démarré");
                    self.socle = Some(Arc::new(runtime));
                }
                Err(e) => tracing::error!("moteur socle embarqué indisponible : {e:#}"),
            }
        }
        match shinra::ShinraState::new(Arc::clone(&self.config)).await {
            Ok(state) => {
                tracing::info!("moteur shinra embarqué démarré");
                self.shinra = Some(Arc::new(state));
            }
            Err(e) => tracing::error!("moteur shinra embarqué indisponible : {e:#}"),
        }
    }

    pub fn upstream(&self, kind: UpstreamKind) -> Option<&UpstreamConfig> {
        match kind {
            UpstreamKind::Socle => self.config.socle_remote.as_ref(),
            UpstreamKind::Coolify => self.config.coolify.as_ref(),
            UpstreamKind::Sentry => self.config.sentry.as_ref(),
            UpstreamKind::Prometheus => self.config.prometheus.as_ref(),
            UpstreamKind::Grafana => self.config.grafana.as_ref(),
            UpstreamKind::Alertmanager => self.config.alertmanager.as_ref(),
        }
    }
}

async fn build_socle(cfg: &SocleConfig, jwt_secret: &str) -> anyhow::Result<SocleRuntime> {
    let text = tokio::fs::read_to_string(&cfg.spec)
        .await
        .with_context(|| format!("lecture de la spec {}", cfg.spec.display()))?;
    let spec = socle_core::spec::Spec::from_yaml(&text)?;

    if let Some(path) = cfg
        .database_url
        .strip_prefix("sqlite://")
        .or_else(|| cfg.database_url.strip_prefix("sqlite:"))
        .and_then(|p| p.split('?').next())
        && let Some(parent) = std::path::Path::new(path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }
    let store = socle::store::Store::connect(&cfg.database_url).await?;
    if !store.is_postgres() {
        tracing::warn!(
            "base SQLite socle : instance unique. Utilisez PostgreSQL pour la haute disponibilité."
        );
    }

    let runner = Arc::new(socle::executor::ProcessRunner::new(
        cfg.repo_root.clone(),
        cfg.allowed_programs.clone(),
        cfg.env_passthrough.clone(),
    ));
    let mut engine_cfg = socle::engine::EngineConfig::new(cfg.repo_root.clone());
    if !cfg.public_url.is_empty() {
        engine_cfg.public_url = Some(cfg.public_url.clone());
    }
    let engine = Arc::new(socle::engine::Engine::new(
        spec,
        Some(cfg.spec.clone()),
        store,
        runner,
        engine_cfg,
    ));

    // Workers d'exécution des opérations.
    for _ in 0..cfg.workers {
        let engine = Arc::clone(&engine);
        tokio::spawn(async move {
            loop {
                match engine.run_next().await {
                    Ok(Some(_)) => continue,
                    Ok(None) => {}
                    Err(e) => tracing::error!("worker socle : {e}"),
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }
    if !cfg.no_scheduler {
        let engine = Arc::clone(&engine);
        tokio::spawn(async move {
            loop {
                if let Err(e) = engine.scheduler_tick().await {
                    tracing::error!("ordonnanceur socle : {e}");
                }
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });
    }

    let auth = Arc::new(
        socle::auth::Authenticator::new(Arc::clone(&engine), None)
            .with_gateway_jwt(jwt_secret.to_string()),
    );
    let api = socle::api::api_router(socle::api::AppState {
        engine: Arc::clone(&engine),
        auth,
    });
    Ok(SocleRuntime { engine, api })
}
