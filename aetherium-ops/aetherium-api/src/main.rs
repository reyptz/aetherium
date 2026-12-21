mod auth;
mod config;
mod coolify;
mod error;
mod oidc;
mod proxy;
mod routes;
mod shinra;
mod state;

use anyhow::Context;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Charge .env (répertoire de travail) sans écraser les variables déjà
    // définies (environnement, docker compose, CI).
    dotenvy::dotenv().ok();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("aetherium_api=info,tower_http=info")),
        )
        .init();

    let config = config::Config::from_env()?;
    let bind = config.bind;
    let mut state = state::AppState::new(config)?;
    state.init_engines().await;
    let app = routes::router(state);

    let listener = TcpListener::bind(bind)
        .await
        .context("liaison du serveur impossible")?;
    tracing::info!(%bind, "aetherium-api démarré");
    axum::serve(listener, app)
        .await
        .context("serveur interrompu")?;
    Ok(())
}
