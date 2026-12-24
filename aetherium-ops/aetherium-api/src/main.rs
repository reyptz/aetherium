mod auth;
mod config;
mod error;
mod extract;
mod login_guard;
mod oidc;
mod proxy;
mod routes;
mod shinra;
mod state;

use std::io::IsTerminal as _;
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, bail};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

/// Délai laissé aux connexions ouvertes lors d'un arrêt ; un flux WebSocket
/// ne se terminerait pas de lui-même.
const CONNECTION_GRACE: Duration = Duration::from_secs(10);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    load_dotenv()?;
    tracing_subscriber::fmt()
        .with_ansi(std::io::stdout().is_terminal())
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                EnvFilter::new("aetherium_api=info,socle=info,socle_core=info")
            }),
        )
        .init();

    let config = config::Config::from_env()?;
    // Les ports d'abord : inutile de lancer des opérations pour s'arrêter
    // aussitôt sur un port déjà pris.
    let listener = listen(config.bind).await?;
    let metrics = match config.metrics_bind {
        Some(address) => Some(listen(address).await?),
        None => None,
    };
    let bind = config.bind;
    let state = state::AppState::new(config)?;
    state.start_engines().await;

    let (stop, stopped) = watch::channel(false);
    tokio::spawn({
        let state = state.clone();
        async move {
            socle::runtime::shutdown_signal().await;
            tracing::info!("arrêt demandé : fin des requêtes et des opérations en cours…");
            state.stop_accepting_work();
            stop.send_replace(true);
        }
    });

    if let Some(listener) = metrics {
        let app = routes::metrics_router(state.clone());
        tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, app).await {
                tracing::error!("serveur de métriques interrompu : {error}");
            }
        });
    }

    tracing::info!(%bind, "aetherium-api {} démarré", env!("CARGO_PKG_VERSION"));
    let app = routes::router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
    let server = axum::serve(listener, app).with_graceful_shutdown(requested(stopped.clone()));
    let connection_grace = async {
        requested(stopped).await;
        tokio::time::sleep(CONNECTION_GRACE).await;
    };
    tokio::select! {
        result = async { server.await } => result.context("serveur interrompu")?,
        () = connection_grace => tracing::info!("connexions encore ouvertes fermées"),
    }
    state.finish_work().await;
    Ok(())
}

async fn listen(address: SocketAddr) -> anyhow::Result<TcpListener> {
    TcpListener::bind(address)
        .await
        .with_context(|| format!("écoute impossible sur {address}"))
}

/// Attend la demande d'arrêt.
async fn requested(mut stop: watch::Receiver<bool>) {
    if stop.wait_for(|stopped| *stopped).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Charge `.env` (répertoire de travail ou parent) sans écraser les variables
/// déjà définies (environnement, docker compose, CI).
fn load_dotenv() -> anyhow::Result<()> {
    match dotenvy::dotenv() {
        Ok(_) => Ok(()),
        Err(error) if error.not_found() => Ok(()),
        // La ligne peut contenir un secret : seul le nom de la variable est
        // affiché.
        Err(dotenvy::Error::LineParse(line, _)) => match line.split_once('=') {
            Some((name, _)) => bail!(
                "fichier .env : la valeur de « {} » est illisible, entourez-la de guillemets \
                 simples si elle contient des espaces, « # » ou « $ »",
                name.trim()
            ),
            None => bail!("fichier .env : une ligne n'est pas de la forme NOM=valeur"),
        },
        Err(error) => Err(error).context("fichier .env illisible"),
    }
}
