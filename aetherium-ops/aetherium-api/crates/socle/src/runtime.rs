//! Tâches de fond du moteur : exécution des opérations et ordonnanceur.
//! Partagées par `socle serve` et par la passerelle Aetherium.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

use crate::engine::Engine;

const WORKER_PAUSE: Duration = Duration::from_secs(2);
const NOTIFIER_PAUSE: Duration = Duration::from_secs(15);
const SCHEDULER_PAUSE: Duration = Duration::from_secs(30);

/// Délai laissé aux opérations en cours lors d'un arrêt.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(300);

/// Dernier envoi des notifications avant l'arrêt ; le reste est repris au
/// prochain démarrage, ou par une autre instance.
const FINAL_DELIVERY: Duration = Duration::from_secs(10);

pub struct Workers {
    engine: Arc<Engine>,
    stop: watch::Sender<bool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl Workers {
    /// Lance `workers` exécutants et, si demandé, l'ordonnanceur.
    pub fn spawn(engine: &Arc<Engine>, workers: usize, scheduler: bool) -> Self {
        let (stop, stopped) = watch::channel(false);
        let mut tasks: Vec<JoinHandle<()>> = (0..workers.max(1))
            .map(|_| tokio::spawn(execute(Arc::clone(engine), stopped.clone())))
            .collect();
        if scheduler {
            tasks.push(tokio::spawn(schedule(Arc::clone(engine), stopped.clone())));
        }
        tasks.push(tokio::spawn(notify(Arc::clone(engine), stopped)));
        Self {
            engine: Arc::clone(engine),
            stop,
            tasks: Mutex::new(tasks),
        }
    }

    /// Plus aucune opération n'est démarrée ; celles en cours se terminent.
    pub fn request_stop(&self) {
        self.stop.send_replace(true);
    }

    /// Attend la fin des opérations en cours : au plus [`SHUTDOWN_GRACE`], ou
    /// jusqu'à un second signal d'arrêt. Le bail d'une opération abandonnée
    /// expire, puis une autre instance la marque en échec.
    pub async fn finish(&self) {
        self.request_stop();
        let running = async {
            for task in self.tasks.lock().await.drain(..) {
                let _ = task.await;
            }
            deliver_remaining(&self.engine).await;
        };
        tokio::select! {
            () = running => {}
            () = tokio::time::sleep(SHUTDOWN_GRACE) => {
                tracing::warn!("délai d'arrêt dépassé, des opérations sont encore en cours");
            }
            () = shutdown_signal() => {
                tracing::warn!("second signal : arrêt immédiat, opérations en cours abandonnées");
            }
        }
    }
}

/// Envoie ce qui attend encore, sans retenir l'arrêt au-delà de quelques
/// secondes.
pub async fn deliver_remaining(engine: &Engine) {
    match tokio::time::timeout(FINAL_DELIVERY, engine.deliver_notifications()).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => tracing::warn!("envoi des dernières notifications : {e}"),
        Err(_) => tracing::warn!("notifications encore en attente : elles seront reprises"),
    }
}

async fn notify(engine: Arc<Engine>, mut stop: watch::Receiver<bool>) {
    while !*stop.borrow() {
        if let Err(e) = engine.deliver_notifications().await {
            tracing::error!("envoi des notifications : {e}");
        }
        tokio::select! {
            () = engine.outbox.notified() => {}
            () = pause(NOTIFIER_PAUSE, &mut stop) => {}
        }
    }
}

async fn execute(engine: Arc<Engine>, mut stop: watch::Receiver<bool>) {
    while !*stop.borrow() {
        // Tâche à part : une panique n'arrête que l'opération, pas l'exécutant.
        let running = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move { engine.run_next().await })
        };
        match running.await {
            Ok(Ok(Some(_))) => continue,
            Ok(Ok(None)) => {}
            Ok(Err(e)) => tracing::error!("exécutant : {e}"),
            Err(e) => tracing::error!("opération interrompue brutalement : {e}"),
        }
        pause(WORKER_PAUSE, &mut stop).await;
    }
}

async fn schedule(engine: Arc<Engine>, mut stop: watch::Receiver<bool>) {
    while !*stop.borrow() {
        let tick = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move { engine.scheduler_tick().await })
        };
        match tick.await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::error!("ordonnanceur : {e}"),
            Err(e) => tracing::error!("ordonnanceur interrompu brutalement : {e}"),
        }
        pause(SCHEDULER_PAUSE, &mut stop).await;
    }
}

/// Attend `duration`, ou moins si l'arrêt est demandé.
async fn pause(duration: Duration, stop: &mut watch::Receiver<bool>) {
    tokio::select! {
        () = tokio::time::sleep(duration) => {}
        _ = stop.changed() => {}
    }
}

/// Attend Ctrl-C ou, sous Unix, SIGTERM.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = term => {}
    }
}
