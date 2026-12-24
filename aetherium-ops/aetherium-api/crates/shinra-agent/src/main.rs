//! Agent eBPF de Shinra : observe les leurres depuis le noyau et transmet à
//! aetherium-api. Il n'interrompt rien, sauf si SHINRA_AGENT_KILL=true.

mod api;
mod config;
mod decoys;
mod detect;
mod event;

use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use aya::{
    include_bytes_aligned,
    maps::{lpm_trie::Key, HashMap as BpfHashMap, LpmTrie, MapData, PerCpuArray, RingBuf},
    programs::TracePoint,
    Ebpf, EbpfLoader,
};
use chrono::{DateTime, TimeDelta, Utc};
use log::{error, info, warn};
use tokio::{
    io::unix::AsyncFd,
    signal::unix::{signal, SignalKind},
    sync::mpsc,
    time::{interval, sleep, timeout, MissedTickBehavior},
};

use crate::{
    api::{Api, Delivery, Honeypot, MAX_BATCH},
    config::{Config, Watch},
    detect::Detector,
    event::{NewEvent, Observation},
};

const PATH_LEN: usize = 256;
/// Événements gardés en mémoire tant que l'API ne répond pas.
const QUEUE: usize = 10_000;
const FLUSH_EVERY: Duration = Duration::from_secs(1);
const REFRESH_EVERY: Duration = Duration::from_secs(15);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// Programme, point d'accroche, obligatoire ou non selon le noyau.
const PROGRAMS: [(&str, &str, bool); 6] = [
    ("shinra_openat", "sys_enter_openat", true),
    ("shinra_execve", "sys_enter_execve", true),
    ("shinra_connect", "sys_enter_connect", true),
    ("shinra_open", "sys_enter_open", false),
    ("shinra_openat2", "sys_enter_openat2", false),
    ("shinra_execveat", "sys_enter_execveat", false),
];

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let config = Config::from_env()?;

    raise_memlock_limit();
    let threshold = config.kill_threshold.unwrap_or(0);
    let mut ebpf = EbpfLoader::new()
        .set_global("KILL_THRESHOLD", &threshold, true)
        .load(include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/shinra.bpf.o"
        )))
        .context("chargement eBPF refusé : noyau 5.8 ou plus récent et CAP_BPF requis")?;
    watch_paths(&mut ebpf, &config.watches)?;
    attach(&mut ebpf)?;

    let mut kernel = Kernel::take(&mut ebpf)?;
    let api = Arc::new(Api::new(config.api.clone(), config.token)?);
    let (queue, receiver) = mpsc::channel(QUEUE);
    let sender = tokio::spawn(deliver(Arc::clone(&api), receiver));
    let (honeypots_tx, mut honeypots) = mpsc::channel(1);
    let refresher = tokio::spawn(refresh_honeypots(api, honeypots_tx));

    if threshold > 0 {
        warn!("neutralisation active : dans un leurre, un processus est tué à l'action suspecte n° {threshold}");
    } else {
        info!("observation seule : aucun processus ne sera tué");
    }
    info!(
        "{} chemin(s) surveillé(s), envoi vers {}",
        config.watches.len(),
        config.api
    );

    let mut agent = Agent {
        detector: Detector::new(config.watches),
        queue,
        lost: 0,
    };
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut report_losses = interval(Duration::from_secs(60));
    report_losses.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
            Some(list) = honeypots.recv() => {
                let decoys = decoys::find_cgroups(Path::new(decoys::CGROUP_ROOT), &list);
                kernel.set_decoys(&decoys);
                agent.detector.set_decoys(decoys);
            }
            ready = kernel.events.readable_mut() => {
                let mut ready = ready.context("lecture du tampon noyau")?;
                while let Some(record) = ready.get_inner_mut().next() {
                    if let Some(observation) = Observation::parse(&record) {
                        agent.handle(observation);
                    }
                }
                ready.clear_ready();
            }
            _ = report_losses.tick() => {
                let lost = std::mem::take(&mut agent.lost) + kernel.newly_dropped();
                if lost > 0 {
                    warn!("{lost} événement(s) perdus depuis une minute, file pleine");
                }
            }
        }
    }

    info!("arrêt demandé, envoi des derniers événements");
    refresher.abort();
    drop(agent);
    if timeout(SHUTDOWN_GRACE, sender).await.is_err() {
        warn!("aetherium-api ne répond pas : les derniers événements sont perdus");
    }
    Ok(())
}

struct Agent {
    detector: Detector,
    queue: mpsc::Sender<NewEvent>,
    lost: u64,
}

impl Agent {
    fn handle(&mut self, observation: Observation) {
        let Some(finding) = self.detector.examine(&observation, Instant::now()) else {
            return;
        };
        let action = format!(
            "{} (pid {}, uid {}) {} {}",
            observation.comm,
            observation.pid,
            observation.uid,
            observation.kind.syscall(),
            observation.target
        );
        if finding.report {
            warn!("{} : {action}", finding.event_type);
            self.enqueue(to_event(
                &observation,
                finding.event_type,
                finding.honeypot_id,
            ));
        }
        if observation.killed {
            warn!("processus tué : {action}");
            self.enqueue(to_event(
                &observation,
                "neutralization",
                finding.honeypot_id,
            ));
        }
    }

    fn enqueue(&mut self, event: NewEvent) {
        // Le tampon noyau ne doit jamais attendre le réseau.
        if self.queue.try_send(event).is_err() {
            self.lost += 1;
        }
    }
}

fn to_event(o: &Observation, event_type: &'static str, honeypot_id: Option<i64>) -> NewEvent {
    NewEvent {
        timestamp: wall_clock(o.time_ns),
        event_type,
        pid: o.pid,
        uid: o.uid,
        comm: o.comm.clone(),
        syscall: o.kind.syscall().into(),
        target: o.target.clone(),
        syscall_type: o.kind.code(),
        honeypot_id,
    }
}

/// Le noyau date en temps écoulé depuis le démarrage.
fn wall_clock(time_ns: u64) -> DateTime<Utc> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` est une structure valide et inscriptible.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    let elapsed = now.tv_sec * 1_000_000_000 + now.tv_nsec - time_ns as i64;
    Utc::now() - TimeDelta::nanoseconds(elapsed.max(0))
}

/// Tables et tampon partagés avec le noyau.
struct Kernel {
    events: AsyncFd<RingBuf<MapData>>,
    decoys: BpfHashMap<MapData, u64, u32>,
    dropped: PerCpuArray<MapData, u64>,
    dropped_seen: u64,
}

impl Kernel {
    fn take(ebpf: &mut Ebpf) -> Result<Self> {
        let mut map = |name: &str| ebpf.take_map(name).with_context(|| format!("table {name}"));
        let events = RingBuf::try_from(map("EVENTS")?)?;
        Ok(Self {
            // SAFETY: le tampon garde le même descripteur, ouvert, jusqu'à sa
            // destruction avec cette structure.
            events: unsafe { AsyncFd::register(events) }?,
            decoys: map("DECOY_CGROUPS")?.try_into()?,
            dropped: map("DROPPED")?.try_into()?,
            dropped_seen: 0,
        })
    }

    fn set_decoys(&mut self, decoys: &HashMap<u64, i64>) {
        let known: HashSet<u64> = self.decoys.keys().flatten().collect();
        for gone in known.iter().filter(|cgroup| !decoys.contains_key(cgroup)) {
            let _ = self.decoys.remove(gone);
        }
        for (cgroup, honeypot) in decoys.iter().filter(|(cgroup, _)| !known.contains(cgroup)) {
            match self.decoys.insert(cgroup, 1, 0) {
                Ok(()) => info!("conteneur du leurre n° {honeypot} surveillé"),
                Err(e) => error!("conteneur du leurre n° {honeypot} non surveillé : {e}"),
            }
        }
    }

    fn newly_dropped(&mut self) -> u64 {
        let total = self
            .dropped
            .get(&0, 0)
            .map_or(0, |values| values.iter().sum());
        let new = total - self.dropped_seen;
        self.dropped_seen = total;
        new
    }
}

fn watch_paths(ebpf: &mut Ebpf, watches: &[Watch]) -> Result<()> {
    let map = ebpf
        .map_mut("WATCHED_PATHS")
        .context("table WATCHED_PATHS")?;
    let mut paths: LpmTrie<_, [u8; PATH_LEN], u32> = map.try_into()?;
    for watch in watches {
        // Le chemin lui-même, puis tout ce qu'il contient.
        for end in [0, b'/'] {
            let length = watch.path.len();
            let mut path = [0; PATH_LEN];
            path[..length].copy_from_slice(watch.path.as_bytes());
            path[length] = end;
            paths.insert(&Key::new((length as u32 + 1) * 8, path), 1, 0)?;
        }
    }
    Ok(())
}

fn attach(ebpf: &mut Ebpf) -> Result<()> {
    for (name, point, required) in PROGRAMS {
        let program: &mut TracePoint = ebpf
            .program_mut(name)
            .with_context(|| format!("programme {name}"))?
            .try_into()?;
        program
            .load()
            .with_context(|| format!("le noyau refuse {name}"))?;
        match program.attach("syscalls", point) {
            Ok(_) => {}
            Err(e) if required => {
                return Err(e).with_context(|| {
                    format!("accroche à {point} : tracefs est-il monté sur /sys/kernel/tracing ?")
                })
            }
            Err(_) => info!("{point} absent de ce noyau, ignoré"),
        }
    }
    Ok(())
}

/// Avant Linux 5.11, les tables eBPF comptent dans la mémoire verrouillée.
fn raise_memlock_limit() {
    let limit = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: structure valide. Un refus n'a pas d'effet sur un noyau récent.
    unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) };
}

/// Relit les leurres : un conteneur déployé depuis la console est surveillé
/// sans redémarrer l'agent.
async fn refresh_honeypots(api: Arc<Api>, updates: mpsc::Sender<Vec<Honeypot>>) {
    if !Path::new(decoys::CGROUP_ROOT)
        .join("cgroup.controllers")
        .exists()
    {
        warn!("cgroup v2 absent : l'intérieur des conteneurs leurres n'est pas surveillé");
        return;
    }
    let mut every = interval(REFRESH_EVERY);
    every.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        match api.honeypots().await {
            // Liste inchangée comprise : le conteneur a pu redémarrer.
            Ok(list) => {
                if updates.send(list).await.is_err() {
                    return;
                }
            }
            Err(e) => warn!("liste des leurres illisible, la précédente reste active : {e:#}"),
        }
    }
}

/// Envoie par lots ; un lot non remis est gardé et réessayé, dans l'ordre. Un
/// lot refusé est coupé en deux : seul l'événement fautif est abandonné.
async fn deliver(api: Arc<Api>, mut queue: mpsc::Receiver<NewEvent>) {
    let mut pending: VecDeque<NewEvent> = VecDeque::new();
    let mut backoff = FLUSH_EVERY;
    let mut size = MAX_BATCH;
    loop {
        if pending.is_empty() {
            match queue.recv().await {
                Some(event) => pending.push_back(event),
                None => return,
            }
            // Laisse une rafale se regrouper.
            sleep(FLUSH_EVERY / 4).await;
        }
        while pending.len() < MAX_BATCH {
            match queue.try_recv() {
                Ok(event) => pending.push_back(event),
                Err(_) => break,
            }
        }
        let count = pending.len().min(size);
        match api.send(&pending.make_contiguous()[..count]).await {
            Delivery::Accepted => {
                pending.drain(..count);
                backoff = FLUSH_EVERY;
                size = MAX_BATCH;
            }
            Delivery::Refused(reason) if count == 1 => {
                error!("événement refusé par l'API, abandonné : {reason}");
                pending.pop_front();
                size = MAX_BATCH;
            }
            Delivery::Refused(_) => size = count / 2,
            Delivery::Retry(reason) => {
                warn!(
                    "envoi impossible, nouvel essai dans {} s : {reason}",
                    backoff.as_secs()
                );
                sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
        }
    }
}
