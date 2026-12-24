//! Décide ce qui est suspect, sans effet de bord : tout est testable.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use crate::{
    config::Watch,
    event::{Kind, Observation},
};

/// Une même action répétée n'est transmise qu'une fois par période.
const REPEAT_WINDOW: Duration = Duration::from_secs(5);
/// Au-delà, les entrées anciennes sont purgées avant tout ajout.
const MAX_TRACKED: usize = 10_000;

#[derive(Debug, PartialEq, Eq)]
pub struct Finding {
    pub event_type: &'static str,
    pub honeypot_id: Option<i64>,
    /// Faux pour une répétition récente, à ne pas transmettre.
    pub report: bool,
}

type Action = (u32, Kind, String);

pub struct Detector {
    watches: Vec<Watch>,
    decoys: HashMap<u64, i64>,
    seen: HashMap<Action, Instant>,
}

impl Detector {
    pub fn new(watches: Vec<Watch>) -> Self {
        Self {
            watches,
            decoys: HashMap::new(),
            seen: HashMap::new(),
        }
    }

    /// Groupes de contrôle des leurres, avec leur numéro.
    pub fn set_decoys(&mut self, decoys: HashMap<u64, i64>) {
        self.decoys = decoys;
    }

    pub fn examine(&mut self, event: &Observation, now: Instant) -> Option<Finding> {
        let decoy = self.decoys.get(&event.cgroup_id).copied();
        let (event_type, honeypot_id) = match event.kind {
            Kind::Open => {
                let watch = self.watch_for(&event.target)?;
                ("detection", watch.honeypot_id.or(decoy))
            }
            // Un leurre n'est pas censé lancer de programme ni appeler dehors.
            Kind::Exec | Kind::Connect => ("alert", Some(decoy?)),
        };

        self.purge(now);
        let action = (event.pid, event.kind, event.target.clone());
        let report = self
            .seen
            .get(&action)
            .is_none_or(|last| now.duration_since(*last) >= REPEAT_WINDOW);
        if report {
            self.seen.insert(action, now);
        }
        Some(Finding {
            event_type,
            honeypot_id,
            report,
        })
    }

    /// Même règle que dans le noyau, pour retrouver le leurre concerné : le
    /// chemin surveillé le plus précis l'emporte.
    fn watch_for(&self, target: &str) -> Option<&Watch> {
        self.watches
            .iter()
            .filter(|watch| {
                target
                    .strip_prefix(&watch.path)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
            .max_by_key(|watch| watch.path.len())
    }

    fn purge(&mut self, now: Instant) {
        if self.seen.len() >= MAX_TRACKED {
            self.seen
                .retain(|_, last| now.duration_since(*last) < REPEAT_WINDOW);
        }
        // Rafale plus large que la table : on oublie, au prix de doublons.
        if self.seen.len() >= MAX_TRACKED {
            self.seen.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(kind: Kind, target: &str, cgroup_id: u64) -> Observation {
        Observation {
            time_ns: 0,
            cgroup_id,
            pid: 42,
            uid: 0,
            comm: "bash".into(),
            kind,
            target: target.into(),
            killed: false,
        }
    }

    fn detector() -> Detector {
        let watch = |path: &str, honeypot_id| Watch {
            path: path.into(),
            honeypot_id,
        };
        let mut detector = Detector::new(vec![
            watch("/srv/leurre", Some(1)),
            watch("/srv/leurre/cles", Some(2)),
        ]);
        detector.set_decoys(HashMap::from([(7, 3)]));
        detector
    }

    #[test]
    fn a_watched_path_matches_whole_components() {
        let now = Instant::now();
        let mut detector = detector();
        let mut honeypot = |path: &str| {
            detector
                .examine(&observation(Kind::Open, path, 0), now)
                .map(|f| f.honeypot_id)
        };
        assert_eq!(honeypot("/srv/leurre"), Some(Some(1)));
        assert_eq!(honeypot("/srv/leurre/a"), Some(Some(1)));
        assert_eq!(honeypot("/srv/leurre/cles/id_rsa"), Some(Some(2)));
        assert_eq!(honeypot("/srv/leurres-bis"), None);
    }

    #[test]
    fn programs_and_connections_matter_only_inside_a_decoy() {
        let now = Instant::now();
        let mut detector = detector();
        let inside = detector
            .examine(&observation(Kind::Exec, "/bin/sh", 7), now)
            .unwrap();
        assert_eq!((inside.event_type, inside.honeypot_id), ("alert", Some(3)));
        assert_eq!(
            detector.examine(&observation(Kind::Exec, "/bin/sh", 8), now),
            None
        );
        assert_eq!(
            detector.examine(&observation(Kind::Connect, "203.0.113.9:443", 8), now),
            None
        );
    }

    #[test]
    fn repeats_are_reported_once_per_window() {
        let start = Instant::now();
        let mut detector = detector();
        let mut reported = |after| {
            let event = observation(Kind::Open, "/srv/leurre/a", 0);
            detector.examine(&event, start + after).unwrap().report
        };
        assert!(reported(Duration::ZERO));
        assert!(!reported(Duration::from_secs(1)));
        assert!(reported(REPEAT_WINDOW));
    }
}
