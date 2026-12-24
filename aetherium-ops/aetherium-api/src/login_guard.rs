//! Blocage temporaire des connexions locales après des échecs répétés.
//!
//! Trois compteurs se complètent : un compte depuis une adresse (le seuil
//! configuré), une adresse tous comptes confondus, et un compte toutes
//! adresses confondues. Les deux derniers ont des seuils plus hauts, pour
//! qu'un tiers ne puisse pas bloquer facilement un compte qui n'est pas le
//! sien. Chaque récidive double la durée du blocage.
//!
//! Une tentative est comptée avant la vérification du mot de passe, puis
//! remboursée si elle réussit : lancer beaucoup de requêtes en parallèle ne
//! permet pas de dépasser le seuil.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::sync::{Semaphore, SemaphorePermit};

use crate::config::LoginPolicy;

/// Un compteur sans activité depuis ce délai est oublié.
const WINDOW: Duration = Duration::from_secs(15 * 60);
const MAX_LOCK: Duration = Duration::from_secs(15 * 60);
/// Borne la mémoire si un attaquant multiplie les noms ou les adresses.
const MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Key {
    AccountFrom(String, Option<IpAddr>),
    Address(IpAddr),
    Account(String),
}

#[derive(Debug)]
struct Counter {
    failures: u32,
    locks: u32,
    locked_until: Option<Instant>,
    last_seen: Instant,
}

pub struct LoginGuard {
    policy: LoginPolicy,
    counters: Mutex<HashMap<Key, Counter>>,
    /// Vérifications bcrypt simultanées : chacune occupe un cœur.
    slots: Semaphore,
}

impl LoginGuard {
    pub fn new(policy: LoginPolicy) -> Self {
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        Self {
            policy,
            counters: Mutex::new(HashMap::new()),
            slots: Semaphore::new((cores / 2).max(1)),
        }
    }

    /// Attend une place pour vérifier un mot de passe.
    pub async fn slot(&self) -> Option<SemaphorePermit<'_>> {
        self.slots.acquire().await.ok()
    }

    /// Compte une tentative. `Err` donne le temps restant avant la prochaine
    /// tentative permise.
    pub fn attempt(
        &self,
        username: &str,
        address: Option<IpAddr>,
        now: Instant,
    ) -> Result<(), Duration> {
        let mut counters = self.lock();
        let keys = self.keys(username, address);
        let remaining = keys
            .iter()
            .filter_map(|(key, _)| counters.get(key)?.locked_until)
            .filter_map(|until| until.checked_duration_since(now))
            .filter(|left| !left.is_zero())
            .max();
        if let Some(remaining) = remaining {
            return Err(remaining);
        }
        make_room(&mut counters, now);
        for (key, limit) in keys {
            let counter = counters.entry(key).or_insert(Counter {
                failures: 0,
                locks: 0,
                locked_until: None,
                last_seen: now,
            });
            if now.duration_since(counter.last_seen) > WINDOW {
                counter.failures = 0;
                counter.locks = 0;
            }
            counter.last_seen = now;
            counter.locked_until = None;
            counter.failures += 1;
            if counter.failures >= limit {
                let factor = 1_u32 << counter.locks.min(10);
                counter.locked_until = Some(now + (self.policy.lock * factor).min(MAX_LOCK));
                counter.locks += 1;
                counter.failures = 0;
            }
        }
        Ok(())
    }

    /// Rembourse la tentative qui vient de réussir.
    pub fn success(&self, username: &str, address: Option<IpAddr>) {
        let mut counters = self.lock();
        for (key, limit) in self.keys(username, address) {
            if matches!(key, Key::AccountFrom(..)) {
                counters.remove(&key);
            } else if let Some(counter) = counters.get_mut(&key) {
                if counter.locked_until.take().is_some() {
                    counter.locks = counter.locks.saturating_sub(1);
                    counter.failures = limit;
                }
                counter.failures = counter.failures.saturating_sub(1);
            }
        }
    }

    fn keys(&self, username: &str, address: Option<IpAddr>) -> Vec<(Key, u32)> {
        let account = username.trim().to_lowercase();
        let address = address.map(network);
        let limit = self.policy.max_failures;
        let mut keys = vec![
            (Key::AccountFrom(account.clone(), address), limit),
            (Key::Account(account), limit.saturating_mul(10)),
        ];
        if let Some(address) = address {
            keys.push((Key::Address(address), limit.saturating_mul(4)));
        }
        keys
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Key, Counter>> {
        self.counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Une machine dispose d'un /64 entier en IPv6 : on compte par préfixe.
fn network(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => {
            let [a, b, c, d, ..] = v6.segments();
            IpAddr::V6(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

/// Oublie les compteurs périmés puis, s'il manque encore de la place, le
/// dixième le plus ancien d'un coup : le tri reste rare même sous attaque.
fn make_room(counters: &mut HashMap<Key, Counter>, now: Instant) {
    if counters.len() < MAX_ENTRIES {
        return;
    }
    counters.retain(|_, c| {
        now.duration_since(c.last_seen) <= WINDOW || c.locked_until.is_some_and(|t| t > now)
    });
    if counters.len() < MAX_ENTRIES {
        return;
    }
    let mut ages: Vec<Instant> = counters.values().map(|c| c.last_seen).collect();
    let excess = counters.len() - MAX_ENTRIES * 9 / 10;
    let (_, cutoff, _) = ages.select_nth_unstable(excess - 1);
    let cutoff = *cutoff;
    let mut to_drop = excess;
    counters.retain(|_, c| {
        let dropped = to_drop > 0 && c.last_seen <= cutoff;
        to_drop -= usize::from(dropped);
        !dropped
    });
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn guard() -> LoginGuard {
        LoginGuard::new(LoginPolicy {
            max_failures: 5,
            lock: Duration::from_secs(60),
        })
    }

    fn ip(last: u8) -> Option<IpAddr> {
        Some(IpAddr::from([192, 0, 2, last]))
    }

    fn after(start: Instant, secs: u64) -> Instant {
        start + Duration::from_secs(secs)
    }

    #[test]
    fn locks_after_the_configured_failures_then_doubles() {
        let (guard, t0) = (guard(), Instant::now());
        for _ in 0..5 {
            assert!(guard.attempt("alice", ip(1), t0).is_ok());
        }
        let wait = guard.attempt("alice", ip(1), t0).unwrap_err();
        assert_eq!(wait, Duration::from_secs(60));
        // Le nom est comparé sans tenir compte de la casse ni des espaces.
        assert!(guard.attempt(" ALICE ", ip(1), t0).is_err());
        // Blocage levé après 60 s ; la récidive coûte 120 s.
        let t1 = after(t0, 61);
        for _ in 0..5 {
            assert!(guard.attempt("alice", ip(1), t1).is_ok());
        }
        let wait = guard.attempt("alice", ip(1), t1).unwrap_err();
        assert_eq!(wait, Duration::from_secs(120));
    }

    #[test]
    fn the_account_stays_usable_from_another_address() {
        let (guard, t0) = (guard(), Instant::now());
        for _ in 0..5 {
            assert!(guard.attempt("alice", ip(1), t0).is_ok());
        }
        assert!(guard.attempt("alice", ip(1), t0).is_err());
        assert!(guard.attempt("alice", ip(2), t0).is_ok());
    }

    #[test]
    fn a_success_refunds_the_attempt() {
        let (guard, t0) = (guard(), Instant::now());
        for _ in 0..200 {
            assert!(guard.attempt("alice", ip(1), t0).is_ok());
            guard.success("alice", ip(1));
        }
        for _ in 0..4 {
            assert!(guard.attempt("alice", ip(1), t0).is_ok());
        }
        guard.success("alice", ip(1));
        for _ in 0..5 {
            assert!(guard.attempt("alice", ip(1), t0).is_ok());
        }
        assert!(guard.attempt("alice", ip(1), t0).is_err());
    }

    #[test]
    fn an_address_trying_many_accounts_is_locked() {
        let (guard, t0) = (guard(), Instant::now());
        for n in 0..20 {
            assert!(guard.attempt(&format!("compte-{n}"), ip(1), t0).is_ok());
        }
        assert!(guard.attempt("alice", ip(1), t0).is_err());
        assert!(guard.attempt("alice", ip(2), t0).is_ok());
    }

    #[test]
    fn an_account_attacked_from_many_addresses_is_locked() {
        let (guard, t0) = (guard(), Instant::now());
        for n in 0..50 {
            assert!(guard.attempt("alice", ip(n), t0).is_ok());
        }
        assert!(guard.attempt("alice", ip(200), t0).is_err());
        assert!(guard.attempt("bob", ip(200), t0).is_ok());
    }

    #[test]
    fn old_failures_are_forgotten() {
        let (guard, t0) = (guard(), Instant::now());
        for _ in 0..4 {
            assert!(guard.attempt("alice", ip(1), t0).is_ok());
        }
        let later = after(t0, WINDOW.as_secs() + 1);
        for _ in 0..5 {
            assert!(guard.attempt("alice", ip(1), later).is_ok());
        }
    }

    #[test]
    fn ipv6_addresses_are_counted_by_network() {
        let (guard, t0) = (guard(), Instant::now());
        for n in 0..5 {
            let address = format!("2001:db8:0:1::{n}").parse().ok();
            assert!(guard.attempt("alice", address, t0).is_ok());
        }
        let same_network = "2001:db8:0:1:ffff::1".parse().ok();
        assert!(guard.attempt("alice", same_network, t0).is_err());
        let other_network = "2001:db8:0:2::1".parse().ok();
        assert!(guard.attempt("alice", other_network, t0).is_ok());
    }

    #[test]
    fn memory_stays_bounded() {
        let (guard, t0) = (guard(), Instant::now());
        for n in 0..12_000_u32 {
            let address = IpAddr::from(n.to_be_bytes());
            let _ = guard.attempt(&format!("compte-{n}"), Some(address), t0);
        }
        assert!(guard.lock().len() <= MAX_ENTRIES + 3);
    }
}
