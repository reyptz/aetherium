//! Événements remontés par le noyau et leur traduction pour aetherium-api.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use chrono::{DateTime, Utc};
use serde::Serialize;

const COMM_LEN: usize = 16;
const DATA_LEN: usize = 256;

/// Même disposition que `struct event` dans ebpf/main.bpf.c.
#[repr(C)]
#[derive(Clone, Copy)]
struct RawEvent {
    time_ns: u64,
    cgroup_id: u64,
    pid: u32,
    uid: u32,
    kind: u16,
    killed: u16,
    data_len: u32,
    comm: [u8; COMM_LEN],
    data: [u8; DATA_LEN],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Open,
    Exec,
    Connect,
}

impl Kind {
    pub fn syscall(self) -> &'static str {
        match self {
            Kind::Open => "openat",
            Kind::Exec => "execve",
            Kind::Connect => "connect",
        }
    }

    pub fn code(self) -> i64 {
        match self {
            Kind::Open => 0,
            Kind::Exec => 1,
            Kind::Connect => 2,
        }
    }
}

/// Appel système observé.
#[derive(Debug, Clone)]
pub struct Observation {
    pub time_ns: u64,
    pub cgroup_id: u64,
    pub pid: u32,
    pub uid: u32,
    pub comm: String,
    pub kind: Kind,
    /// Chemin, ou adresse contactée.
    pub target: String,
    /// Tué par le noyau pour cette action.
    pub killed: bool,
}

impl Observation {
    /// `None` : enregistrement tronqué, ou connexion locale sans intérêt.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < size_of::<RawEvent>() {
            return None;
        }
        // SAFETY: la taille est vérifiée, la lecture n'exige pas d'alignement
        // et tout motif de bits est valide pour ces champs entiers.
        let raw: RawEvent = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast()) };
        let data = &raw.data[..(raw.data_len as usize).min(DATA_LEN)];
        let (kind, target) = match raw.kind {
            0 => (Kind::Open, text(data)),
            1 => (Kind::Exec, text(data)),
            2 => (Kind::Connect, address(data)?.to_string()),
            _ => return None,
        };
        Some(Self {
            time_ns: raw.time_ns,
            cgroup_id: raw.cgroup_id,
            pid: raw.pid,
            uid: raw.uid,
            comm: text(&raw.comm),
            kind,
            target,
            killed: raw.killed != 0,
        })
    }
}

/// Texte choisi par le processus observé : les caractères de contrôle, qui
/// falsifieraient un journal ou un terminal, sont remplacés.
fn text(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    let text: String = String::from_utf8_lossy(&bytes[..end])
        .chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect();
    // L'API refuse un champ vide, qu'un processus obtient en se renommant.
    if text.trim().is_empty() {
        "(vide)".into()
    } else {
        text
    }
}

/// Destination IPv4 ou IPv6 ; les sockets Unix et Netlink sont ignorés.
fn address(data: &[u8]) -> Option<SocketAddr> {
    let family = u16::from_ne_bytes(data.get(..2)?.try_into().ok()?);
    let port = u16::from_be_bytes(data.get(2..4)?.try_into().ok()?);
    match i32::from(family) {
        libc::AF_INET => {
            let ip: [u8; 4] = data.get(4..8)?.try_into().ok()?;
            Some((Ipv4Addr::from(ip), port).into())
        }
        libc::AF_INET6 => {
            let ip: [u8; 16] = data.get(8..24)?.try_into().ok()?;
            Some((Ipv6Addr::from(ip), port).into())
        }
        _ => None,
    }
}

/// Événement tel que l'attend `POST /events/batch`.
#[derive(Debug, Clone, Serialize)]
pub struct NewEvent {
    pub timestamp: DateTime<Utc>,
    pub event_type: &'static str,
    pub pid: u32,
    pub uid: u32,
    pub comm: String,
    pub syscall: String,
    pub target: String,
    pub syscall_type: i64,
    pub honeypot_id: Option<i64>,
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn record(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(7u64.to_ne_bytes());
        bytes.extend(99u64.to_ne_bytes());
        bytes.extend(42u32.to_ne_bytes());
        bytes.extend(1000u32.to_ne_bytes());
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(1u16.to_ne_bytes());
        bytes.extend((data.len() as u32).to_ne_bytes());
        let mut comm = [0u8; COMM_LEN];
        comm[..4].copy_from_slice(b"bash");
        bytes.extend(comm);
        let mut padded = [0u8; DATA_LEN];
        padded[..data.len()].copy_from_slice(data);
        bytes.extend(padded);
        bytes
    }

    #[test]
    fn a_path_is_read_and_control_characters_are_replaced() {
        let event = Observation::parse(&record(0, b"/srv/leurre\n\x1b[31m")).unwrap();
        assert_eq!((event.pid, event.uid, event.cgroup_id), (42, 1000, 99));
        assert_eq!(event.comm, "bash");
        assert!(event.killed);
        assert_eq!(event.kind, Kind::Open);
        assert_eq!(event.target, "/srv/leurre\u{fffd}\u{fffd}[31m");
    }

    #[test]
    fn an_empty_name_or_path_still_makes_a_valid_event() {
        assert_eq!(
            Observation::parse(&record(1, b"")).unwrap().target,
            "(vide)"
        );
        assert_eq!(
            Observation::parse(&record(1, b"  ")).unwrap().target,
            "(vide)"
        );
    }

    #[test]
    fn destinations_are_decoded_and_local_sockets_ignored() {
        let mut v4 = (libc::AF_INET as u16).to_ne_bytes().to_vec();
        v4.extend(443u16.to_be_bytes());
        v4.extend([203, 0, 113, 9]);
        assert_eq!(
            Observation::parse(&record(2, &v4)).unwrap().target,
            "203.0.113.9:443"
        );

        let mut v6 = (libc::AF_INET6 as u16).to_ne_bytes().to_vec();
        v6.extend(53u16.to_be_bytes());
        v6.extend([0; 4]);
        v6.extend("2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(
            Observation::parse(&record(2, &v6)).unwrap().target,
            "[2001:db8::1]:53"
        );

        let unix = (libc::AF_UNIX as u16).to_ne_bytes();
        assert!(Observation::parse(&record(2, &unix)).is_none());
    }

    #[test]
    fn a_short_or_unknown_record_is_ignored() {
        assert!(Observation::parse(&record(0, b"/a")[..40]).is_none());
        assert!(Observation::parse(&record(9, b"/a")).is_none());
    }
}
