//! Persistance MongoDB du moteur Shinra.
//!
//! Les identifiants restent des entiers croissants (ils apparaissent dans
//! l'API et dans les événements eBPF) : ils sont attribués par la collection
//! `shinra_counters`.

use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, SecondsFormat, Utc};
use mongodb::bson::{Bson, Document, doc};
use mongodb::options::{ClientOptions, IndexOptions, ReturnDocument};
use mongodb::{Client, Collection, Database, IndexModel};
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const HONEYPOTS: &str = "shinra_honeypots";
pub const EVENTS: &str = "shinra_events_ebpf";
pub const ARTIFACTS: &str = "shinra_artifacts";
pub const VECTORS: &str = "shinra_vectors_rag";
const COUNTERS: &str = "shinra_counters";
const DEFAULT_DATABASE: &str = "aetherium";

#[derive(Debug, Clone, Serialize)]
pub struct Honeypot {
    pub id: i64,
    pub r#type: String,
    pub status: String,
    pub endpoint: String,
    pub container_id: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Nature d'un événement transmis par l'agent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventType {
    /// Appel système observé sur un leurre.
    #[default]
    Detection,
    /// Seuil d'activité dépassé par un processus.
    Alert,
    /// Indice relevé (artefact).
    Extraction,
    /// Processus arrêté par l'agent.
    Neutralization,
}

impl EventType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Detection => "detection",
            Self::Alert => "alert",
            Self::Extraction => "extraction",
            Self::Neutralization => "neutralization",
        }
    }

    fn parse(value: &str) -> Self {
        match value {
            "alert" => Self::Alert,
            "extraction" => Self::Extraction,
            "neutralization" => Self::Neutralization,
            _ => Self::Detection,
        }
    }
}

/// Événement à enregistrer.
#[derive(Debug, Clone, Deserialize)]
pub struct NewEvent {
    /// Date de l'observation ; celle de la réception par défaut.
    pub timestamp: Option<DateTime<Utc>>,
    #[serde(default)]
    pub event_type: EventType,
    pub pid: i64,
    pub uid: i64,
    pub comm: String,
    pub syscall: String,
    pub target: String,
    #[serde(default)]
    pub syscall_type: i64,
    pub honeypot_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EbpfEvent {
    pub id: i64,
    pub timestamp: DateTime<Utc>,
    pub event_type: EventType,
    pub pid: i64,
    pub uid: i64,
    pub comm: String,
    pub syscall: String,
    pub target: String,
    pub syscall_type: i64,
    pub honeypot_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Artifact {
    pub id: i64,
    pub event_id: i64,
    pub artifact_type: String,
    pub value: String,
    pub confidence: f64,
    pub extracted_at: DateTime<Utc>,
}

/// Horodatage de largeur fixe : l'ordre lexicographique est chronologique.
pub fn ts(t: &DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Micros, true)
}

pub fn parse_ts(d: &Document, key: &str) -> Result<DateTime<Utc>> {
    let s = d.get_str(key).with_context(|| format!("champ {key}"))?;
    Ok(DateTime::parse_from_rfc3339(s)
        .with_context(|| format!("horodatage invalide ({s})"))?
        .with_timezone(&Utc))
}

pub fn get_i64(d: &Document, key: &str) -> Result<i64> {
    match d.get(key) {
        Some(Bson::Int64(v)) => Ok(*v),
        Some(Bson::Int32(v)) => Ok(i64::from(*v)),
        other => Err(anyhow!("champ {key} : entier attendu, {other:?}")),
    }
}

fn get_opt_i64(d: &Document, key: &str) -> Option<i64> {
    get_i64(d, key).ok()
}

pub fn get_string(d: &Document, key: &str) -> Result<String> {
    Ok(d.get_str(key)
        .with_context(|| format!("champ {key}"))?
        .to_string())
}

fn get_f64(d: &Document, key: &str) -> f64 {
    match d.get(key) {
        Some(Bson::Double(v)) => *v,
        Some(Bson::Int32(v)) => f64::from(*v),
        Some(Bson::Int64(v)) => *v as f64,
        _ => 0.0,
    }
}

pub fn coll(db: &Database, name: &str) -> Collection<Document> {
    db.collection(name)
}

/// Documents correspondant au filtre, dans l'ordre demandé.
pub async fn find_all(
    db: &Database,
    name: &str,
    filter: Document,
    sort: Document,
    limit: Option<i64>,
) -> Result<Vec<Document>> {
    let collection = coll(db, name);
    let mut find = collection.find(filter).sort(sort);
    if let Some(l) = limit {
        find = find.limit(l);
    }
    let mut cursor = find.await?;
    let mut out = Vec::new();
    while cursor.advance().await? {
        out.push(cursor.deserialize_current()?);
    }
    Ok(out)
}

/// Se connecte à MongoDB. La base est celle du chemin de l'URL, sinon
/// `aetherium` (la même que le moteur socle : collections préfixées).
pub async fn connect(url: &str) -> Result<Database> {
    let mut options = ClientOptions::parse(url)
        .await
        .context("URL MongoDB invalide")?;
    options
        .app_name
        .get_or_insert_with(|| "aetherium-shinra".into());
    options
        .server_selection_timeout
        .get_or_insert(Duration::from_secs(10));
    let name = options
        .default_database
        .clone()
        .unwrap_or_else(|| DEFAULT_DATABASE.into());
    let db = Client::with_options(options)?.database(&name);
    db.run_command(doc! { "ping": 1 })
        .await
        .context("connexion MongoDB impossible")?;
    init(&db).await?;
    Ok(db)
}

async fn index(db: &Database, name: &str, keys: Document) -> Result<()> {
    let model = IndexModel::builder()
        .keys(keys)
        .options(IndexOptions::builder().build())
        .build();
    coll(db, name).create_index(model).await?;
    Ok(())
}

async fn init(db: &Database) -> Result<()> {
    index(db, HONEYPOTS, doc! { "status": 1 }).await?;
    index(db, EVENTS, doc! { "timestamp": -1, "_id": -1 }).await?;
    index(
        db,
        EVENTS,
        doc! { "event_type": 1, "timestamp": -1, "_id": -1 },
    )
    .await?;
    // Purge par MongoDB des événements enregistrés avec une date d'expiration
    // (AETHERIUM_SHINRA_EVENT_RETENTION_DAYS) ; les autres sont conservés.
    let expiry = IndexModel::builder()
        .keys(doc! { "expires_at": 1 })
        .options(IndexOptions::builder().expire_after(Duration::ZERO).build())
        .build();
    coll(db, EVENTS).create_index(expiry).await?;
    index(
        db,
        ARTIFACTS,
        doc! { "artifact_type": 1, "extracted_at": -1 },
    )
    .await?;
    index(db, VECTORS, doc! { "artifact_type": 1 }).await?;
    Ok(())
}

/// Réserve `count` identifiants entiers consécutifs et renvoie le premier.
async fn next_ids(db: &Database, name: &str, count: i64) -> Result<i64> {
    let counter = coll(db, COUNTERS)
        .find_one_and_update(doc! { "_id": name }, doc! { "$inc": { "seq": count } })
        .upsert(true)
        .return_document(ReturnDocument::After)
        .await?
        .ok_or_else(|| anyhow!("compteur {name} indisponible"))?;
    Ok(get_i64(&counter, "seq")? - count + 1)
}

fn honeypot(d: &Document) -> Result<Honeypot> {
    Ok(Honeypot {
        id: get_i64(d, "_id")?,
        r#type: get_string(d, "type")?,
        status: get_string(d, "status")?,
        endpoint: get_string(d, "endpoint")?,
        container_id: d.get_str("container_id").ok().map(str::to_string),
        created_at: parse_ts(d, "created_at")?,
    })
}

fn event(d: &Document) -> Result<EbpfEvent> {
    Ok(EbpfEvent {
        id: get_i64(d, "_id")?,
        timestamp: parse_ts(d, "timestamp")?,
        event_type: EventType::parse(d.get_str("event_type").unwrap_or_default()),
        pid: get_i64(d, "pid")?,
        uid: get_i64(d, "uid")?,
        comm: get_string(d, "comm")?,
        syscall: get_string(d, "syscall")?,
        target: get_string(d, "target")?,
        syscall_type: get_i64(d, "syscall_type")?,
        honeypot_id: get_opt_i64(d, "honeypot_id"),
    })
}

fn artifact(d: &Document) -> Result<Artifact> {
    Ok(Artifact {
        id: get_i64(d, "_id")?,
        event_id: get_i64(d, "event_id")?,
        artifact_type: get_string(d, "artifact_type")?,
        value: get_string(d, "value")?,
        confidence: get_f64(d, "confidence"),
        extracted_at: parse_ts(d, "extracted_at")?,
    })
}

pub async fn create_honeypot(
    db: &Database,
    kind: &str,
    status: &str,
    endpoint: &str,
    container_id: Option<&str>,
) -> Result<Honeypot> {
    let now = truncate(Utc::now());
    let id = next_ids(db, HONEYPOTS, 1).await?;
    coll(db, HONEYPOTS)
        .insert_one(doc! {
            "_id": id,
            "type": kind,
            "status": status,
            "endpoint": endpoint,
            "container_id": container_id,
            "created_at": ts(&now),
            "updated_at": ts(&now),
        })
        .await?;
    Ok(Honeypot {
        id,
        r#type: kind.to_string(),
        status: status.to_string(),
        endpoint: endpoint.to_string(),
        container_id: container_id.map(str::to_string),
        created_at: now,
    })
}

pub async fn get_honeypot(db: &Database, id: i64) -> Result<Option<Honeypot>> {
    coll(db, HONEYPOTS)
        .find_one(doc! { "_id": id })
        .await?
        .as_ref()
        .map(honeypot)
        .transpose()
}

pub async fn list_active_honeypots(db: &Database) -> Result<Vec<Honeypot>> {
    find_all(
        db,
        HONEYPOTS,
        doc! { "status": "active" },
        doc! { "_id": 1 },
        None,
    )
    .await?
    .iter()
    .map(honeypot)
    .collect()
}

/// Change l'état d'un leurre et, s'il est fourni, son conteneur.
pub async fn update_honeypot(
    db: &Database,
    id: i64,
    status: &str,
    container_id: Option<&str>,
) -> Result<()> {
    let mut set = doc! { "status": status, "updated_at": ts(&Utc::now()) };
    if let Some(container_id) = container_id {
        set.insert("container_id", container_id);
    }
    coll(db, HONEYPOTS)
        .update_one(doc! { "_id": id }, doc! { "$set": set })
        .await?;
    Ok(())
}

/// Précision de stockage : la microseconde.
fn truncate(t: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(t.timestamp_micros()).unwrap_or(t)
}

/// Enregistre un lot d'événements ; les identifiants se suivent.
pub async fn create_events(
    db: &Database,
    events: Vec<NewEvent>,
    retention: Option<Duration>,
) -> Result<Vec<EbpfEvent>> {
    if events.is_empty() {
        return Ok(Vec::new());
    }
    let first = next_ids(db, EVENTS, i64::try_from(events.len())?).await?;
    let now = truncate(Utc::now());
    let stored: Vec<EbpfEvent> = (first..)
        .zip(events)
        .map(|(id, e)| EbpfEvent {
            id,
            // L'horloge d'un agent peut être fausse : jamais dans le futur.
            timestamp: e.timestamp.map_or(now, |t| truncate(t).min(now)),
            event_type: e.event_type,
            pid: e.pid,
            uid: e.uid,
            comm: e.comm,
            syscall: e.syscall,
            target: e.target,
            syscall_type: e.syscall_type,
            honeypot_id: e.honeypot_id,
        })
        .collect();
    let expires_at =
        retention.map(|r| mongodb::bson::DateTime::from_millis(now.timestamp_millis() + millis(r)));
    let documents = stored.iter().map(|e| {
        let mut d = doc! {
            "_id": e.id,
            "timestamp": ts(&e.timestamp),
            "event_type": e.event_type.as_str(),
            "pid": e.pid,
            "uid": e.uid,
            "comm": &e.comm,
            "syscall": &e.syscall,
            "target": &e.target,
            "syscall_type": e.syscall_type,
            "honeypot_id": e.honeypot_id,
        };
        if let Some(at) = expires_at {
            d.insert("expires_at", at);
        }
        d
    });
    coll(db, EVENTS).insert_many(documents).await?;
    Ok(stored)
}

fn millis(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

pub async fn get_event(db: &Database, id: i64) -> Result<Option<EbpfEvent>> {
    coll(db, EVENTS)
        .find_one(doc! { "_id": id })
        .await?
        .as_ref()
        .map(event)
        .transpose()
}

pub async fn recent_events(
    db: &Database,
    event_type: Option<EventType>,
    honeypot_id: Option<i64>,
    limit: i64,
) -> Result<Vec<EbpfEvent>> {
    let mut filter = doc! {};
    match event_type {
        // Les anciens événements n'ont pas de type : ce sont des détections.
        Some(EventType::Detection) => {
            filter.insert("event_type", doc! { "$in": ["detection", Bson::Null] });
        }
        Some(other) => {
            filter.insert("event_type", other.as_str());
        }
        None => {}
    }
    if let Some(id) = honeypot_id {
        filter.insert("honeypot_id", id);
    }
    find_all(
        db,
        EVENTS,
        filter,
        doc! { "timestamp": -1, "_id": -1 },
        Some(limit.clamp(1, 1000)),
    )
    .await?
    .iter()
    .map(event)
    .collect()
}

pub async fn create_artifact(
    db: &Database,
    event_id: i64,
    artifact_type: &str,
    value: &str,
    confidence: f64,
) -> Result<Artifact> {
    let id = next_ids(db, ARTIFACTS, 1).await?;
    let now = truncate(Utc::now());
    coll(db, ARTIFACTS)
        .insert_one(doc! {
            "_id": id,
            "event_id": event_id,
            "artifact_type": artifact_type,
            "value": value,
            "confidence": confidence,
            "extracted_at": ts(&now),
        })
        .await?;
    Ok(Artifact {
        id,
        event_id,
        artifact_type: artifact_type.to_string(),
        value: value.to_string(),
        confidence,
        extracted_at: now,
    })
}

pub async fn get_artifact(db: &Database, id: i64) -> Result<Option<Artifact>> {
    coll(db, ARTIFACTS)
        .find_one(doc! { "_id": id })
        .await?
        .as_ref()
        .map(artifact)
        .transpose()
}

pub async fn artifacts(
    db: &Database,
    artifact_type: Option<&str>,
    limit: i64,
) -> Result<Vec<Artifact>> {
    let filter = match artifact_type {
        Some(t) => doc! { "artifact_type": t },
        None => doc! {},
    };
    find_all(
        db,
        ARTIFACTS,
        filter,
        doc! { "extracted_at": -1, "_id": -1 },
        Some(limit.clamp(1, 1000)),
    )
    .await?
    .iter()
    .map(artifact)
    .collect()
}

pub async fn stats(db: &Database) -> Result<(i64, i64, i64)> {
    let honeypots = coll(db, HONEYPOTS)
        .count_documents(doc! { "status": "active" })
        .await?;
    // Lu dans les métadonnées : ces collections peuvent devenir très grandes.
    let events = coll(db, EVENTS).estimated_document_count().await?;
    let artifacts = coll(db, ARTIFACTS).estimated_document_count().await?;
    let n = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    Ok((n(honeypots), n(events), n(artifacts)))
}
