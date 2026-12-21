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
use serde::Serialize;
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

#[derive(Debug, Clone, Serialize)]
pub struct EbpfEvent {
    pub id: i64,
    pub timestamp: DateTime<Utc>,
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
        ARTIFACTS,
        doc! { "artifact_type": 1, "extracted_at": -1 },
    )
    .await?;
    index(db, VECTORS, doc! { "artifact_type": 1 }).await?;
    Ok(())
}

/// Prochain identifiant entier de la séquence `name`.
async fn next_id(db: &Database, name: &str) -> Result<i64> {
    let counter = coll(db, COUNTERS)
        .find_one_and_update(doc! { "_id": name }, doc! { "$inc": { "seq": 1_i64 } })
        .upsert(true)
        .return_document(ReturnDocument::After)
        .await?
        .ok_or_else(|| anyhow!("compteur {name} indisponible"))?;
    get_i64(&counter, "seq")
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
    endpoint: &str,
    container_id: Option<&str>,
) -> Result<Honeypot> {
    let now = ts(&Utc::now());
    let id = next_id(db, HONEYPOTS).await?;
    coll(db, HONEYPOTS)
        .insert_one(doc! {
            "_id": id,
            "type": kind,
            "status": "active",
            "endpoint": endpoint,
            "container_id": container_id,
            "created_at": &now,
            "updated_at": &now,
        })
        .await?;
    get_honeypot(db, id).await
}

pub async fn get_honeypot(db: &Database, id: i64) -> Result<Honeypot> {
    let d = coll(db, HONEYPOTS)
        .find_one(doc! { "_id": id })
        .await?
        .context("honeypot introuvable")?;
    honeypot(&d)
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

pub async fn set_honeypot_status(db: &Database, id: i64, status: &str) -> Result<()> {
    coll(db, HONEYPOTS)
        .update_one(
            doc! { "_id": id },
            doc! { "$set": { "status": status, "updated_at": ts(&Utc::now()) } },
        )
        .await?;
    Ok(())
}

pub async fn set_honeypot_container(db: &Database, id: i64, container_id: &str) -> Result<()> {
    coll(db, HONEYPOTS)
        .update_one(
            doc! { "_id": id },
            doc! { "$set": { "container_id": container_id, "updated_at": ts(&Utc::now()) } },
        )
        .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn create_event(
    db: &Database,
    pid: i64,
    uid: i64,
    comm: &str,
    syscall: &str,
    target: &str,
    syscall_type: i64,
    honeypot_id: Option<i64>,
) -> Result<EbpfEvent> {
    let id = next_id(db, EVENTS).await?;
    coll(db, EVENTS)
        .insert_one(doc! {
            "_id": id,
            "timestamp": ts(&Utc::now()),
            "pid": pid,
            "uid": uid,
            "comm": comm,
            "syscall": syscall,
            "target": target,
            "syscall_type": syscall_type,
            "honeypot_id": honeypot_id,
        })
        .await?;
    get_event(db, id).await
}

pub async fn get_event(db: &Database, id: i64) -> Result<EbpfEvent> {
    let d = coll(db, EVENTS)
        .find_one(doc! { "_id": id })
        .await?
        .context("événement introuvable")?;
    event(&d)
}

pub async fn recent_events(db: &Database, limit: i64) -> Result<Vec<EbpfEvent>> {
    find_all(
        db,
        EVENTS,
        doc! {},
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
    let id = next_id(db, ARTIFACTS).await?;
    coll(db, ARTIFACTS)
        .insert_one(doc! {
            "_id": id,
            "event_id": event_id,
            "artifact_type": artifact_type,
            "value": value,
            "confidence": confidence,
            "extracted_at": ts(&Utc::now()),
        })
        .await?;
    get_artifact(db, id).await
}

pub async fn get_artifact(db: &Database, id: i64) -> Result<Artifact> {
    let d = coll(db, ARTIFACTS)
        .find_one(doc! { "_id": id })
        .await?
        .context("artefact introuvable")?;
    artifact(&d)
}

pub async fn artifacts(db: &Database, artifact_type: Option<&str>) -> Result<Vec<Artifact>> {
    let filter = match artifact_type {
        Some(t) => doc! { "artifact_type": t },
        None => doc! {},
    };
    find_all(
        db,
        ARTIFACTS,
        filter,
        doc! { "extracted_at": -1, "_id": -1 },
        None,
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
    let events = coll(db, EVENTS).count_documents(doc! {}).await?;
    let artifacts = coll(db, ARTIFACTS).count_documents(doc! {}).await?;
    let n = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    Ok((n(honeypots), n(events), n(artifacts)))
}
