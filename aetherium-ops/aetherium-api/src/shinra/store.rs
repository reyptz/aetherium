//! Persistance SQLite du moteur Shinra (port de `database.py`).

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{FromRow, SqlitePool};
use std::str::FromStr;

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct Honeypot {
    pub id: i64,
    pub r#type: String,
    pub status: String,
    pub endpoint: String,
    pub container_id: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow, Serialize)]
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

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct Artifact {
    pub id: i64,
    pub event_id: i64,
    pub artifact_type: String,
    pub value: String,
    pub confidence: f64,
    pub extracted_at: DateTime<Utc>,
}

pub async fn connect(database_url: &str) -> Result<SqlitePool> {
    let options = SqliteConnectOptions::from_str(database_url)
        .context("URL SQLite Shinra invalide")?
        .create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(options)
        .await
        .context("connexion SQLite Shinra impossible")?;
    init(&pool).await?;
    Ok(pool)
}

async fn init(pool: &SqlitePool) -> Result<()> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS honeypots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            type TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            endpoint TEXT NOT NULL,
            container_id TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS events_ebpf (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            pid INTEGER NOT NULL,
            uid INTEGER NOT NULL,
            comm TEXT NOT NULL,
            syscall TEXT NOT NULL,
            target TEXT NOT NULL,
            syscall_type INTEGER NOT NULL,
            honeypot_id INTEGER REFERENCES honeypots(id)
        )",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS artifacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER NOT NULL REFERENCES events_ebpf(id),
            artifact_type TEXT NOT NULL,
            value TEXT NOT NULL,
            confidence REAL NOT NULL DEFAULT 0,
            extracted_at TEXT NOT NULL
        )",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS vectors_rag (
            id TEXT PRIMARY KEY,
            embedding TEXT NOT NULL,
            context TEXT NOT NULL,
            artifact_type TEXT NOT NULL,
            value TEXT NOT NULL DEFAULT '',
            similarity_threshold REAL NOT NULL DEFAULT 0.8,
            created_at TEXT NOT NULL
        )",
    )
    .execute(pool)
    .await?;
    // Migration douce pour les bases créées avant l'ajout de `value`.
    let _ = sqlx::query("ALTER TABLE vectors_rag ADD COLUMN value TEXT NOT NULL DEFAULT ''")
        .execute(pool)
        .await;
    Ok(())
}

pub async fn create_honeypot(
    pool: &SqlitePool,
    kind: &str,
    endpoint: &str,
    container_id: Option<&str>,
) -> Result<Honeypot> {
    let now = Utc::now();
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO honeypots (type, status, endpoint, container_id, created_at, updated_at)
         VALUES (?, 'active', ?, ?, ?, ?) RETURNING id",
    )
    .bind(kind)
    .bind(endpoint)
    .bind(container_id)
    .bind(now.to_rfc3339())
    .bind(now.to_rfc3339())
    .fetch_one(pool)
    .await?;
    get_honeypot(pool, id).await
}

pub async fn get_honeypot(pool: &SqlitePool, id: i64) -> Result<Honeypot> {
    sqlx::query_as::<_, Honeypot>("SELECT * FROM honeypots WHERE id = ?")
        .bind(id)
        .fetch_one(pool)
        .await
        .context("honeypot introuvable")
}

pub async fn list_active_honeypots(pool: &SqlitePool) -> Result<Vec<Honeypot>> {
    Ok(
        sqlx::query_as::<_, Honeypot>(
            "SELECT * FROM honeypots WHERE status = 'active' ORDER BY id",
        )
        .fetch_all(pool)
        .await?,
    )
}

pub async fn set_honeypot_status(pool: &SqlitePool, id: i64, status: &str) -> Result<()> {
    sqlx::query("UPDATE honeypots SET status = ?, updated_at = ? WHERE id = ?")
        .bind(status)
        .bind(Utc::now().to_rfc3339())
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn set_honeypot_container(pool: &SqlitePool, id: i64, container_id: &str) -> Result<()> {
    sqlx::query("UPDATE honeypots SET container_id = ?, updated_at = ? WHERE id = ?")
        .bind(container_id)
        .bind(Utc::now().to_rfc3339())
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn create_event(
    pool: &SqlitePool,
    pid: i64,
    uid: i64,
    comm: &str,
    syscall: &str,
    target: &str,
    syscall_type: i64,
    honeypot_id: Option<i64>,
) -> Result<EbpfEvent> {
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO events_ebpf (timestamp, pid, uid, comm, syscall, target, syscall_type, honeypot_id)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(Utc::now().to_rfc3339())
    .bind(pid)
    .bind(uid)
    .bind(comm)
    .bind(syscall)
    .bind(target)
    .bind(syscall_type)
    .bind(honeypot_id)
    .fetch_one(pool)
    .await?;
    get_event(pool, id).await
}

pub async fn get_event(pool: &SqlitePool, id: i64) -> Result<EbpfEvent> {
    sqlx::query_as::<_, EbpfEvent>("SELECT * FROM events_ebpf WHERE id = ?")
        .bind(id)
        .fetch_one(pool)
        .await
        .context("événement introuvable")
}

pub async fn recent_events(pool: &SqlitePool, limit: i64) -> Result<Vec<EbpfEvent>> {
    Ok(sqlx::query_as::<_, EbpfEvent>(
        "SELECT * FROM events_ebpf ORDER BY timestamp DESC, id DESC LIMIT ?",
    )
    .bind(limit.clamp(1, 1000))
    .fetch_all(pool)
    .await?)
}

pub async fn create_artifact(
    pool: &SqlitePool,
    event_id: i64,
    artifact_type: &str,
    value: &str,
    confidence: f64,
) -> Result<Artifact> {
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO artifacts (event_id, artifact_type, value, confidence, extracted_at)
         VALUES (?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(event_id)
    .bind(artifact_type)
    .bind(value)
    .bind(confidence)
    .bind(Utc::now().to_rfc3339())
    .fetch_one(pool)
    .await?;
    get_artifact(pool, id).await
}

pub async fn get_artifact(pool: &SqlitePool, id: i64) -> Result<Artifact> {
    sqlx::query_as::<_, Artifact>("SELECT * FROM artifacts WHERE id = ?")
        .bind(id)
        .fetch_one(pool)
        .await
        .context("artefact introuvable")
}

pub async fn artifacts(pool: &SqlitePool, artifact_type: Option<&str>) -> Result<Vec<Artifact>> {
    match artifact_type {
        Some(t) => Ok(sqlx::query_as::<_, Artifact>(
            "SELECT * FROM artifacts WHERE artifact_type = ? ORDER BY extracted_at DESC, id DESC",
        )
        .bind(t)
        .fetch_all(pool)
        .await?),
        None => Ok(sqlx::query_as::<_, Artifact>(
            "SELECT * FROM artifacts ORDER BY extracted_at DESC, id DESC",
        )
        .fetch_all(pool)
        .await?),
    }
}

pub async fn stats(pool: &SqlitePool) -> Result<(i64, i64, i64)> {
    let honeypots: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM honeypots WHERE status = 'active'")
            .fetch_one(pool)
            .await?;
    let events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM events_ebpf")
        .fetch_one(pool)
        .await?;
    let artifacts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM artifacts")
        .fetch_one(pool)
        .await?;
    Ok((honeypots, events, artifacts))
}
