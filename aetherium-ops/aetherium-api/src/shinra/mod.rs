//! Moteur Shinra embarqué (port du prototype FastAPI `apps/shinra/src-engine`).

pub mod docker;
pub mod rag;
pub mod store;

use crate::auth::{AuthUser, bearer_token, verify_token};
use crate::config::Config;
use crate::error::ApiError;
use axum::Json;
use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::response::Response;
use axum::routing::{delete, get, post};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use std::sync::Arc;
use tokio::sync::broadcast;

pub struct ShinraState {
    pub pool: SqlitePool,
    pub docker: docker::ContainerManager,
    pub bus: broadcast::Sender<Value>,
    config: Arc<Config>,
}

impl ShinraState {
    pub async fn new(config: Arc<Config>) -> anyhow::Result<Self> {
        let database_url = config
            .shinra_database_url
            .clone()
            .unwrap_or_else(|| "sqlite:shinra_defense.db?mode=rwc".to_string());
        let pool = store::connect(&database_url).await?;
        let data_dir = config
            .shinra_data_dir
            .clone()
            .unwrap_or_else(dirs_shinra_data);
        std::fs::create_dir_all(&data_dir).ok();
        let (bus, _) = broadcast::channel(256);
        Ok(Self {
            pool,
            docker: docker::ContainerManager::new(std::env::var("SHINRA_RUNTIME").ok(), data_dir),
            bus,
            config,
        })
    }

    fn publish(&self, kind: &str, data: Value) {
        let _ = self.bus.send(json!({ "type": kind, "data": data }));
    }
}

fn dirs_shinra_data() -> std::path::PathBuf {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(|h| {
            std::path::PathBuf::from(h)
                .join(".shinra")
                .join("honeypot-data")
        })
        .unwrap_or_else(|_| std::path::PathBuf::from("honeypot-data"))
}

impl FromRequestParts<Arc<ShinraState>> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<ShinraState>,
    ) -> Result<Self, Self::Rejection> {
        let token = bearer_token(&parts.headers)?;
        if let Some(socle) = &state.config.socle_remote
            && socle.token == token
        {
            return Ok(AuthUser {
                username: "socle-service".to_string(),
                name: "Socle service".to_string(),
                roles: vec!["admin".to_string()],
            });
        }
        let claims = verify_token(&state.config, &token)?;
        Ok(AuthUser::from_claims(claims))
    }
}

pub fn router() -> Router<Arc<ShinraState>> {
    Router::new()
        .route("/health", get(health))
        .route("/stats", get(stats))
        .route("/honeypots", get(list_honeypots).post(create_honeypot))
        .route("/honeypots/{id}", get(get_honeypot).delete(delete_honeypot))
        .route("/events", get(list_events).post(create_event))
        .route("/events/ebpf", get(list_events))
        .route("/events/{id}", get(get_event))
        .route("/artifacts", get(list_artifacts).post(create_artifact))
        .route("/artifacts/{id}", get(get_artifact))
        .route("/rag/artifacts", post(rag_add).delete(rag_clear))
        .route("/rag/artifacts/{id}", delete(rag_delete))
        .route("/rag/query", post(rag_query))
        .route("/rag/correlate", post(rag_correlate))
        .route("/rag/analyze", post(rag_analyze))
        .route("/rag/stats", get(rag_stats))
        .route("/containers", get(list_containers))
        .route("/containers/cleanup", post(containers_cleanup))
        .route("/containers/{id}/stats", get(container_stats))
        .route("/containers/{id}/logs", get(container_logs))
        .route("/ws", get(ws_handler))
}

// ---------- Modèles ----------

#[derive(Debug, Deserialize)]
struct CreateHoneypot {
    #[serde(rename = "type")]
    kind: String,
    endpoint: String,
    container_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreateEvent {
    pid: i64,
    uid: i64,
    comm: String,
    syscall: String,
    target: String,
    syscall_type: i64,
    honeypot_id: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct CreateArtifact {
    event_id: i64,
    #[serde(alias = "type")]
    artifact_type: String,
    value: String,
    confidence: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct EventsQuery {
    limit: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct ArtifactsQuery {
    artifact_type: Option<String>,
    #[serde(alias = "type")]
    kind: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LogsQuery {
    tail: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct CleanupQuery {
    max_age_hours: Option<u64>,
}

// ---------- Handlers ----------

async fn health(State(state): State<Arc<ShinraState>>) -> Json<Value> {
    let (honeypots, events, artifacts) = store::stats(&state.pool).await.unwrap_or((0, 0, 0));
    Json(json!({
        "status": "operational",
        "service": "shinra-defense-engine",
        "timestamp": Utc::now().to_rfc3339(),
        "honeypots": honeypots,
        "events": events,
        "artifacts": artifacts,
    }))
}

async fn stats(State(state): State<Arc<ShinraState>>) -> Result<Json<Value>, ApiError> {
    let (honeypots, events, artifacts) = store::stats(&state.pool).await?;
    Ok(Json(json!({
        "active_honeypots": honeypots,
        "total_events": events,
        "total_artifacts": artifacts,
        "timestamp": Utc::now().to_rfc3339(),
    })))
}

async fn list_honeypots(State(state): State<Arc<ShinraState>>) -> Result<Json<Value>, ApiError> {
    Ok(Json(json!(
        store::list_active_honeypots(&state.pool).await?
    )))
}

async fn get_honeypot(
    State(state): State<Arc<ShinraState>>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    let hp = store::get_honeypot(&state.pool, id)
        .await
        .map_err(|_| ApiError::not_found("honeypot introuvable"))?;
    Ok(Json(json!(hp)))
}

async fn create_honeypot(
    State(state): State<Arc<ShinraState>>,
    _user: AuthUser,
    Json(body): Json<CreateHoneypot>,
) -> Result<Json<Value>, ApiError> {
    let mut container_id = body.container_id.clone();
    let hp = store::create_honeypot(
        &state.pool,
        &body.kind,
        &body.endpoint,
        container_id.as_deref(),
    )
    .await?;

    // Provisionnement best-effort pour les leurres conteneurisés.
    let auto_provision = container_id.is_none()
        && matches!(
            body.kind.to_ascii_lowercase().as_str(),
            "smb" | "ssh" | "http"
        )
        && std::env::var("SHINRA_AUTO_PROVISION").unwrap_or_else(|_| "1".into()) != "0";
    if auto_provision
        && let Some(port) = body
            .endpoint
            .rsplit(':')
            .next()
            .and_then(|p| p.parse::<u16>().ok())
            .or(Some(445))
    {
        let name = format!("shinra-{}-{}", body.kind.to_ascii_lowercase(), hp.id);
        match state.docker.create(&body.kind, &name, port, "bridge").await {
            Ok(id) => {
                if store::set_honeypot_container(&state.pool, hp.id, &id)
                    .await
                    .is_ok()
                {
                    container_id = Some(id);
                }
            }
            Err(e) => tracing::warn!("provisionnement honeypot {} impossible : {e}", hp.id),
        }
    }

    let hp = store::get_honeypot(&state.pool, hp.id).await?;
    state.publish(
        "honeypot_created",
        serde_json::to_value(&hp).unwrap_or(Value::Null),
    );
    Ok(Json(json!({
        "id": hp.id,
        "type": hp.r#type,
        "status": hp.status,
        "endpoint": hp.endpoint,
        "container_id": container_id.or(hp.container_id),
        "created_at": hp.created_at,
        "message": "honeypot créé avec succès",
    })))
}

async fn delete_honeypot(
    State(state): State<Arc<ShinraState>>,
    _user: AuthUser,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    let hp = store::get_honeypot(&state.pool, id)
        .await
        .map_err(|_| ApiError::not_found("honeypot introuvable"))?;
    store::set_honeypot_status(&state.pool, id, "inactive").await?;
    if let Some(cid) = &hp.container_id {
        let _ = state.docker.stop(cid).await;
        let _ = state.docker.remove(cid, true).await;
    }
    state.publish("honeypot_deleted", json!({ "id": id }));
    Ok(Json(
        json!({ "message": "honeypot supprimé avec succès", "id": id }),
    ))
}

async fn list_events(
    State(state): State<Arc<ShinraState>>,
    Query(q): Query<EventsQuery>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(json!(
        store::recent_events(&state.pool, q.limit.unwrap_or(100)).await?
    )))
}

async fn get_event(
    State(state): State<Arc<ShinraState>>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    let ev = store::get_event(&state.pool, id)
        .await
        .map_err(|_| ApiError::not_found("événement introuvable"))?;
    Ok(Json(json!(ev)))
}

async fn create_event(
    State(state): State<Arc<ShinraState>>,
    _user: AuthUser,
    Json(body): Json<CreateEvent>,
) -> Result<Json<Value>, ApiError> {
    let ev = store::create_event(
        &state.pool,
        body.pid,
        body.uid,
        &body.comm,
        &body.syscall,
        &body.target,
        body.syscall_type,
        body.honeypot_id,
    )
    .await?;
    state.publish(
        "ebpf_event",
        json!({ "id": ev.id, "timestamp": ev.timestamp, "pid": ev.pid, "syscall": ev.syscall, "target": ev.target }),
    );
    Ok(Json(json!({
        "id": ev.id,
        "timestamp": ev.timestamp,
        "pid": ev.pid,
        "uid": ev.uid,
        "comm": ev.comm,
        "syscall": ev.syscall,
        "target": ev.target,
        "syscall_type": ev.syscall_type,
        "honeypot_id": ev.honeypot_id,
        "message": "événement enregistré avec succès",
    })))
}

async fn list_artifacts(
    State(state): State<Arc<ShinraState>>,
    Query(q): Query<ArtifactsQuery>,
) -> Result<Json<Value>, ApiError> {
    let kind = q.artifact_type.or(q.kind);
    Ok(Json(json!(
        store::artifacts(&state.pool, kind.as_deref()).await?
    )))
}

async fn get_artifact(
    State(state): State<Arc<ShinraState>>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    let art = store::get_artifact(&state.pool, id)
        .await
        .map_err(|_| ApiError::not_found("artefact introuvable"))?;
    Ok(Json(json!(art)))
}

async fn create_artifact(
    State(state): State<Arc<ShinraState>>,
    _user: AuthUser,
    Json(body): Json<CreateArtifact>,
) -> Result<Json<Value>, ApiError> {
    store::get_event(&state.pool, body.event_id)
        .await
        .map_err(|_| ApiError::bad_request("event_id inexistant"))?;
    let art = store::create_artifact(
        &state.pool,
        body.event_id,
        &body.artifact_type,
        &body.value,
        body.confidence.unwrap_or(0.8),
    )
    .await?;
    state.publish(
        "artifact_extracted",
        json!({ "id": art.id, "type": art.artifact_type, "confidence": art.confidence }),
    );
    Ok(Json(json!({
        "id": art.id,
        "event_id": art.event_id,
        "type": art.artifact_type,
        "value": art.value,
        "confidence": art.confidence,
        "extracted_at": art.extracted_at,
        "message": "artefact extrait avec succès",
    })))
}

// ---------- RAG ----------

async fn rag_add(
    State(state): State<Arc<ShinraState>>,
    Json(req): Json<rag::AddArtifact>,
) -> Result<Json<Value>, ApiError> {
    let id = rag::add_artifact(&state.pool, &req).await?;
    Ok(Json(json!({ "id": id, "status": "added" })))
}

async fn rag_query(
    State(state): State<Arc<ShinraState>>,
    Json(req): Json<rag::QueryRequest>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        json!({ "results": rag::query_similar(&state.pool, &req).await? }),
    ))
}

async fn rag_correlate(
    State(state): State<Arc<ShinraState>>,
    Json(req): Json<rag::CorrelateRequest>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        json!({ "correlations": rag::correlate_artifact(&state.pool, &req.artifact_value, req.artifact_type.as_deref()).await? }),
    ))
}

async fn rag_analyze(Json(req): Json<rag::AnalyzeRequest>) -> Json<Value> {
    Json(rag::analyze_artifact_pattern(
        &req.artifact_value,
        &req.artifact_type,
    ))
}

async fn rag_stats(State(state): State<Arc<ShinraState>>) -> Result<Json<Value>, ApiError> {
    Ok(Json(json!(rag::stats(&state.pool).await?)))
}

async fn rag_delete(
    State(state): State<Arc<ShinraState>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if rag::delete_artifact(&state.pool, &id).await? {
        Ok(Json(json!({ "status": "deleted", "id": id })))
    } else {
        Err(ApiError::not_found("vecteur introuvable"))
    }
}

async fn rag_clear(State(state): State<Arc<ShinraState>>) -> Result<Json<Value>, ApiError> {
    let n = rag::clear(&state.pool).await?;
    Ok(Json(json!({ "status": "cleared", "deleted": n })))
}

// ---------- Conteneurs ----------

async fn list_containers(State(state): State<Arc<ShinraState>>) -> Result<Json<Value>, ApiError> {
    Ok(Json(json!(state.docker.list_honeypots().await?)))
}

async fn container_stats(
    State(state): State<Arc<ShinraState>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(state.docker.stats(&id).await?))
}

async fn container_logs(
    State(state): State<Arc<ShinraState>>,
    Path(id): Path<String>,
    Query(q): Query<LogsQuery>,
) -> Result<Json<Value>, ApiError> {
    let logs = state.docker.logs(&id, q.tail.unwrap_or(100)).await?;
    Ok(Json(
        json!({ "container_id": id, "logs": logs, "tail": q.tail.unwrap_or(100) }),
    ))
}

async fn containers_cleanup(
    State(state): State<Arc<ShinraState>>,
    Query(q): Query<CleanupQuery>,
) -> Result<Json<Value>, ApiError> {
    let removed = state
        .docker
        .cleanup_old(q.max_age_hours.unwrap_or(24))
        .await?;
    Ok(Json(
        json!({ "status": "cleanup_completed", "removed": removed }),
    ))
}

// ---------- WebSocket ----------

async fn ws_handler(ws: WebSocketUpgrade, State(state): State<Arc<ShinraState>>) -> Response {
    ws.on_upgrade(move |socket| handle_socket(socket, state))
}

async fn handle_socket(mut socket: WebSocket, state: Arc<ShinraState>) {
    let mut rx = state.bus.subscribe();
    loop {
        tokio::select! {
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Text(_))) | Some(Ok(Message::Ping(_))) => {
                        if socket.send(Message::Text(json!({"status": "connected"}).to_string().into())).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
            ev = rx.recv() => {
                match ev {
                    Ok(v) => {
                        if socket.send(Message::Text(v.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}
