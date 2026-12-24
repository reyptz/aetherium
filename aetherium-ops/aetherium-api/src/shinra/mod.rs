//! Moteur Shinra embarqué : leurres (honeypots), événements de l'agent eBPF,
//! artefacts et recherche d'indices.
//!
//! La passerelle authentifie chaque requête et applique [`authorize`] avant
//! d'entrer dans ce routeur.

pub mod docker;
pub mod rag;
pub mod store;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::broadcast;

use crate::auth::{AGENT_ROLE, AuthUser};
use crate::config::Config;
use crate::error::ApiError;
use crate::extract::{Json, Path, Query};
use crate::proxy::{ensure_can_write, is_safe_method};

/// Événements acceptés par requête d'ingestion.
const MAX_BATCH: usize = 500;

pub struct ShinraState {
    pub db: mongodb::Database,
    pub docker: docker::ContainerManager,
    pub bus: broadcast::Sender<Value>,
    auto_provision: bool,
    event_retention: Option<Duration>,
    /// Durée maximale d'un flux `/ws` : celle d'un jeton de session.
    stream_ttl: Duration,
}

impl ShinraState {
    pub async fn new(config: &Config) -> anyhow::Result<Self> {
        let url = config
            .mongodb_url
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("AETHERIUM_MONGODB_URL n'est pas défini"))?;
        let db = store::connect(url).await?;
        let shinra = &config.shinra;
        let (bus, _) = broadcast::channel(256);
        Ok(Self {
            db,
            docker: docker::ContainerManager::new(
                shinra.runtime.clone(),
                shinra.data_dir.clone(),
                shinra.images.clone(),
            ),
            bus,
            auto_provision: shinra.auto_provision,
            event_retention: shinra.event_retention,
            stream_ttl: Duration::from_secs(config.jwt_ttl_secs),
        })
    }

    /// Vrai si MongoDB répond.
    pub async fn ping(&self) -> bool {
        let ping = self.db.run_command(mongodb::bson::doc! { "ping": 1 });
        matches!(
            tokio::time::timeout(Duration::from_secs(2), ping).await,
            Ok(Ok(_))
        )
    }

    /// Compteurs au format texte de Prometheus.
    pub async fn render_metrics(&self) -> anyhow::Result<String> {
        let (honeypots, events, artifacts) = store::stats(&self.db).await?;
        Ok(format!(
            "# HELP shinra_honeypots_active Leurres actifs.\n\
             # TYPE shinra_honeypots_active gauge\n\
             shinra_honeypots_active {honeypots}\n\
             # HELP shinra_events Événements conservés.\n\
             # TYPE shinra_events gauge\n\
             shinra_events {events}\n\
             # HELP shinra_artifacts Artefacts conservés.\n\
             # TYPE shinra_artifacts gauge\n\
             shinra_artifacts {artifacts}\n"
        ))
    }

    fn publish(&self, kind: &str, data: Value) {
        let _ = self.bus.send(json!({ "type": kind, "data": data }));
    }
}

/// Droits sur Shinra : toute requête qui n'est pas une lecture exige un rôle
/// d'écriture, sauf les calculs de similarité, en POST mais sans effet.
/// L'agent eBPF ne peut qu'envoyer ce qu'il observe et lire les leurres.
pub fn authorize(
    write_roles: &[String],
    user: &AuthUser,
    method: &Method,
    path: &str,
) -> Result<(), ApiError> {
    const COMPUTATIONS: [&str; 3] = ["/rag/query", "/rag/correlate", "/rag/analyze"];
    if user.roles.iter().any(|role| role == AGENT_ROLE) {
        let allowed = match *method {
            Method::GET => path == "/honeypots",
            Method::POST => ["/events", "/events/batch", "/artifacts"].contains(&path),
            _ => false,
        };
        return if allowed {
            Ok(())
        } else {
            Err(ApiError::forbidden(
                "le jeton de l'agent ne permet que l'envoi d'événements et d'artefacts",
            ))
        };
    }
    if is_safe_method(method) || (method == Method::POST && COMPUTATIONS.contains(&path)) {
        return Ok(());
    }
    ensure_can_write(user, write_roles)
}

pub fn router() -> Router<Arc<ShinraState>> {
    Router::new()
        .route("/health", get(health))
        .route("/stats", get(stats))
        .route("/honeypots", get(list_honeypots).post(create_honeypot))
        .route("/honeypots/{id}", get(get_honeypot).delete(delete_honeypot))
        .route("/events", get(list_events).post(create_event))
        .route("/events/batch", post(create_events))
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
        .fallback(|| async { ApiError::not_found("route Shinra inconnue") })
}

type Shared = State<Arc<ShinraState>>;
type Reply = Result<axum::Json<Value>, ApiError>;

fn reply(value: Value) -> Reply {
    Ok(axum::Json(value))
}

// ---------- Contrôle des entrées ----------

/// Texte court et imprimable ; `max` est en octets.
fn check_text(field: &str, value: &str, max: usize) -> Result<(), ApiError> {
    if value.trim().is_empty() {
        return Err(ApiError::bad_request(format!("{field} est vide")));
    }
    if value.len() > max {
        return Err(ApiError::bad_request(format!(
            "{field} dépasse {max} octets"
        )));
    }
    Ok(())
}

fn check_event(event: &store::NewEvent) -> Result<(), ApiError> {
    if event.pid < 0 || event.uid < 0 {
        return Err(ApiError::bad_request("pid et uid doivent être positifs"));
    }
    check_text("comm", &event.comm, 256)?;
    check_text("syscall", &event.syscall, 64)?;
    check_text("target", &event.target, 4096)
}

/// Adresse d'écoute d'un leurre conteneurisé.
fn listen_address(endpoint: &str) -> Result<SocketAddr, ApiError> {
    let normalized = match endpoint.strip_prefix("localhost:") {
        Some(port) => format!("127.0.0.1:{port}"),
        None => endpoint.to_string(),
    };
    normalized
        .parse::<SocketAddr>()
        .ok()
        .filter(|address| address.port() != 0)
        .ok_or_else(|| {
            ApiError::bad_request("endpoint attendu : adresse IP et port, ex. 0.0.0.0:2222")
        })
}

// ---------- État ----------

/// Sonde publique : ni compteur, ni détail.
async fn health(State(state): Shared) -> Response {
    let (code, status) = if state.ping().await {
        (StatusCode::OK, "operational")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "degraded")
    };
    let body = json!({
        "status": status,
        "service": "shinra-defense-engine",
        "timestamp": Utc::now().to_rfc3339(),
    });
    (code, axum::Json(body)).into_response()
}

async fn stats(State(state): Shared) -> Reply {
    let (honeypots, events, artifacts) = store::stats(&state.db).await?;
    let last = store::recent_events(&state.db, None, None, 1).await?;
    reply(json!({
        "active_honeypots": honeypots,
        "total_events": events,
        "total_artifacts": artifacts,
        "last_event_at": last.first().map(|event| event.timestamp),
        "timestamp": Utc::now().to_rfc3339(),
    }))
}

// ---------- Leurres ----------

#[derive(Debug, Deserialize)]
struct CreateHoneypot {
    #[serde(rename = "type")]
    kind: String,
    endpoint: String,
    container_id: Option<String>,
}

async fn list_honeypots(State(state): Shared) -> Reply {
    reply(json!(store::list_active_honeypots(&state.db).await?))
}

async fn find_honeypot(state: &ShinraState, id: i64) -> Result<store::Honeypot, ApiError> {
    store::get_honeypot(&state.db, id)
        .await?
        .ok_or_else(|| ApiError::not_found("honeypot introuvable"))
}

async fn get_honeypot(State(state): Shared, Path(id): Path<i64>) -> Reply {
    reply(json!(find_honeypot(&state, id).await?))
}

async fn create_honeypot(
    State(state): Shared,
    Extension(user): Extension<AuthUser>,
    Json(body): Json<CreateHoneypot>,
) -> Reply {
    let kind = body.kind.trim().to_ascii_lowercase();
    let endpoint = body.endpoint.trim();
    check_text("type", &kind, 32)?;
    check_text("endpoint", endpoint, 255)?;
    let known_kind = kind
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !known_kind {
        return Err(ApiError::bad_request(
            "type de leurre invalide : lettres, chiffres et tirets seulement",
        ));
    }
    let external = body
        .container_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty());
    if let Some(id) = external {
        check_text("container_id", id, 128)?;
    }

    let provision = external.is_none()
        && state.auto_provision
        && docker::ContainerManager::can_provision(&kind);
    let (honeypot, message) = if provision {
        let listen = listen_address(endpoint)?;
        let honeypot = provision_honeypot(&state, &kind, endpoint, listen).await?;
        let message = format!("leurre {kind} démarré sur {listen}");
        (honeypot, message)
    } else {
        // Leurre géré ailleurs : Shinra l'enregistre pour lui rattacher les
        // événements, sans jamais toucher à son conteneur.
        let honeypot =
            store::create_honeypot(&state.db, &kind, "active", endpoint, external).await?;
        let message = format!("leurre {kind} déclaré, son conteneur n'est pas géré par Shinra");
        (honeypot, message)
    };
    tracing::info!(
        utilisateur = %user.username,
        leurre = honeypot.id,
        "{message}"
    );
    state.publish("honeypot_created", json!(honeypot));
    let mut body = json!(honeypot);
    body["provisioned"] = json!(provision);
    body["message"] = json!(message);
    reply(body)
}

/// Un leurre dont le conteneur ne démarre pas n'est jamais listé comme actif.
async fn provision_honeypot(
    state: &ShinraState,
    kind: &str,
    endpoint: &str,
    listen: SocketAddr,
) -> Result<store::Honeypot, ApiError> {
    let mut honeypot =
        store::create_honeypot(&state.db, kind, "provisioning", endpoint, None).await?;
    match state.docker.create(kind, honeypot.id, listen).await {
        Ok(container) => {
            store::update_honeypot(&state.db, honeypot.id, "active", Some(&container)).await?;
            honeypot.status = "active".to_string();
            honeypot.container_id = Some(container);
            Ok(honeypot)
        }
        Err(error) => {
            tracing::warn!(leurre = honeypot.id, "conteneur non démarré : {error:#}");
            store::update_honeypot(&state.db, honeypot.id, "failed", None).await?;
            Err(ApiError::bad_gateway(format!(
                "le conteneur du leurre n'a pas démarré : {error:#}"
            )))
        }
    }
}

async fn delete_honeypot(
    State(state): Shared,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> Reply {
    let honeypot = find_honeypot(&state, id).await?;
    let removed = match &honeypot.container_id {
        None => Ok(false),
        Some(container) => state.docker.remove(container).await,
    };
    store::update_honeypot(&state.db, id, "inactive", None).await?;
    let message = match (&honeypot.container_id, &removed) {
        (_, Ok(true)) => "leurre et conteneur supprimés".to_string(),
        (None, _) => "leurre supprimé".to_string(),
        (Some(_), Ok(false)) => {
            "leurre supprimé ; son conteneur, absent ou géré ailleurs, n'a pas été touché"
                .to_string()
        }
        (Some(container), Err(error)) => {
            tracing::warn!(leurre = id, "conteneur non supprimé : {error:#}");
            format!("leurre supprimé, mais son conteneur {container} n'a pas pu l'être : {error:#}")
        }
    };
    tracing::info!(utilisateur = %user.username, leurre = id, "{message}");
    state.publish("honeypot_deleted", json!({ "id": id }));
    reply(json!({
        "id": id,
        "container_removed": removed.unwrap_or(false),
        "message": message,
    }))
}

// ---------- Événements ----------

#[derive(Debug, Deserialize)]
struct EventsQuery {
    limit: Option<i64>,
    event_type: Option<store::EventType>,
    honeypot_id: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct EventBatch {
    events: Vec<store::NewEvent>,
}

async fn list_events(State(state): Shared, Query(q): Query<EventsQuery>) -> Reply {
    let limit = q.limit.unwrap_or(100);
    reply(json!(
        store::recent_events(&state.db, q.event_type, q.honeypot_id, limit).await?
    ))
}

async fn get_event(State(state): Shared, Path(id): Path<i64>) -> Reply {
    let event = store::get_event(&state.db, id)
        .await?
        .ok_or_else(|| ApiError::not_found("événement introuvable"))?;
    reply(json!(event))
}

async fn record_events(
    state: &ShinraState,
    events: Vec<store::NewEvent>,
) -> Result<Vec<store::EbpfEvent>, ApiError> {
    for event in &events {
        check_event(event)?;
    }
    let stored = store::create_events(&state.db, events, state.event_retention).await?;
    for event in &stored {
        state.publish("ebpf_event", json!(event));
    }
    Ok(stored)
}

async fn create_event(State(state): Shared, Json(event): Json<store::NewEvent>) -> Reply {
    let stored = record_events(&state, vec![event]).await?;
    let mut body = json!(stored.first());
    body["message"] = json!("événement enregistré avec succès");
    reply(body)
}

async fn create_events(State(state): Shared, Json(batch): Json<EventBatch>) -> Reply {
    if batch.events.len() > MAX_BATCH {
        return Err(ApiError::bad_request(format!(
            "{} événements dans la requête, {MAX_BATCH} au maximum",
            batch.events.len()
        )));
    }
    let stored = record_events(&state, batch.events).await?;
    let ids: Vec<i64> = stored.iter().map(|event| event.id).collect();
    reply(json!({ "accepted": ids.len(), "ids": ids }))
}

// ---------- Artefacts ----------

#[derive(Debug, Deserialize)]
struct CreateArtifact {
    event_id: i64,
    #[serde(alias = "type")]
    artifact_type: String,
    value: String,
    confidence: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct ArtifactsQuery {
    artifact_type: Option<String>,
    #[serde(alias = "type")]
    kind: Option<String>,
    limit: Option<i64>,
}

async fn list_artifacts(State(state): Shared, Query(q): Query<ArtifactsQuery>) -> Reply {
    let kind = q.artifact_type.or(q.kind);
    let limit = q.limit.unwrap_or(500);
    reply(json!(
        store::artifacts(&state.db, kind.as_deref(), limit).await?
    ))
}

async fn get_artifact(State(state): Shared, Path(id): Path<i64>) -> Reply {
    let artifact = store::get_artifact(&state.db, id)
        .await?
        .ok_or_else(|| ApiError::not_found("artefact introuvable"))?;
    reply(json!(artifact))
}

async fn create_artifact(State(state): Shared, Json(body): Json<CreateArtifact>) -> Reply {
    check_text("artifact_type", &body.artifact_type, 64)?;
    check_text("value", &body.value, 16 * 1024)?;
    let confidence = body.confidence.unwrap_or(0.8);
    if !(0.0..=1.0).contains(&confidence) {
        return Err(ApiError::bad_request("confidence va de 0 à 1"));
    }
    if store::get_event(&state.db, body.event_id).await?.is_none() {
        return Err(ApiError::bad_request("event_id inexistant"));
    }
    let artifact = store::create_artifact(
        &state.db,
        body.event_id,
        &body.artifact_type,
        &body.value,
        confidence,
    )
    .await?;
    state.publish(
        "artifact_extracted",
        json!({
            "id": artifact.id,
            "type": artifact.artifact_type,
            "confidence": artifact.confidence,
        }),
    );
    let mut body = json!(artifact);
    body["type"] = body["artifact_type"].clone();
    body["message"] = json!("artefact extrait avec succès");
    reply(body)
}

// ---------- Recherche d'indices ----------

async fn rag_add(State(state): Shared, Json(req): Json<rag::AddArtifact>) -> Reply {
    check_text("artifact_type", &req.artifact_type, 64)?;
    check_text("value", &req.value, 16 * 1024)?;
    let id = rag::add_artifact(&state.db, &req).await?;
    reply(json!({ "id": id, "status": "added" }))
}

async fn rag_query(State(state): Shared, Json(req): Json<rag::QueryRequest>) -> Reply {
    reply(json!({ "results": rag::query_similar(&state.db, &req).await? }))
}

async fn rag_correlate(State(state): Shared, Json(req): Json<rag::CorrelateRequest>) -> Reply {
    let found =
        rag::correlate_artifact(&state.db, &req.artifact_value, req.artifact_type.as_deref())
            .await?;
    reply(json!({ "correlations": found }))
}

async fn rag_analyze(Json(req): Json<rag::AnalyzeRequest>) -> axum::Json<Value> {
    axum::Json(rag::analyze_artifact_pattern(
        &req.artifact_value,
        &req.artifact_type,
    ))
}

async fn rag_stats(State(state): Shared) -> Reply {
    reply(json!(rag::stats(&state.db).await?))
}

async fn rag_delete(State(state): Shared, Path(id): Path<String>) -> Reply {
    if rag::delete_artifact(&state.db, &id).await? {
        reply(json!({ "status": "deleted", "id": id }))
    } else {
        Err(ApiError::not_found("vecteur introuvable"))
    }
}

async fn rag_clear(State(state): Shared, Extension(user): Extension<AuthUser>) -> Reply {
    let deleted = rag::clear(&state.db).await?;
    tracing::info!(utilisateur = %user.username, deleted, "index des indices vidé");
    reply(json!({ "status": "cleared", "deleted": deleted }))
}

// ---------- Conteneurs ----------

#[derive(Debug, Deserialize)]
struct LogsQuery {
    tail: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct CleanupQuery {
    max_age_hours: Option<u32>,
}

/// Le détail (adresse du démon, commande) reste dans les journaux.
fn runtime_error(error: &anyhow::Error) -> ApiError {
    tracing::warn!("moteur de conteneurs : {error:#}");
    ApiError::service_unavailable(
        "le moteur de conteneurs ne répond pas (détail dans les journaux de l'API)",
    )
}

async fn find_container(state: &ShinraState, id: &str) -> Result<docker::Container, ApiError> {
    state
        .docker
        .find(id)
        .await
        .map_err(|error| runtime_error(&error))?
        .ok_or_else(|| ApiError::not_found("aucun conteneur de Shinra ne porte cet identifiant"))
}

async fn list_containers(State(state): Shared) -> Reply {
    let containers = state
        .docker
        .list()
        .await
        .map_err(|error| runtime_error(&error))?;
    reply(json!(containers))
}

async fn container_stats(State(state): Shared, Path(id): Path<String>) -> Reply {
    let container = find_container(&state, &id).await?;
    let stats = state
        .docker
        .stats(&container)
        .await
        .map_err(|error| runtime_error(&error))?;
    let mut body = json!(stats);
    body["container_id"] = json!(container.id);
    reply(body)
}

async fn container_logs(
    State(state): Shared,
    Path(id): Path<String>,
    Query(q): Query<LogsQuery>,
) -> Reply {
    let container = find_container(&state, &id).await?;
    let tail = q.tail.unwrap_or(100);
    let logs = state
        .docker
        .logs(&container, tail)
        .await
        .map_err(|error| runtime_error(&error))?;
    reply(json!({ "container_id": container.id, "logs": logs, "tail": tail }))
}

/// Supprime les conteneurs qui ne servent plus : arrêtés, ou sans leurre
/// actif. Un leurre en service n'est jamais supprimé, quel que soit son âge.
async fn containers_cleanup(
    State(state): Shared,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<CleanupQuery>,
) -> Reply {
    let max_age = chrono::TimeDelta::hours(i64::from(q.max_age_hours.unwrap_or(24)));
    let active: Vec<i64> = store::list_active_honeypots(&state.db)
        .await?
        .iter()
        .map(|honeypot| honeypot.id)
        .collect();
    let containers = state
        .docker
        .list()
        .await
        .map_err(|error| runtime_error(&error))?;
    let now = Utc::now();
    let (mut removed, mut kept) = (0_usize, 0_usize);
    for container in containers {
        if !is_leftover(&container, &active, max_age, now) {
            kept += 1;
            continue;
        }
        if let Err(error) = state.docker.remove(&container.id).await {
            tracing::warn!(conteneur = %container.name, "suppression impossible : {error:#}");
            kept += 1;
            continue;
        }
        removed += 1;
        if let Some(id) = container.honeypot_id.filter(|id| active.contains(id)) {
            store::update_honeypot(&state.db, id, "inactive", None).await?;
        }
    }
    tracing::info!(utilisateur = %user.username, removed, kept, "nettoyage des leurres");
    reply(json!({ "status": "cleanup_completed", "removed": removed, "kept": kept }))
}

fn is_leftover(
    container: &docker::Container,
    active: &[i64],
    max_age: chrono::TimeDelta,
    now: chrono::DateTime<Utc>,
) -> bool {
    let old = container
        .created_at
        .is_some_and(|created| now - created > max_age);
    let in_service = container.status == "running"
        && container.honeypot_id.is_some_and(|id| active.contains(&id));
    old && !in_service
}

// ---------- WebSocket ----------

/// Flux des nouveautés, pour les clients qui savent envoyer l'en-tête
/// `Authorization` (un navigateur ne le peut pas sur un WebSocket).
async fn ws_handler(ws: WebSocketUpgrade, State(state): Shared) -> Response {
    ws.on_upgrade(move |socket| handle_socket(socket, state))
}

async fn handle_socket(mut socket: WebSocket, state: Arc<ShinraState>) {
    let mut events = state.bus.subscribe();
    let deadline = tokio::time::sleep(state.stream_ttl);
    tokio::pin!(deadline);
    loop {
        let outgoing = tokio::select! {
            () = &mut deadline => break,
            message = socket.recv() => match message {
                Some(Ok(Message::Text(_) | Message::Ping(_))) => json!({ "status": "connected" }),
                Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                Some(Ok(_)) => continue,
            },
            event = events.recv() => match event {
                Ok(value) => value,
                Err(broadcast::error::RecvError::Lagged(missed)) => {
                    json!({ "type": "lagged", "data": { "missed": missed } })
                }
                Err(broadcast::error::RecvError::Closed) => break,
            },
        };
        let text = Message::Text(outgoing.to_string().into());
        if socket.send(text).await.is_err() {
            break;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn user(role: &str) -> AuthUser {
        AuthUser {
            username: "x".into(),
            name: "x".into(),
            roles: vec![role.into()],
        }
    }

    fn allowed(role: &str, method: Method, path: &str) -> bool {
        authorize(&["operator".to_string()], &user(role), &method, path).is_ok()
    }

    #[test]
    fn a_viewer_reads_and_computes_but_never_writes() {
        for path in ["/honeypots", "/events", "/rag/stats", "/containers/x/logs"] {
            assert!(allowed("viewer", Method::GET, path), "{path}");
        }
        for path in ["/rag/query", "/rag/correlate", "/rag/analyze"] {
            assert!(allowed("viewer", Method::POST, path), "{path}");
        }
        for (method, path) in [
            (Method::POST, "/honeypots"),
            (Method::DELETE, "/honeypots/1"),
            (Method::POST, "/events"),
            (Method::POST, "/events/batch"),
            (Method::POST, "/artifacts"),
            (Method::POST, "/rag/artifacts"),
            (Method::DELETE, "/rag/artifacts"),
            (Method::DELETE, "/rag/artifacts/health"),
            (Method::POST, "/containers/cleanup"),
            (Method::DELETE, "/rag/query"),
            // Une future route d'écriture est protégée d'office.
            (Method::PUT, "/nouvelle-route"),
        ] {
            assert!(!allowed("viewer", method.clone(), path), "{method} {path}");
            assert!(allowed("operator", method.clone(), path), "{method} {path}");
        }
    }

    #[test]
    fn the_agent_only_sends_what_it_sees() {
        for (method, path) in [
            (Method::GET, "/honeypots"),
            (Method::POST, "/events"),
            (Method::POST, "/events/batch"),
            (Method::POST, "/artifacts"),
        ] {
            assert!(allowed(AGENT_ROLE, method, path), "{path}");
        }
        for (method, path) in [
            (Method::GET, "/events"),
            (Method::GET, "/artifacts"),
            (Method::GET, "/containers/x/logs"),
            (Method::POST, "/honeypots"),
            (Method::DELETE, "/honeypots/1"),
            (Method::DELETE, "/rag/artifacts"),
            (Method::POST, "/rag/query"),
        ] {
            assert!(!allowed(AGENT_ROLE, method, path), "{path}");
        }
    }

    #[test]
    fn listen_addresses_are_explicit() {
        assert_eq!(
            listen_address("0.0.0.0:2222").unwrap().to_string(),
            "0.0.0.0:2222"
        );
        assert_eq!(
            listen_address("localhost:2222").unwrap().to_string(),
            "127.0.0.1:2222"
        );
        for refused in ["2222", "leurre.local:2222", "0.0.0.0", "0.0.0.0:0", "x"] {
            assert!(listen_address(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn cleanup_spares_decoys_in_service() {
        let now = Utc::now();
        let container = |status: &str, honeypot: Option<i64>, age_hours: i64| docker::Container {
            id: "x".into(),
            name: "x".into(),
            image: "x".into(),
            status: status.into(),
            created_at: Some(now - chrono::TimeDelta::hours(age_hours)),
            honeypot_id: honeypot,
        };
        let leftover =
            |c: &docker::Container| is_leftover(c, &[1], chrono::TimeDelta::hours(24), now);
        assert!(!leftover(&container("running", Some(1), 500)));
        assert!(leftover(&container("exited", Some(1), 25)));
        assert!(leftover(&container("running", Some(2), 25)));
        assert!(!leftover(&container("exited", Some(2), 23)));
    }
}
