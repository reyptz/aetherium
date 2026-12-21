use axum::Json;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::types::Json as SqlJson;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::auth::{bearer_token, verify_token};
use crate::error::ApiError;
use crate::state::AppState;

#[derive(Debug, Clone)]
pub struct CoolifyAuth {
    team_id: i64,
    abilities: Vec<String>,
}

impl CoolifyAuth {
    fn require(&self, ability: &str) -> Result<(), ApiError> {
        if self
            .abilities
            .iter()
            .any(|item| item == "*" || item == ability)
        {
            Ok(())
        } else {
            Err(ApiError::forbidden(format!(
                "le jeton ne possède pas la permission « {ability} »"
            )))
        }
    }
}

impl FromRequestParts<AppState> for CoolifyAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = bearer_token(&parts.headers)?;
        if token.contains('|') {
            authenticate_personal_access_token(state, &token).await
        } else {
            authenticate_session(state, &token)
        }
    }
}

async fn authenticate_personal_access_token(
    state: &AppState,
    token: &str,
) -> Result<CoolifyAuth, ApiError> {
    let (id, secret) = token
        .split_once('|')
        .ok_or_else(|| ApiError::unauthorized("jeton Coolify invalide"))?;
    let token_id = id
        .parse::<i64>()
        .map_err(|_| ApiError::unauthorized("jeton Coolify invalide"))?;
    let mut hash = Sha256::new();
    hash.update(secret.as_bytes());
    let hashed_secret = hex::encode(hash.finalize());

    let pool = database(state)?;
    let row = sqlx::query_as::<_, (String, i64, Option<String>)>(
        "SELECT team_id, tokenable_id, abilities
         FROM personal_access_tokens
         WHERE id = $1 AND token = $2
           AND (expires_at IS NULL OR expires_at > NOW())",
    )
    .bind(token_id)
    .bind(hashed_secret)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?;

    let (team_id, user_id, abilities) =
        row.ok_or_else(|| ApiError::unauthorized("jeton Coolify invalide"))?;
    let team_id = team_id
        .parse::<i64>()
        .map_err(|_| ApiError::unauthorized("équipe du jeton invalide"))?;
    let member = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM team_user WHERE team_id = $1 AND user_id = $2)",
    )
    .bind(team_id)
    .bind(user_id)
    .fetch_one(pool)
    .await
    .map_err(db_error)?;
    if !member {
        return Err(ApiError::unauthorized(
            "jeton Coolify sans accès à cette équipe",
        ));
    }

    let abilities = abilities
        .as_deref()
        .map(serde_json::from_str::<Vec<String>>)
        .transpose()
        .map_err(|_| ApiError::unauthorized("permissions du jeton invalides"))?
        .unwrap_or_default();
    Ok(CoolifyAuth { team_id, abilities })
}

fn authenticate_session(state: &AppState, token: &str) -> Result<CoolifyAuth, ApiError> {
    let claims = verify_token(&state.config, token)?;
    let team_id = state.config.coolify_team_id.ok_or_else(|| {
        ApiError::unauthorized("AETHERIUM_COOLIFY_TEAM_ID est requis pour une session Aetherium")
    })?;
    let abilities = claims
        .roles
        .iter()
        .flat_map(|role| match role.as_str() {
            "admin" => vec!["read", "write", "delete", "deploy"],
            "deployer" | "operator" => vec!["read", "write", "delete", "deploy"],
            "approver" => vec!["read", "write", "deploy"],
            _ => vec!["read"],
        })
        .map(str::to_string)
        .collect();
    Ok(CoolifyAuth { team_id, abilities })
}

fn database(state: &AppState) -> Result<&PgPool, ApiError> {
    state
        .database
        .as_ref()
        .ok_or_else(|| ApiError::service_unavailable("base PostgreSQL Coolify non configurée"))
}

fn db_error(error: sqlx::Error) -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        format!("base Coolify indisponible : {error}"),
    )
}

pub async fn health(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let pool = database(&state)?;
    sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(pool)
        .await
        .map_err(db_error)?;
    Ok(Json(
        json!({ "status": "ok", "service": "coolify-rust", "database": "ok" }),
    ))
}

#[derive(Debug, FromRow, Serialize)]
pub struct ProjectRow {
    pub id: i64,
    pub uuid: String,
    pub name: String,
    pub description: Option<String>,
}

#[derive(Debug, FromRow, Serialize)]
pub struct EnvironmentRow {
    pub id: i64,
    pub uuid: String,
    pub name: String,
}

#[derive(Debug, Serialize)]
pub struct ProjectDetails {
    #[serde(flatten)]
    pub project: ProjectRow,
    pub environments: Vec<EnvironmentRow>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateProject {
    pub name: String,
    pub description: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchProject {
    pub name: Option<String>,
    pub description: Option<Option<String>>,
}

pub async fn projects(
    State(state): State<AppState>,
    auth: CoolifyAuth,
) -> Result<Json<Vec<ProjectRow>>, ApiError> {
    auth.require("read")?;
    let rows = sqlx::query_as::<_, ProjectRow>(
        "SELECT id, uuid, name, description FROM projects WHERE team_id = $1 ORDER BY id",
    )
    .bind(auth.team_id)
    .fetch_all(database(&state)?)
    .await
    .map_err(db_error)?;
    Ok(Json(rows))
}

pub async fn project_by_uuid(
    State(state): State<AppState>,
    auth: CoolifyAuth,
    Path(uuid): Path<String>,
) -> Result<Json<ProjectDetails>, ApiError> {
    auth.require("read")?;
    let pool = database(&state)?;
    let project = sqlx::query_as::<_, ProjectRow>(
        "SELECT id, uuid, name, description FROM projects WHERE uuid = $1 AND team_id = $2",
    )
    .bind(&uuid)
    .bind(auth.team_id)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?
    .ok_or_else(|| ApiError::not_found("Projet introuvable"))?;
    let environments = sqlx::query_as::<_, EnvironmentRow>(
        "SELECT id, uuid, name FROM environments WHERE project_id = $1 ORDER BY id",
    )
    .bind(project.id)
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    Ok(Json(ProjectDetails {
        project,
        environments,
    }))
}

pub async fn create_project(
    State(state): State<AppState>,
    auth: CoolifyAuth,
    Json(body): Json<CreateProject>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.require("write")?;
    validate_name(&body.name)?;
    let pool = database(&state)?;
    let uuid = Uuid::new_v4().simple().to_string();
    let mut tx = pool.begin().await.map_err(db_error)?;
    let project_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO projects (uuid, name, description, team_id, created_at, updated_at)
         VALUES ($1, $2, $3, $4, NOW(), NOW()) RETURNING id",
    )
    .bind(&uuid)
    .bind(&body.name)
    .bind(&body.description)
    .bind(auth.team_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_error)?;
    sqlx::query(
        "INSERT INTO project_settings (project_id, created_at, updated_at)
         VALUES ($1, NOW(), NOW())",
    )
    .bind(project_id)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    sqlx::query(
        "INSERT INTO environments (name, project_id, uuid, created_at, updated_at)
         VALUES ('production', $1, $2, NOW(), NOW())",
    )
    .bind(project_id)
    .bind(Uuid::new_v4().simple().to_string())
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok((StatusCode::CREATED, Json(json!({ "uuid": uuid }))))
}

pub async fn patch_project(
    State(state): State<AppState>,
    auth: CoolifyAuth,
    Path(uuid): Path<String>,
    Json(body): Json<PatchProject>,
) -> Result<Json<ProjectRow>, ApiError> {
    auth.require("write")?;
    let pool = database(&state)?;
    let existing = sqlx::query_as::<_, ProjectRow>(
        "SELECT id, uuid, name, description FROM projects WHERE uuid = $1 AND team_id = $2",
    )
    .bind(&uuid)
    .bind(auth.team_id)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?
    .ok_or_else(|| ApiError::not_found("Projet introuvable"))?;
    let name = body.name.unwrap_or(existing.name);
    validate_name(&name)?;
    let description = body.description.unwrap_or(existing.description);
    sqlx::query(
        "UPDATE projects SET name = $1, description = $2, updated_at = NOW()
         WHERE uuid = $3 AND team_id = $4",
    )
    .bind(&name)
    .bind(&description)
    .bind(&uuid)
    .bind(auth.team_id)
    .execute(pool)
    .await
    .map_err(db_error)?;
    Ok(Json(ProjectRow {
        id: existing.id,
        uuid,
        name,
        description,
    }))
}

pub async fn delete_project(
    State(state): State<AppState>,
    auth: CoolifyAuth,
    Path(uuid): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require("delete")?;
    let pool = database(&state)?;
    let mut tx = pool.begin().await.map_err(db_error)?;
    let project_id =
        sqlx::query_scalar::<_, i64>("SELECT id FROM projects WHERE uuid = $1 AND team_id = $2")
            .bind(&uuid)
            .bind(auth.team_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?
            .ok_or_else(|| ApiError::not_found("Projet introuvable"))?;
    sqlx::query("DELETE FROM shared_environment_variables WHERE project_id = $1")
        .bind(project_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    sqlx::query("DELETE FROM environments WHERE project_id = $1")
        .bind(project_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    sqlx::query("DELETE FROM project_settings WHERE project_id = $1")
        .bind(project_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    sqlx::query("DELETE FROM projects WHERE id = $1")
        .bind(project_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(json!({ "message": "Project deleted." })))
}

#[derive(Debug, FromRow, Serialize)]
pub struct ServerRow {
    pub id: i64,
    pub uuid: String,
    pub name: String,
    pub description: Option<String>,
    pub ip: String,
    #[serde(rename = "user")]
    pub ssh_user: String,
    pub port: i32,
}

#[derive(Debug, FromRow, Serialize)]
pub struct ServerSettingsRow {
    pub is_reachable: bool,
    pub is_usable: bool,
}

#[derive(Debug, Serialize)]
pub struct ServerDetails {
    #[serde(flatten)]
    pub server: ServerRow,
    pub settings: ServerSettingsRow,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateServer {
    pub name: Option<String>,
    pub description: Option<String>,
    pub ip: String,
    pub port: Option<i32>,
    pub user: Option<String>,
    pub private_key_uuid: String,
    pub server_role: Option<String>,
    pub proxy_type: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchServer {
    pub name: Option<String>,
    pub description: Option<Option<String>>,
    pub ip: Option<String>,
    pub port: Option<i32>,
    pub user: Option<String>,
    pub private_key_uuid: Option<String>,
    pub server_role: Option<String>,
}

pub async fn servers(
    State(state): State<AppState>,
    auth: CoolifyAuth,
) -> Result<Json<Vec<ServerRow>>, ApiError> {
    auth.require("read")?;
    let rows = sqlx::query_as::<_, ServerRow>(
        "SELECT id, uuid, name, description, ip, \"user\" AS ssh_user, port
         FROM servers WHERE team_id = $1 AND deleted_at IS NULL ORDER BY id",
    )
    .bind(auth.team_id)
    .fetch_all(database(&state)?)
    .await
    .map_err(db_error)?;
    Ok(Json(rows))
}

pub async fn server_by_uuid(
    State(state): State<AppState>,
    auth: CoolifyAuth,
    Path(uuid): Path<String>,
) -> Result<Json<ServerDetails>, ApiError> {
    auth.require("read")?;
    let pool = database(&state)?;
    let server = sqlx::query_as::<_, ServerRow>(
        "SELECT id, uuid, name, description, ip, \"user\" AS ssh_user, port
         FROM servers WHERE uuid = $1 AND team_id = $2 AND deleted_at IS NULL",
    )
    .bind(&uuid)
    .bind(auth.team_id)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?
    .ok_or_else(|| ApiError::not_found("Serveur introuvable"))?;
    let settings = sqlx::query_as::<_, ServerSettingsRow>(
        "SELECT is_reachable, is_usable FROM server_settings WHERE server_id = $1",
    )
    .bind(server.id)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?
    .unwrap_or(ServerSettingsRow {
        is_reachable: false,
        is_usable: false,
    });
    Ok(Json(ServerDetails { server, settings }))
}

pub async fn create_server(
    State(state): State<AppState>,
    auth: CoolifyAuth,
    Json(body): Json<CreateServer>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.require("write")?;
    if body.ip.trim().is_empty() {
        return Err(ApiError::bad_request("ip est requis"));
    }
    let pool = database(&state)?;
    let private_key_id = sqlx::query_scalar::<_, i64>(
        "SELECT id FROM private_keys WHERE uuid = $1 AND team_id = $2",
    )
    .bind(&body.private_key_uuid)
    .bind(auth.team_id)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?
    .ok_or_else(|| ApiError::not_found("Clé privée introuvable"))?;
    let port = body.port.unwrap_or(22);
    let duplicate = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM servers WHERE ip = $1 AND port = $2 AND deleted_at IS NULL)",
    )
    .bind(&body.ip)
    .bind(port)
    .fetch_one(pool)
    .await
    .map_err(db_error)?;
    if duplicate {
        return Err(ApiError::bad_request(
            "un serveur utilise déjà cette adresse SSH",
        ));
    }
    let uuid = Uuid::new_v4().simple().to_string();
    let name = body
        .name
        .unwrap_or_else(|| format!("server-{}", &uuid[..8]));
    validate_name(&name)?;
    let server_role = body.server_role.unwrap_or_else(|| "both".to_string());
    if !["deployment", "build", "both"].contains(&server_role.as_str()) {
        return Err(ApiError::bad_request("server_role invalide"));
    }
    let proxy_type = body
        .proxy_type
        .unwrap_or_else(|| "TRAEFIK".to_string())
        .to_uppercase();
    if !["TRAEFIK", "CADDY", "NGINX", "NONE"].contains(&proxy_type.as_str()) {
        return Err(ApiError::bad_request("proxy_type invalide"));
    }
    let proxy = json!({ "type": proxy_type, "status": "exited" });
    let mut tx = pool.begin().await.map_err(db_error)?;
    let server_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO servers (uuid, name, description, ip, port, \"user\", team_id, private_key_id, proxy, created_at, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,NOW(),NOW()) RETURNING id",
    )
    .bind(&uuid)
    .bind(&name)
    .bind(&body.description)
    .bind(&body.ip)
    .bind(port)
    .bind(body.user.as_deref().unwrap_or("root"))
    .bind(auth.team_id)
    .bind(private_key_id)
    .bind(SqlJson(proxy))
    .fetch_one(&mut *tx)
    .await
    .map_err(db_error)?;
    sqlx::query(
        "INSERT INTO server_settings (server_id, server_role, is_build_server, created_at, updated_at)
         VALUES ($1,$2,$3,NOW(),NOW())",
    )
    .bind(server_id)
    .bind(&server_role)
    .bind(server_role == "build")
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok((StatusCode::CREATED, Json(json!({ "uuid": uuid }))))
}

pub async fn patch_server(
    State(state): State<AppState>,
    auth: CoolifyAuth,
    Path(uuid): Path<String>,
    Json(body): Json<PatchServer>,
) -> Result<Json<ServerDetails>, ApiError> {
    auth.require("write")?;
    let pool = database(&state)?;
    let existing = sqlx::query_as::<_, (i64, String, Option<String>, String, String, i32, i64)>(
        "SELECT id, name, description, ip, \"user\", port, private_key_id
         FROM servers WHERE uuid = $1 AND team_id = $2 AND deleted_at IS NULL",
    )
    .bind(&uuid)
    .bind(auth.team_id)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?
    .ok_or_else(|| ApiError::not_found("Serveur introuvable"))?;
    let private_key_id = match body.private_key_uuid {
        Some(key_uuid) => sqlx::query_scalar::<_, i64>(
            "SELECT id FROM private_keys WHERE uuid = $1 AND team_id = $2",
        )
        .bind(key_uuid)
        .bind(auth.team_id)
        .fetch_optional(pool)
        .await
        .map_err(db_error)?
        .ok_or_else(|| ApiError::not_found("Clé privée introuvable"))?,
        None => existing.6,
    };
    let name = body.name.unwrap_or(existing.1);
    validate_name(&name)?;
    let description = body.description.unwrap_or(existing.2);
    let ip = body.ip.unwrap_or(existing.3);
    let user = body.user.unwrap_or(existing.4);
    let port = body.port.unwrap_or(existing.5);
    sqlx::query(
        "UPDATE servers SET name=$1, description=$2, ip=$3, \"user\"=$4, port=$5,
         private_key_id=$6, updated_at=NOW() WHERE id=$7",
    )
    .bind(&name)
    .bind(&description)
    .bind(&ip)
    .bind(&user)
    .bind(port)
    .bind(private_key_id)
    .bind(existing.0)
    .execute(pool)
    .await
    .map_err(db_error)?;
    if let Some(role) = body.server_role {
        if !["deployment", "build", "both"].contains(&role.as_str()) {
            return Err(ApiError::bad_request("server_role invalide"));
        }
        sqlx::query(
            "UPDATE server_settings SET server_role=$1, is_build_server=$2, updated_at=NOW()
             WHERE server_id=$3",
        )
        .bind(&role)
        .bind(role == "build")
        .bind(existing.0)
        .execute(pool)
        .await
        .map_err(db_error)?;
    }
    server_by_uuid(State(state), auth, Path(uuid)).await
}

pub async fn delete_server(
    State(state): State<AppState>,
    auth: CoolifyAuth,
    Path(uuid): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require("delete")?;
    let result = sqlx::query(
        "UPDATE servers SET deleted_at = NOW(), updated_at = NOW()
         WHERE uuid = $1 AND team_id = $2 AND deleted_at IS NULL",
    )
    .bind(&uuid)
    .bind(auth.team_id)
    .execute(database(&state)?)
    .await
    .map_err(db_error)?;
    if result.rows_affected() == 0 {
        return Err(ApiError::not_found("Serveur introuvable"));
    }
    Ok(Json(json!({ "message": "Server deleted." })))
}

#[derive(Debug, FromRow, Serialize)]
pub struct ApplicationRow {
    pub id: i64,
    pub uuid: String,
    pub name: String,
    pub fqdn: Option<String>,
    pub status: String,
    pub git_repository: String,
    pub git_branch: String,
    pub build_pack: String,
}

pub async fn applications(
    State(state): State<AppState>,
    auth: CoolifyAuth,
) -> Result<Json<Vec<ApplicationRow>>, ApiError> {
    auth.require("read")?;
    let rows = sqlx::query_as::<_, ApplicationRow>(
        "SELECT a.id, a.uuid, a.name, a.fqdn, a.status, a.git_repository,
                a.git_branch, a.build_pack
         FROM applications a
         JOIN environments e ON e.id = a.environment_id
         JOIN projects p ON p.id = e.project_id
         WHERE p.team_id = $1 AND a.deleted_at IS NULL
         ORDER BY a.id",
    )
    .bind(auth.team_id)
    .fetch_all(database(&state)?)
    .await
    .map_err(db_error)?;
    Ok(Json(rows))
}

pub async fn application_by_uuid(
    State(state): State<AppState>,
    auth: CoolifyAuth,
    Path(uuid): Path<String>,
) -> Result<Json<ApplicationRow>, ApiError> {
    auth.require("read")?;
    sqlx::query_as::<_, ApplicationRow>(
        "SELECT a.id, a.uuid, a.name, a.fqdn, a.status, a.git_repository,
                a.git_branch, a.build_pack
         FROM applications a
         JOIN environments e ON e.id = a.environment_id
         JOIN projects p ON p.id = e.project_id
         WHERE a.uuid = $1 AND p.team_id = $2 AND a.deleted_at IS NULL",
    )
    .bind(uuid)
    .bind(auth.team_id)
    .fetch_optional(database(&state)?)
    .await
    .map_err(db_error)?
    .map(Json)
    .ok_or_else(|| ApiError::not_found("Application introuvable"))
}

#[derive(Debug, FromRow, Serialize)]
pub struct DeploymentRow {
    pub id: i64,
    pub deployment_uuid: String,
    pub application_id: String,
    pub status: String,
    pub pull_request_id: i32,
    pub force_rebuild: bool,
    pub commit: String,
}

pub async fn deployments(
    State(state): State<AppState>,
    auth: CoolifyAuth,
) -> Result<Json<Vec<DeploymentRow>>, ApiError> {
    auth.require("read")?;
    let rows = sqlx::query_as::<_, DeploymentRow>(
        "SELECT q.id, q.deployment_uuid, q.application_id, q.status,
                q.pull_request_id, q.force_rebuild, q.commit
         FROM application_deployment_queues q
         JOIN applications a ON q.application_id::bigint = a.id
         JOIN environments e ON e.id = a.environment_id
         JOIN projects p ON p.id = e.project_id
         WHERE p.team_id = $1 AND q.status IN ('queued', 'in_progress')
         ORDER BY q.id",
    )
    .bind(auth.team_id)
    .fetch_all(database(&state)?)
    .await
    .map_err(db_error)?;
    Ok(Json(rows))
}

pub async fn deployment_by_uuid(
    State(state): State<AppState>,
    auth: CoolifyAuth,
    Path(uuid): Path<String>,
) -> Result<Json<DeploymentRow>, ApiError> {
    auth.require("read")?;
    sqlx::query_as::<_, DeploymentRow>(
        "SELECT q.id, q.deployment_uuid, q.application_id, q.status,
                q.pull_request_id, q.force_rebuild, q.commit
         FROM application_deployment_queues q
         JOIN applications a ON q.application_id::bigint = a.id
         JOIN environments e ON e.id = a.environment_id
         JOIN projects p ON p.id = e.project_id
         WHERE q.deployment_uuid = $1 AND p.team_id = $2",
    )
    .bind(uuid)
    .bind(auth.team_id)
    .fetch_optional(database(&state)?)
    .await
    .map_err(db_error)?
    .map(Json)
    .ok_or_else(|| ApiError::not_found("Déploiement introuvable"))
}

pub async fn cancel_deployment(
    State(state): State<AppState>,
    auth: CoolifyAuth,
    Path(uuid): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require("deploy")?;
    let result = sqlx::query(
        "UPDATE application_deployment_queues
         SET status = 'cancelled-by-user', finished_at = NOW(), updated_at = NOW()
         WHERE deployment_uuid = $1
           AND status IN ('queued', 'in_progress')
           AND application_id::bigint IN (
               SELECT a.id FROM applications a
               JOIN environments e ON e.id = a.environment_id
               JOIN projects p ON p.id = e.project_id
               WHERE p.team_id = $2
           )",
    )
    .bind(&uuid)
    .bind(auth.team_id)
    .execute(database(&state)?)
    .await
    .map_err(db_error)?;
    if result.rows_affected() == 0 {
        return Err(ApiError::not_found("Déploiement annulable introuvable"));
    }
    Ok(Json(json!({
        "message": "Deployment cancelled successfully.",
        "deployment_uuid": uuid,
        "status": "cancelled-by-user"
    })))
}

fn validate_name(name: &str) -> Result<(), ApiError> {
    if name.trim().is_empty() || name.len() > 255 {
        Err(ApiError::bad_request(
            "name doit contenir entre 1 et 255 caractères",
        ))
    } else {
        Ok(())
    }
}
