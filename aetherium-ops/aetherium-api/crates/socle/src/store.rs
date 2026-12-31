//! Persistance MongoDB.
//!
//! MongoDB doit tourner en replica set (un seul nœud suffit) : chaque
//! écriture d'état s'accompagne, dans la même transaction, de son événement
//! d'audit. Il est impossible de modifier l'état sans laisser de trace, et
//! plusieurs réplicas du serveur peuvent partager la même base.
//!
//! Chaque collection stocke l'objet métier complet dans `data` et recopie à
//! la racine les champs filtrés ou triés. Les horodatages de la racine sont
//! des chaînes RFC 3339 de largeur fixe (`format_ts`) : leur ordre
//! lexicographique est l'ordre chronologique.

use std::time::Duration;

use chrono::{DateTime, Utc};
use mongodb::bson::{self, Bson, Document, doc};
use mongodb::error::{
    ErrorKind, TRANSIENT_TRANSACTION_ERROR, UNKNOWN_TRANSACTION_COMMIT_RESULT, WriteFailure,
};
use mongodb::options::{ClientOptions, IndexOptions, ReturnDocument};
use mongodb::{Client, ClientSession, Collection, Database, IndexModel};
use serde::Serialize;
use serde::de::DeserializeOwned;
use socle_core::audit::{AuditDraft, AuditEvent, GENESIS_HASH};
use socle_core::incident::Incident;
use socle_core::operation::{Interruption, OpStatus, Operation};
use socle_core::release::Release;
use socle_core::{CoreError, format_ts, now_micros};

use crate::error::{Error, Result};
use crate::model::{
    ApiToken, Deployment, LogLine, MaintenanceStatus, MaintenanceWindow, OperationFilter,
    StoredInput, Versioned,
};
use crate::notify::Delivery;
use crate::vault::Sealed;

const SCHEMA_VERSION: i64 = 1;
const DEFAULT_DATABASE: &str = "aetherium";
const DUPLICATE_KEY: i32 = 11000;
const MAX_TX_ATTEMPTS: u32 = 40;

const OPERATIONS: &str = "socle_operations";
const LOGS: &str = "socle_operation_logs";
const RELEASES: &str = "socle_releases";
const DEPLOYMENTS: &str = "socle_deployments";
const INCIDENTS: &str = "socle_incidents";
const MAINTENANCE: &str = "socle_maintenance_windows";
const AUDIT: &str = "socle_audit_events";
const LOCKS: &str = "socle_locks";
const TOKENS: &str = "socle_api_tokens";
const NOTIFICATIONS: &str = "socle_notifications";
const META: &str = "socle_meta";
/// Entrées de stack : valeurs chiffrées (voir `vault`), jamais en clair.
const STACK_INPUTS: &str = "socle_stack_inputs";

/// Exécute le bloc dans une transaction, rejouée sur erreur passagère
/// (conflit d'écriture entre réplicas, élection…). Le bloc reçoit la session
/// sous le nom donné et doit pouvoir être rejoué.
macro_rules! in_transaction {
    ($store:expr, $s:ident => $body:block) => {{
        let mut session = $store.client.start_session().await?;
        let mut attempt = 0_u32;
        'retry: loop {
            attempt += 1;
            session.start_transaction().await?;
            let outcome: Result<_> = {
                let $s: &mut ClientSession = &mut session;
                async { $body }.await
            };
            let value = match outcome {
                Ok(v) => v,
                Err(e) => {
                    let _ = session.abort_transaction().await;
                    if is_transient(&e) && attempt < MAX_TX_ATTEMPTS {
                        backoff(attempt).await;
                        continue 'retry;
                    }
                    break 'retry Err(e);
                }
            };
            loop {
                match session.commit_transaction().await {
                    Ok(()) => break 'retry Ok(value),
                    Err(e)
                        if e.contains_label(UNKNOWN_TRANSACTION_COMMIT_RESULT)
                            && attempt < MAX_TX_ATTEMPTS =>
                    {
                        attempt += 1;
                    }
                    Err(e)
                        if e.contains_label(TRANSIENT_TRANSACTION_ERROR)
                            && attempt < MAX_TX_ATTEMPTS =>
                    {
                        backoff(attempt).await;
                        continue 'retry;
                    }
                    Err(e) => break 'retry Err(Error::from(e)),
                }
            }
        }
    }};
}

#[derive(Clone)]
pub struct Store {
    client: Client,
    db: Database,
}

fn parse_ts(s: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|e| Error::internal(format!("horodatage invalide en base ({s}) : {e}")))
}

fn is_duplicate_key(e: &mongodb::error::Error) -> bool {
    match e.kind.as_ref() {
        ErrorKind::Write(WriteFailure::WriteError(w)) => w.code == DUPLICATE_KEY,
        ErrorKind::InsertMany(m) => m
            .write_errors
            .as_ref()
            .is_some_and(|errs| errs.iter().any(|w| w.code == DUPLICATE_KEY)),
        ErrorKind::Command(c) => c.code == DUPLICATE_KEY,
        _ => false,
    }
}

/// Erreur passagère : la transaction peut être rejouée telle quelle.
fn is_transient(e: &Error) -> bool {
    matches!(e, Error::Db(db) if db.contains_label(TRANSIENT_TRANSACTION_ERROR))
}

/// Attente avant de rejouer une transaction : exponentielle (plafonnée à
/// ~100 ms) avec gigue, pour désynchroniser les écrivains en conflit.
async fn backoff(attempt: u32) {
    let ceiling_us = 1_000_u64 << attempt.min(7);
    let jitter = u64::from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos(),
    );
    tokio::time::sleep(Duration::from_micros(jitter % ceiling_us)).await;
}

/// Objet métier → sous-document BSON.
fn to_data<T: Serialize>(value: &T) -> Result<Document> {
    bson::to_document(value).map_err(|e| Error::internal(format!("sérialisation BSON : {e}")))
}

fn decode<T: DeserializeOwned>(doc: &Document) -> Result<T> {
    let data = doc
        .get_document("data")
        .map_err(|e| Error::internal(format!("document sans données : {e}")))?;
    bson::from_document(data.clone())
        .map_err(|e| Error::internal(format!("désérialisation BSON : {e}")))
}

fn get_str(doc: &Document, key: &str) -> Result<String> {
    doc.get_str(key)
        .map(str::to_string)
        .map_err(|e| Error::internal(format!("champ {key} : {e}")))
}

fn get_opt_str(doc: &Document, key: &str) -> Option<String> {
    doc.get_str(key).ok().map(str::to_string)
}

fn get_i64(doc: &Document, key: &str) -> Result<i64> {
    match doc.get(key) {
        Some(Bson::Int64(v)) => Ok(*v),
        Some(Bson::Int32(v)) => Ok(i64::from(*v)),
        other => Err(Error::internal(format!(
            "champ {key} : entier attendu, {other:?}"
        ))),
    }
}

fn versioned<T: DeserializeOwned>(doc: &Document) -> Result<Versioned<T>> {
    Ok(Versioned {
        value: decode(doc)?,
        version: get_i64(doc, "version")?,
    })
}

fn decode_operation(doc: &Document) -> Result<Versioned<Operation>> {
    let mut v: Versioned<Operation> = versioned(doc)?;
    // Le statut de référence est celui de la racine (mis à jour atomiquement
    // lors de la réservation par un worker).
    if let Some(s) = OpStatus::parse(&get_str(doc, "status")?) {
        v.value.status = s;
    }
    // Demande d'interruption : posée à la racine pendant que le worker détient
    // l'opération, sans toucher à `version` (il pourra toujours la clôturer).
    if let Ok(d) = doc.get_document("interrupt") {
        v.value.interruption = Some(
            bson::from_document(d.clone())
                .map_err(|e| Error::internal(format!("interruption illisible : {e}")))?,
        );
    }
    Ok(v)
}

/// Filtre `{champ: valeur}` ajouté seulement si la valeur est fournie.
fn opt_eq(filter: &mut Document, key: &str, value: Option<&str>) {
    if let Some(v) = value {
        filter.insert(key, v);
    }
}

fn active_incident(fingerprint: &str) -> Document {
    doc! {
        "fingerprint": fingerprint,
        "status": { "$in": ["open", "acknowledged", "mitigated"] },
    }
}

fn limit_of(limit: i64, max: i64) -> i64 {
    limit.clamp(1, max)
}

impl Store {
    /// Se connecte à `mongodb://…` ou `mongodb+srv://…`. La base est celle
    /// du chemin de l'URL, sinon `aetherium`.
    pub async fn connect(url: &str) -> Result<Self> {
        Self::connect_database(url, None).await
    }

    /// Comme [`Store::connect`], avec un nom de base explicite (tests).
    pub async fn connect_database(url: &str, database: Option<&str>) -> Result<Self> {
        if !url.starts_with("mongodb://") && !url.starts_with("mongodb+srv://") {
            return Err(Error::internal(
                "URL de base non prise en charge (mongodb://… ou mongodb+srv://…)",
            ));
        }
        let mut options = ClientOptions::parse(url).await?;
        options
            .app_name
            .get_or_insert_with(|| "aetherium-socle".into());
        options
            .server_selection_timeout
            .get_or_insert(Duration::from_secs(10));
        let name = database
            .map(str::to_string)
            .or_else(|| options.default_database.clone())
            .unwrap_or_else(|| DEFAULT_DATABASE.into());
        let client = Client::with_options(options)?;
        let db = client.database(&name);
        let store = Self { client, db };
        store.require_replica_set().await?;
        store.migrate().await?;
        Ok(store)
    }

    /// Les transactions exigent un replica set (ou un cluster shardé).
    async fn require_replica_set(&self) -> Result<()> {
        let hello = self.db.run_command(doc! { "hello": 1 }).await?;
        let replicated = hello.get_str("setName").is_ok() || hello.get_str("msg") == Ok("isdbgrid");
        if replicated {
            Ok(())
        } else {
            Err(Error::internal(
                "MongoDB doit tourner en replica set (un seul nœud suffit, ex. `mongod --replSet rs0` \
                 puis `rs.initiate()`) : les transactions garantissent que chaque changement d'état est audité",
            ))
        }
    }

    fn coll(&self, name: &str) -> Collection<Document> {
        self.db.collection(name)
    }

    async fn index(&self, coll: &str, keys: Document, unique: bool) -> Result<()> {
        let model = IndexModel::builder()
            .keys(keys)
            .options(IndexOptions::builder().unique(unique).build())
            .build();
        self.coll(coll).create_index(model).await?;
        Ok(())
    }

    async fn migrate(&self) -> Result<()> {
        // Les transactions ne créent pas de collections de façon fiable sur
        // les anciennes versions : on les crée explicitement.
        let existing = self.db.list_collection_names().await?;
        for name in [
            OPERATIONS,
            LOGS,
            RELEASES,
            DEPLOYMENTS,
            INCIDENTS,
            MAINTENANCE,
            AUDIT,
            LOCKS,
            TOKENS,
            NOTIFICATIONS,
            META,
            STACK_INPUTS,
        ] {
            if !existing.iter().any(|n| n == name) {
                match self.db.create_collection(name).await {
                    Ok(()) => {}
                    // Créée entre-temps par un autre réplica.
                    Err(e) if matches!(e.kind.as_ref(), ErrorKind::Command(c) if c.code == 48) => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        self.index(
            OPERATIONS,
            doc! { "status": 1, "created_at": 1, "_id": 1 },
            false,
        )
        .await?;
        self.index(
            OPERATIONS,
            doc! { "environment": 1, "subject": 1, "kind": 1, "created_at": -1 },
            false,
        )
        .await?;
        self.index(LOGS, doc! { "operation_id": 1, "seq": 1 }, true)
            .await?;
        self.index(RELEASES, doc! { "service": 1, "digest": 1 }, true)
            .await?;
        self.index(RELEASES, doc! { "service": 1, "created_at": -1 }, false)
            .await?;
        self.index(DEPLOYMENTS, doc! { "environment": 1, "service": 1 }, true)
            .await?;
        self.index(INCIDENTS, doc! { "status": 1, "created_at": -1 }, false)
            .await?;
        self.index(INCIDENTS, doc! { "fingerprint": 1 }, false)
            .await?;
        self.index(MAINTENANCE, doc! { "environment": 1, "status": 1 }, false)
            .await?;
        self.index(LOCKS, doc! { "holder": 1 }, false).await?;
        self.index(LOCKS, doc! { "operation_id": 1 }, false).await?;
        self.index(TOKENS, doc! { "token_hash": 1 }, true).await?;
        self.index(STACK_INPUTS, doc! { "stack": 1, "environment": 1 }, false)
            .await?;
        self.index(
            NOTIFICATIONS,
            doc! { "state": 1, "next_attempt_ms": 1 },
            false,
        )
        .await?;
        self.coll(META)
            .update_one(
                doc! { "_id": "schema_version" },
                doc! { "$set": { "value": SCHEMA_VERSION } },
            )
            .upsert(true)
            .await?;
        Ok(())
    }

    /// Nom de la base (outillage, tests).
    pub fn database_name(&self) -> &str {
        self.db.name()
    }

    pub async fn ping(&self) -> Result<()> {
        self.db.run_command(doc! { "ping": 1 }).await?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Audit
    // -----------------------------------------------------------------------

    async fn append_audit_tx(
        &self,
        s: &mut ClientSession,
        draft: AuditDraft,
    ) -> Result<AuditEvent> {
        let head = self
            .coll(AUDIT)
            .find_one(doc! {})
            .sort(doc! { "_id": -1 })
            .session(&mut *s)
            .await?;
        let (seq, prev) = match head {
            Some(d) => (get_i64(&d, "_id")? + 1, get_str(&d, "hash")?),
            None => (1, GENESIS_HASH.to_string()),
        };
        let event = draft.seal(seq, now_micros(), &prev);
        // `_id` = numéro de séquence : deux écrivains concurrents ne peuvent
        // pas sceller le même maillon (conflit → transaction rejouée).
        // `details` reste en JSON texte : l'empreinte porte sur ces octets.
        self.coll(AUDIT)
            .insert_one(doc! {
                "_id": event.seq,
                "ts": format_ts(&event.ts),
                "actor": &event.actor,
                "action": &event.action,
                "resource": &event.resource,
                "outcome": &event.outcome,
                "details": serde_json::to_string(&event.details)?,
                "prev_hash": &event.prev_hash,
                "hash": &event.hash,
            })
            .session(&mut *s)
            .await?;
        Ok(event)
    }

    pub async fn append_audit(&self, draft: AuditDraft) -> Result<AuditEvent> {
        in_transaction!(self, s => { self.append_audit_tx(s, draft.clone()).await })
    }

    fn audit_from_doc(d: &Document) -> Result<AuditEvent> {
        Ok(AuditEvent {
            seq: get_i64(d, "_id")?,
            ts: parse_ts(&get_str(d, "ts")?)?,
            actor: get_str(d, "actor")?,
            action: get_str(d, "action")?,
            resource: get_str(d, "resource")?,
            outcome: get_str(d, "outcome")?,
            details: serde_json::from_str(&get_str(d, "details")?)?,
            prev_hash: get_str(d, "prev_hash")?,
            hash: get_str(d, "hash")?,
        })
    }

    async fn find_all(
        &self,
        coll: &str,
        filter: Document,
        sort: Document,
        limit: Option<i64>,
    ) -> Result<Vec<Document>> {
        let coll = self.coll(coll);
        let mut find = coll.find(filter).sort(sort);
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

    /// Événements de séquence strictement supérieure à `after`, ordre croissant.
    pub async fn audit_after(&self, after: i64, limit: i64) -> Result<Vec<AuditEvent>> {
        self.find_all(
            AUDIT,
            doc! { "_id": { "$gt": after } },
            doc! { "_id": 1 },
            Some(limit),
        )
        .await?
        .iter()
        .map(Self::audit_from_doc)
        .collect()
    }

    /// Derniers événements, du plus récent au plus ancien.
    pub async fn audit_latest(&self, limit: i64) -> Result<Vec<AuditEvent>> {
        self.find_all(AUDIT, doc! {}, doc! { "_id": -1 }, Some(limit))
            .await?
            .iter()
            .map(Self::audit_from_doc)
            .collect()
    }

    // -----------------------------------------------------------------------
    // Opérations
    // -----------------------------------------------------------------------

    pub async fn insert_operation(&self, op: &Operation, audit: AuditDraft) -> Result<()> {
        let record = doc! {
            "_id": &op.id,
            "environment": op.environment(),
            "kind": op.kind().as_str(),
            "subject": op.request.action.subject(),
            "status": op.status.as_str(),
            "release_id": op.resolved.release_id.clone(),
            "requested_by": &op.requested_by,
            "created_at": format_ts(&op.created_at),
            "updated_at": format_ts(&op.updated_at),
            "lease_owner": Bson::Null,
            "lease_until": Bson::Null,
            "version": 1_i64,
            "data": to_data(op)?,
        };
        in_transaction!(self, s => {
            self.coll(OPERATIONS)
                .insert_one(record.clone())
                .session(&mut *s)
                .await?;
            self.append_audit_tx(s, audit.clone()).await?;
            Ok(())
        })
    }

    pub async fn get_operation(&self, id: &str) -> Result<Option<Versioned<Operation>>> {
        self.coll(OPERATIONS)
            .find_one(doc! { "_id": id })
            .await?
            .as_ref()
            .map(decode_operation)
            .transpose()
    }

    /// Met à jour une opération (verrouillage optimiste), avec ses événements
    /// d'audit et, le cas échéant, l'enregistrement du déploiement — le tout
    /// atomiquement. Libère la réservation du worker si l'état est terminal.
    pub async fn update_operation(
        &self,
        op: &Operation,
        expected_version: i64,
        audits: Vec<AuditDraft>,
        deployment: Option<&Deployment>,
    ) -> Result<i64> {
        let mut set = doc! {
            "status": op.status.as_str(),
            "release_id": op.resolved.release_id.clone(),
            "updated_at": format_ts(&op.updated_at),
            "data": to_data(op)?,
        };
        if op.status.is_terminal() {
            set.insert("lease_owner", Bson::Null);
            set.insert("lease_until", Bson::Null);
        }
        let update = doc! { "$set": set, "$inc": { "version": 1_i64 } };
        let deployment = deployment
            .map(|d| {
                Ok::<_, Error>(doc! {
                    "environment": &d.environment,
                    "service": &d.service,
                    "release_id": &d.release_id,
                    "operation_id": &d.operation_id,
                    "updated_at": format_ts(&d.deployed_at),
                    "data": to_data(d)?,
                })
            })
            .transpose()?;
        in_transaction!(self, s => {
            let res = self
                .coll(OPERATIONS)
                .update_one(
                    doc! { "_id": &op.id, "version": expected_version },
                    update.clone(),
                )
                .session(&mut *s)
                .await?;
            if res.matched_count != 1 {
                return Err(Error::Stale(format!("opération {}", op.id)));
            }
            if let Some(d) = &deployment {
                self.coll(DEPLOYMENTS)
                    .update_one(
                        doc! { "environment": d.get("environment"), "service": d.get("service") },
                        doc! { "$set": d.clone() },
                    )
                    .upsert(true)
                    .session(&mut *s)
                    .await?;
            }
            for a in &audits {
                self.append_audit_tx(s, a.clone()).await?;
            }
            Ok(())
        })?;
        Ok(expected_version + 1)
    }

    pub async fn list_operations(&self, f: &OperationFilter) -> Result<Vec<Operation>> {
        let mut filter = doc! {};
        opt_eq(&mut filter, "environment", f.environment.as_deref());
        opt_eq(&mut filter, "status", f.status.as_deref());
        opt_eq(&mut filter, "kind", f.kind.as_deref());
        opt_eq(&mut filter, "subject", f.subject.as_deref());
        self.find_all(
            OPERATIONS,
            filter,
            doc! { "created_at": -1, "_id": -1 },
            Some(f.limit.unwrap_or(50).clamp(1, 500)),
        )
        .await?
        .iter()
        .map(|d| decode_operation(d).map(|v| v.value))
        .collect()
    }

    /// Réserve la plus ancienne opération prête (ou `only`), pour `worker`.
    pub async fn claim_operation(
        &self,
        worker: &str,
        lease_until_ms: i64,
        now_ms: i64,
        only: Option<&str>,
    ) -> Result<Option<String>> {
        let mut filter = doc! {
            "status": "queued",
            "$or": [ { "lease_until": Bson::Null }, { "lease_until": { "$lt": now_ms } } ],
        };
        opt_eq(&mut filter, "_id", only);
        let claimed = self
            .coll(OPERATIONS)
            .find_one_and_update(
                filter,
                doc! {
                    "$set": { "status": "running", "lease_owner": worker, "lease_until": lease_until_ms },
                    "$inc": { "version": 1_i64 },
                },
            )
            .sort(doc! { "created_at": 1, "_id": 1 })
            .return_document(ReturnDocument::After)
            .await?;
        claimed.map(|d| get_str(&d, "_id")).transpose()
    }

    /// Demande l'interruption d'une opération en cours. `false` si elle ne
    /// l'est plus, ou si une demande est déjà enregistrée.
    pub async fn request_interrupt(
        &self,
        id: &str,
        interruption: &Interruption,
        audit: AuditDraft,
    ) -> Result<bool> {
        let record = to_data(interruption)?;
        in_transaction!(self, s => {
            let res = self
                .coll(OPERATIONS)
                .update_one(
                    doc! { "_id": id, "status": "running", "interrupt": Bson::Null },
                    doc! { "$set": { "interrupt": record.clone() } },
                )
                .session(&mut *s)
                .await?;
            let recorded = res.matched_count == 1;
            if recorded {
                self.append_audit_tx(s, audit.clone()).await?;
            }
            Ok(recorded)
        })
    }

    pub async fn interruption(&self, id: &str) -> Result<Option<Interruption>> {
        let found = self
            .coll(OPERATIONS)
            .find_one(doc! { "_id": id })
            .projection(doc! { "interrupt": 1 })
            .await?;
        found
            .as_ref()
            .and_then(|d| d.get_document("interrupt").ok())
            .map(|d| {
                bson::from_document(d.clone())
                    .map_err(|e| Error::internal(format!("interruption illisible : {e}")))
            })
            .transpose()
    }

    /// Demandes d'approbation, de la plus ancienne à la plus récente.
    pub async fn awaiting_approval(&self) -> Result<Vec<Versioned<Operation>>> {
        self.find_all(
            OPERATIONS,
            doc! { "status": "awaiting_approval" },
            doc! { "created_at": 1, "_id": 1 },
            None,
        )
        .await?
        .iter()
        .map(decode_operation)
        .collect()
    }

    /// Remet une opération réservée dans la file (verrou occupé), avec délai.
    pub async fn requeue_operation(&self, id: &str, not_before_ms: i64) -> Result<()> {
        self.coll(OPERATIONS)
            .update_one(
                doc! { "_id": id, "status": "running" },
                doc! {
                    "$set": { "status": "queued", "lease_owner": Bson::Null, "lease_until": not_before_ms },
                    "$inc": { "version": 1_i64 },
                },
            )
            .await?;
        Ok(())
    }

    pub async fn renew_lease(&self, id: &str, worker: &str, until_ms: i64) -> Result<bool> {
        let res = self
            .coll(OPERATIONS)
            .update_one(
                doc! { "_id": id, "lease_owner": worker, "status": "running" },
                doc! { "$set": { "lease_until": until_ms } },
            )
            .await?;
        Ok(res.matched_count == 1)
    }

    pub async fn expired_leases(&self, now_ms: i64) -> Result<Vec<String>> {
        self.find_all(
            OPERATIONS,
            doc! { "status": "running", "lease_until": { "$ne": Bson::Null, "$lt": now_ms } },
            doc! { "_id": 1 },
            None,
        )
        .await?
        .iter()
        .map(|d| get_str(d, "_id"))
        .collect()
    }

    /// La release a-t-elle été déployée avec succès dans cet environnement ?
    pub async fn succeeded_in_env(
        &self,
        env: &str,
        service: &str,
        release_id: &str,
    ) -> Result<bool> {
        let n = self
            .coll(OPERATIONS)
            .count_documents(doc! {
                "environment": env,
                "subject": service,
                "release_id": release_id,
                "kind": { "$in": ["deploy", "rollback"] },
                "status": "succeeded",
            })
            .await?;
        Ok(n > 0)
    }

    /// Opérations réussies d'un type donné pour un sujet, plus récentes d'abord.
    pub async fn succeeded_operations(
        &self,
        env: &str,
        kinds: &[&str],
        subject: &str,
        limit: i64,
    ) -> Result<Vec<Operation>> {
        self.operations_with_status(env, kinds, subject, &[OpStatus::Succeeded], limit)
            .await
    }

    /// Opérations exécutées (réussies ou non), plus récentes d'abord.
    pub async fn finished_operations(
        &self,
        env: &str,
        kinds: &[&str],
        subject: &str,
        limit: i64,
    ) -> Result<Vec<Operation>> {
        let executed = [OpStatus::Succeeded, OpStatus::Failed, OpStatus::RolledBack];
        self.operations_with_status(env, kinds, subject, &executed, limit)
            .await
    }

    /// Dernières opérations closes, refus compris : la cadence d'une tâche
    /// planifiée repart aussi d'un refus (sinon elle serait soumise de
    /// nouveau à chaque tour de l'ordonnanceur).
    pub async fn concluded_operations(
        &self,
        env: &str,
        kinds: &[&str],
        subject: &str,
        limit: i64,
    ) -> Result<Vec<Operation>> {
        let concluded = [
            OpStatus::Succeeded,
            OpStatus::Failed,
            OpStatus::RolledBack,
            OpStatus::Rejected,
        ];
        self.operations_with_status(env, kinds, subject, &concluded, limit)
            .await
    }

    async fn operations_with_status(
        &self,
        env: &str,
        kinds: &[&str],
        subject: &str,
        statuses: &[OpStatus],
        limit: i64,
    ) -> Result<Vec<Operation>> {
        let statuses: Vec<&str> = statuses.iter().map(|s| s.as_str()).collect();
        let filter = doc! {
            "environment": env,
            "subject": subject,
            "kind": { "$in": kinds },
            "status": { "$in": statuses },
        };
        self.find_all(
            OPERATIONS,
            filter,
            doc! { "created_at": -1, "_id": -1 },
            Some(limit),
        )
        .await?
        .iter()
        .map(|d| decode_operation(d).map(|v| v.value))
        .collect()
    }

    /// Une opération de ce type est-elle déjà en attente ou en cours ?
    pub async fn has_active(&self, env: &str, kind: &str, subject: &str) -> Result<bool> {
        let n = self
            .coll(OPERATIONS)
            .count_documents(doc! {
                "environment": env,
                "kind": kind,
                "subject": subject,
                "status": { "$in": ["awaiting_approval", "queued", "running"] },
            })
            .await?;
        Ok(n > 0)
    }

    pub async fn count_operations_by_status(&self) -> Result<Vec<(String, i64)>> {
        let mut cursor = self
            .coll(OPERATIONS)
            .aggregate([doc! { "$group": { "_id": "$status", "n": { "$sum": 1_i64 } } }])
            .await?;
        let mut out = Vec::new();
        while cursor.advance().await? {
            let d: Document = cursor.deserialize_current()?;
            out.push((get_str(&d, "_id")?, get_i64(&d, "n")?));
        }
        Ok(out)
    }

    pub async fn operations_since(&self, since: &DateTime<Utc>) -> Result<Vec<Operation>> {
        self.find_all(
            OPERATIONS,
            doc! { "created_at": { "$gte": format_ts(since) } },
            doc! { "created_at": 1, "_id": 1 },
            None,
        )
        .await?
        .iter()
        .map(|d| decode_operation(d).map(|v| v.value))
        .collect()
    }

    // -----------------------------------------------------------------------
    // Journaux d'exécution
    // -----------------------------------------------------------------------

    pub async fn append_logs(&self, operation_id: &str, lines: &[LogLine]) -> Result<()> {
        if lines.is_empty() {
            return Ok(());
        }
        let docs: Vec<Document> = lines
            .iter()
            .map(|l| {
                doc! {
                    "operation_id": operation_id,
                    "seq": l.seq,
                    "ts": format_ts(&l.ts),
                    "level": &l.level,
                    "step": &l.step,
                    "message": &l.message,
                }
            })
            .collect();
        // Un lot rejoué après une erreur réseau peut être déjà en partie écrit.
        match self.coll(LOGS).insert_many(docs).ordered(false).await {
            Ok(_) => Ok(()),
            Err(e) if is_duplicate_key(&e) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn last_log_seq(&self, operation_id: &str) -> Result<i64> {
        match self
            .coll(LOGS)
            .find_one(doc! { "operation_id": operation_id })
            .sort(doc! { "seq": -1 })
            .await?
        {
            Some(d) => get_i64(&d, "seq"),
            None => Ok(0),
        }
    }

    pub async fn logs(
        &self,
        operation_id: &str,
        after_seq: i64,
        limit: i64,
    ) -> Result<Vec<LogLine>> {
        self.find_all(
            LOGS,
            doc! { "operation_id": operation_id, "seq": { "$gt": after_seq } },
            doc! { "seq": 1 },
            Some(limit_of(limit, 5_000)),
        )
        .await?
        .iter()
        .map(|d| {
            Ok(LogLine {
                seq: get_i64(d, "seq")?,
                ts: parse_ts(&get_str(d, "ts")?)?,
                level: get_str(d, "level")?,
                step: get_str(d, "step")?,
                message: get_str(d, "message")?,
            })
        })
        .collect()
    }

    // -----------------------------------------------------------------------
    // Releases et déploiements
    // -----------------------------------------------------------------------

    pub async fn insert_release(&self, r: &Release, audit: AuditDraft) -> Result<()> {
        let record = doc! {
            "_id": &r.id,
            "service": &r.service,
            "digest": &r.digest,
            "version": &r.version,
            "created_at": format_ts(&r.created_at),
            "data": to_data(r)?,
        };
        in_transaction!(self, s => {
            if let Err(e) = self
                .coll(RELEASES)
                .insert_one(record.clone())
                .session(&mut *s)
                .await
            {
                return Err(if is_duplicate_key(&e) {
                    CoreError::Conflict(format!(
                        "le digest {} est déjà enregistré pour {}",
                        r.digest, r.service
                    ))
                    .into()
                } else {
                    e.into()
                });
            }
            self.append_audit_tx(s, audit.clone()).await?;
            Ok(())
        })
    }

    pub async fn get_release(&self, id: &str) -> Result<Option<Release>> {
        self.coll(RELEASES)
            .find_one(doc! { "_id": id })
            .await?
            .as_ref()
            .map(decode)
            .transpose()
    }

    /// Recherche par identifiant, digest ou version (la plus récente).
    pub async fn find_release(&self, service: &str, reference: &str) -> Result<Option<Release>> {
        self.coll(RELEASES)
            .find_one(doc! {
                "service": service,
                "$or": [ { "_id": reference }, { "digest": reference }, { "version": reference } ],
            })
            .sort(doc! { "created_at": -1, "_id": -1 })
            .await?
            .as_ref()
            .map(decode)
            .transpose()
    }

    pub async fn list_releases(&self, service: Option<&str>, limit: i64) -> Result<Vec<Release>> {
        let mut filter = doc! {};
        opt_eq(&mut filter, "service", service);
        self.find_all(
            RELEASES,
            filter,
            doc! { "created_at": -1, "_id": -1 },
            Some(limit_of(limit, 500)),
        )
        .await?
        .iter()
        .map(decode)
        .collect()
    }

    pub async fn get_deployment(&self, env: &str, service: &str) -> Result<Option<Deployment>> {
        self.coll(DEPLOYMENTS)
            .find_one(doc! { "environment": env, "service": service })
            .await?
            .as_ref()
            .map(decode)
            .transpose()
    }

    pub async fn list_deployments(&self) -> Result<Vec<Deployment>> {
        self.find_all(
            DEPLOYMENTS,
            doc! {},
            doc! { "environment": 1, "service": 1 },
            None,
        )
        .await?
        .iter()
        .map(decode)
        .collect()
    }

    // -----------------------------------------------------------------------
    // Incidents
    // -----------------------------------------------------------------------

    /// Enregistre un incident. Si un incident actif porte déjà la même
    /// empreinte, il est renvoyé et rien n'est écrit.
    pub async fn insert_incident(
        &self,
        i: &Incident,
        audit: AuditDraft,
    ) -> Result<Option<Incident>> {
        let record = doc! {
            "_id": &i.id,
            "status": i.status.as_str(),
            "severity": i.severity.as_str(),
            "environment": i.environment.clone(),
            "fingerprint": i.fingerprint.clone(),
            "created_at": format_ts(&i.created_at),
            "updated_at": format_ts(&i.updated_at),
            "version": 1_i64,
            "data": to_data(i)?,
        };
        in_transaction!(self, s => {
            // Deux transactions simultanées s'opposent sur le maillon d'audit :
            // la seconde est rejouée et voit alors l'incident de la première.
            if let Some(fingerprint) = &i.fingerprint
                && let Some(d) = self
                    .coll(INCIDENTS)
                    .find_one(active_incident(fingerprint))
                    .session(&mut *s)
                    .await?
            {
                return Ok(Some(decode(&d)?));
            }
            self.coll(INCIDENTS)
                .insert_one(record.clone())
                .session(&mut *s)
                .await?;
            self.append_audit_tx(s, audit.clone()).await?;
            Ok(None)
        })
    }

    pub async fn get_incident(&self, id: &str) -> Result<Option<Versioned<Incident>>> {
        self.coll(INCIDENTS)
            .find_one(doc! { "_id": id })
            .await?
            .as_ref()
            .map(versioned)
            .transpose()
    }

    pub async fn update_incident(
        &self,
        i: &Incident,
        expected_version: i64,
        audit: AuditDraft,
    ) -> Result<i64> {
        let update = doc! {
            "$set": {
                "status": i.status.as_str(),
                "severity": i.severity.as_str(),
                "updated_at": format_ts(&i.updated_at),
                "data": to_data(i)?,
            },
            "$inc": { "version": 1_i64 },
        };
        in_transaction!(self, s => {
            let res = self
                .coll(INCIDENTS)
                .update_one(doc! { "_id": &i.id, "version": expected_version }, update.clone())
                .session(&mut *s)
                .await?;
            if res.matched_count != 1 {
                return Err(Error::Stale(format!("incident {}", i.id)));
            }
            self.append_audit_tx(s, audit.clone()).await?;
            Ok(())
        })?;
        Ok(expected_version + 1)
    }

    pub async fn list_incidents(&self, active_only: bool, limit: i64) -> Result<Vec<Incident>> {
        let filter = if active_only {
            doc! { "status": { "$in": ["open", "acknowledged", "mitigated"] } }
        } else {
            doc! {}
        };
        self.find_all(
            INCIDENTS,
            filter,
            doc! { "created_at": -1, "_id": -1 },
            Some(limit_of(limit, 500)),
        )
        .await?
        .iter()
        .map(decode)
        .collect()
    }

    pub async fn incidents_since(&self, since: &DateTime<Utc>) -> Result<Vec<Incident>> {
        self.find_all(
            INCIDENTS,
            doc! { "created_at": { "$gte": format_ts(since) } },
            doc! { "created_at": 1, "_id": 1 },
            None,
        )
        .await?
        .iter()
        .map(decode)
        .collect()
    }

    pub async fn find_active_incident(
        &self,
        fingerprint: &str,
    ) -> Result<Option<Versioned<Incident>>> {
        self.coll(INCIDENTS)
            .find_one(active_incident(fingerprint))
            .sort(doc! { "created_at": -1, "_id": -1 })
            .await?
            .as_ref()
            .map(versioned)
            .transpose()
    }

    // -----------------------------------------------------------------------
    // Maintenance
    // -----------------------------------------------------------------------

    pub async fn insert_maintenance(&self, m: &MaintenanceWindow, audit: AuditDraft) -> Result<()> {
        let record = doc! {
            "_id": &m.id,
            "environment": &m.environment,
            "starts_at": format_ts(&m.starts_at),
            "ends_at": format_ts(&m.ends_at),
            "status": m.status.as_str(),
            "version": 1_i64,
            "data": to_data(m)?,
        };
        in_transaction!(self, s => {
            self.coll(MAINTENANCE)
                .insert_one(record.clone())
                .session(&mut *s)
                .await?;
            self.append_audit_tx(s, audit.clone()).await?;
            Ok(())
        })
    }

    pub async fn get_maintenance(&self, id: &str) -> Result<Option<Versioned<MaintenanceWindow>>> {
        self.coll(MAINTENANCE)
            .find_one(doc! { "_id": id })
            .await?
            .as_ref()
            .map(versioned)
            .transpose()
    }

    pub async fn update_maintenance(
        &self,
        m: &MaintenanceWindow,
        expected_version: i64,
        audit: AuditDraft,
    ) -> Result<()> {
        let update = doc! {
            "$set": {
                "status": m.status.as_str(),
                "ends_at": format_ts(&m.ends_at),
                "data": to_data(m)?,
            },
            "$inc": { "version": 1_i64 },
        };
        in_transaction!(self, s => {
            let res = self
                .coll(MAINTENANCE)
                .update_one(doc! { "_id": &m.id, "version": expected_version }, update.clone())
                .session(&mut *s)
                .await?;
            if res.matched_count != 1 {
                return Err(Error::Stale(format!("maintenance {}", m.id)));
            }
            self.append_audit_tx(s, audit.clone()).await?;
            Ok(())
        })
    }

    pub async fn list_maintenance(
        &self,
        active_only: bool,
        limit: i64,
    ) -> Result<Vec<MaintenanceWindow>> {
        let filter = if active_only {
            doc! { "status": "active" }
        } else {
            doc! {}
        };
        self.find_all(
            MAINTENANCE,
            filter,
            doc! { "starts_at": -1 },
            Some(limit_of(limit, 500)),
        )
        .await?
        .iter()
        .map(decode)
        .collect()
    }

    pub async fn active_maintenance(
        &self,
        env: &str,
        now: &DateTime<Utc>,
    ) -> Result<Option<MaintenanceWindow>> {
        let now = format_ts(now);
        self.coll(MAINTENANCE)
            .find_one(doc! {
                "environment": env,
                "status": "active",
                "starts_at": { "$lte": &now },
                "ends_at": { "$gt": &now },
            })
            .sort(doc! { "starts_at": -1 })
            .await?
            .as_ref()
            .map(decode)
            .transpose()
    }

    pub async fn expired_maintenance(&self, now: &DateTime<Utc>) -> Result<Vec<String>> {
        self.find_all(
            MAINTENANCE,
            doc! { "status": MaintenanceStatus::Active.as_str(), "ends_at": { "$lte": format_ts(now) } },
            doc! { "_id": 1 },
            None,
        )
        .await?
        .iter()
        .map(|d| get_str(d, "_id"))
        .collect()
    }

    // -----------------------------------------------------------------------
    // Notifications en attente d'envoi
    // -----------------------------------------------------------------------

    pub async fn enqueue_notifications(&self, deliveries: &[Delivery]) -> Result<()> {
        if deliveries.is_empty() {
            return Ok(());
        }
        let docs = deliveries
            .iter()
            .map(|d| {
                Ok(doc! {
                    "_id": &d.id,
                    "channel": &d.channel,
                    "dedup_key": d.event.dedup_key.clone(),
                    // JSON texte : les données d'un événement sont libres.
                    "event": serde_json::to_string(&d.event)?,
                    "created_ms": d.created_ms,
                    "attempts": 0_i64,
                    "next_attempt_ms": d.created_ms,
                    "state": "pending",
                    "last_error": Bson::Null,
                })
            })
            .collect::<Result<Vec<Document>>>()?;
        self.coll(NOTIFICATIONS).insert_many(docs).await?;
        Ok(())
    }

    /// Réserve la prochaine notification à envoyer. Elle redevient disponible
    /// à `retry_ms` si l'instance disparaît pendant l'envoi.
    pub async fn claim_notification(&self, now_ms: i64, retry_ms: i64) -> Result<Option<Delivery>> {
        let claimed = self
            .coll(NOTIFICATIONS)
            .find_one_and_update(
                doc! { "state": "pending", "next_attempt_ms": { "$lte": now_ms } },
                doc! {
                    "$set": { "next_attempt_ms": retry_ms },
                    "$inc": { "attempts": 1_i64 },
                },
            )
            .sort(doc! { "next_attempt_ms": 1, "_id": 1 })
            .return_document(ReturnDocument::After)
            .await?;
        claimed
            .map(|d| {
                Ok(Delivery {
                    id: get_str(&d, "_id")?,
                    channel: get_str(&d, "channel")?,
                    event: serde_json::from_str(&get_str(&d, "event")?)?,
                    created_ms: get_i64(&d, "created_ms")?,
                    attempts: get_i64(&d, "attempts")?,
                })
            })
            .transpose()
    }

    /// Une notification plus ancienne, sur le même canal et le même sujet,
    /// attend-elle encore ? (ouverture puis résolution d'une même alerte)
    pub async fn earlier_notification(&self, d: &Delivery) -> Result<bool> {
        let Some(key) = &d.event.dedup_key else {
            return Ok(false);
        };
        let n = self
            .coll(NOTIFICATIONS)
            .count_documents(doc! {
                "state": "pending", "channel": &d.channel, "dedup_key": key,
                "_id": { "$lt": &d.id },
            })
            .await?;
        Ok(n > 0)
    }

    /// Rend une notification réservée sans la compter comme un essai.
    pub async fn postpone_notification(&self, id: &str, next_attempt_ms: i64) -> Result<()> {
        self.coll(NOTIFICATIONS)
            .update_one(
                doc! { "_id": id },
                doc! {
                    "$set": { "next_attempt_ms": next_attempt_ms },
                    "$inc": { "attempts": -1_i64 },
                },
            )
            .await?;
        Ok(())
    }

    pub async fn notification_sent(&self, id: &str) -> Result<()> {
        self.coll(NOTIFICATIONS)
            .delete_one(doc! { "_id": id })
            .await?;
        Ok(())
    }

    /// Échec d'envoi : nouvel essai à `next_attempt_ms`, ou abandon (`None`).
    pub async fn notification_failed(
        &self,
        id: &str,
        error: &str,
        next_attempt_ms: Option<i64>,
    ) -> Result<()> {
        let mut set = doc! { "last_error": error };
        match next_attempt_ms {
            Some(at) => set.insert("next_attempt_ms", at),
            None => set.insert("state", "abandoned"),
        };
        self.coll(NOTIFICATIONS)
            .update_one(doc! { "_id": id }, doc! { "$set": set })
            .await?;
        Ok(())
    }

    /// Notifications non envoyées : (en attente, abandonnées).
    pub async fn count_notifications(&self) -> Result<(u64, u64)> {
        let coll = self.coll(NOTIFICATIONS);
        Ok((
            coll.count_documents(doc! { "state": "pending" }).await?,
            coll.count_documents(doc! { "state": "abandoned" }).await?,
        ))
    }

    pub async fn purge_notifications(&self, before_ms: i64) -> Result<()> {
        self.coll(NOTIFICATIONS)
            .delete_many(doc! { "state": "abandoned", "created_ms": { "$lt": before_ms } })
            .await?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Verrous (baux à durée limitée, non bloquants)
    // -----------------------------------------------------------------------

    /// Acquiert tous les verrous ou aucun. Réentrant pour un même détenteur.
    pub async fn try_locks(
        &self,
        scopes: &[String],
        holder: &str,
        operation_id: &str,
        ttl_ms: i64,
        now_ms: i64,
    ) -> Result<bool> {
        let mut acquired: Vec<&String> = Vec::new();
        for scope in scopes {
            self.coll(LOCKS)
                .delete_one(doc! { "_id": scope, "expires_at": { "$lt": now_ms } })
                .await?;
            let inserted = self
                .coll(LOCKS)
                .insert_one(doc! {
                    "_id": scope,
                    "holder": holder,
                    "operation_id": operation_id,
                    "acquired_at": format_ts(&now_micros()),
                    "expires_at": now_ms + ttl_ms,
                })
                .await;
            match inserted {
                Ok(_) => {}
                Err(e) if is_duplicate_key(&e) => {}
                Err(e) => return Err(e.into()),
            }
            let owner = self
                .coll(LOCKS)
                .find_one(doc! { "_id": scope })
                .await?
                .and_then(|d| get_opt_str(&d, "holder"));
            if owner.as_deref() == Some(holder) {
                acquired.push(scope);
            } else {
                for s in acquired {
                    self.release_lock(s, holder).await?;
                }
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub async fn renew_locks(&self, holder: &str, until_ms: i64) -> Result<()> {
        self.coll(LOCKS)
            .update_many(
                doc! { "holder": holder },
                doc! { "$set": { "expires_at": until_ms } },
            )
            .await?;
        Ok(())
    }

    async fn release_lock(&self, scope: &str, holder: &str) -> Result<()> {
        self.coll(LOCKS)
            .delete_one(doc! { "_id": scope, "holder": holder })
            .await?;
        Ok(())
    }

    pub async fn release_locks(&self, holder: &str) -> Result<()> {
        self.coll(LOCKS)
            .delete_many(doc! { "holder": holder })
            .await?;
        Ok(())
    }

    pub async fn release_locks_for_operation(&self, operation_id: &str) -> Result<()> {
        self.coll(LOCKS)
            .delete_many(doc! { "operation_id": operation_id })
            .await?;
        Ok(())
    }

    pub async fn list_locks(&self) -> Result<Vec<serde_json::Value>> {
        self.find_all(LOCKS, doc! {}, doc! { "_id": 1 }, None)
            .await?
            .iter()
            .map(|d| {
                Ok(serde_json::json!({
                    "scope": get_str(d, "_id")?,
                    "holder": get_str(d, "holder")?,
                    "operation_id": get_opt_str(d, "operation_id"),
                    "acquired_at": get_str(d, "acquired_at")?,
                    "expires_at_ms": get_i64(d, "expires_at")?,
                }))
            })
            .collect()
    }

    // -----------------------------------------------------------------------
    // Jetons d'API
    // -----------------------------------------------------------------------

    pub async fn insert_token(
        &self,
        t: &ApiToken,
        token_hash: &str,
        audit: AuditDraft,
    ) -> Result<()> {
        let record = doc! {
            "_id": &t.id,
            "token_hash": token_hash,
            "subject": &t.subject,
            "revoked": false,
            "created_at": format_ts(&t.created_at),
            "last_used_at": Bson::Null,
            "data": to_data(t)?,
        };
        in_transaction!(self, s => {
            self.coll(TOKENS)
                .insert_one(record.clone())
                .session(&mut *s)
                .await?;
            self.append_audit_tx(s, audit.clone()).await?;
            Ok(())
        })
    }

    fn token_from_doc(d: &Document) -> Result<ApiToken> {
        let mut t: ApiToken = decode(d)?;
        t.revoked = d.get_bool("revoked").unwrap_or(false);
        t.last_used_at = get_opt_str(d, "last_used_at")
            .as_deref()
            .map(parse_ts)
            .transpose()?;
        Ok(t)
    }

    pub async fn find_token(&self, token_hash: &str) -> Result<Option<ApiToken>> {
        self.coll(TOKENS)
            .find_one(doc! { "token_hash": token_hash })
            .await?
            .as_ref()
            .map(Self::token_from_doc)
            .transpose()
    }

    pub async fn touch_token(&self, id: &str, now: &DateTime<Utc>) -> Result<()> {
        self.coll(TOKENS)
            .update_one(
                doc! { "_id": id },
                doc! { "$set": { "last_used_at": format_ts(now) } },
            )
            .await?;
        Ok(())
    }

    pub async fn list_tokens(&self) -> Result<Vec<ApiToken>> {
        self.find_all(TOKENS, doc! {}, doc! { "created_at": -1 }, None)
            .await?
            .iter()
            .map(Self::token_from_doc)
            .collect()
    }

    // -----------------------------------------------------------------------
    // Entrées de stack (valeurs chiffrées)
    // -----------------------------------------------------------------------

    fn input_id(stack: &str, environment: &str, name: &str) -> String {
        format!("{stack}/{environment}/{name}")
    }

    /// Enregistre ou remplace une valeur chiffrée, avec son événement
    /// d'audit. Le numéro de version est attribué dans la transaction.
    pub async fn put_stack_input(
        &self,
        input: &StoredInput,
        sealed: &Sealed,
        audit: AuditDraft,
    ) -> Result<StoredInput> {
        let id = Self::input_id(&input.stack, &input.environment, &input.name);
        in_transaction!(self, s => {
            let current = self
                .coll(STACK_INPUTS)
                .find_one(doc! { "_id": &id })
                .projection(doc! { "version": 1 })
                .session(&mut *s)
                .await?;
            let version = match &current {
                Some(d) => get_i64(d, "version")? + 1,
                None => 1,
            };
            let record = StoredInput {
                version,
                ..input.clone()
            };
            let document = doc! {
                "_id": &id,
                "stack": &record.stack,
                "environment": &record.environment,
                "name": &record.name,
                "version": version,
                "updated_at": format_ts(&record.updated_at),
                "sealed": {
                    "scheme": &sealed.scheme,
                    "kid": &sealed.kid,
                    "nonce": &sealed.nonce,
                    "ciphertext": &sealed.ciphertext,
                },
                "data": to_data(&record)?,
            };
            self.coll(STACK_INPUTS)
                .replace_one(doc! { "_id": &id }, document)
                .upsert(true)
                .session(&mut *s)
                .await?;
            self.append_audit_tx(s, audit.clone()).await?;
            Ok(record)
        })
    }

    /// Métadonnées des valeurs enregistrées pour une stack et un environnement.
    pub async fn list_stack_inputs(
        &self,
        stack: &str,
        environment: &str,
    ) -> Result<Vec<StoredInput>> {
        self.find_all(
            STACK_INPUTS,
            doc! { "stack": stack, "environment": environment },
            doc! { "name": 1 },
            None,
        )
        .await?
        .iter()
        .map(decode)
        .collect()
    }

    /// Valeur chiffrée d'une entrée (pour l'exécuteur, qui seul la déchiffre).
    pub async fn sealed_stack_input(
        &self,
        stack: &str,
        environment: &str,
        name: &str,
    ) -> Result<Option<Sealed>> {
        let Some(d) = self
            .coll(STACK_INPUTS)
            .find_one(doc! { "_id": Self::input_id(stack, environment, name) })
            .await?
        else {
            return Ok(None);
        };
        let sealed = d
            .get_document("sealed")
            .map_err(|e| Error::internal(format!("entrée {stack}/{environment}/{name} : {e}")))?;
        Ok(Some(Sealed {
            scheme: get_str(sealed, "scheme")?,
            kid: get_str(sealed, "kid")?,
            nonce: get_str(sealed, "nonce")?,
            ciphertext: get_str(sealed, "ciphertext")?,
        }))
    }

    /// Supprime une valeur, avec son événement d'audit ; `false` si elle
    /// n'existait pas.
    pub async fn delete_stack_input(
        &self,
        stack: &str,
        environment: &str,
        name: &str,
        audit: AuditDraft,
    ) -> Result<bool> {
        let id = Self::input_id(stack, environment, name);
        in_transaction!(self, s => {
            let res = self
                .coll(STACK_INPUTS)
                .delete_one(doc! { "_id": &id })
                .session(&mut *s)
                .await?;
            let deleted = res.deleted_count == 1;
            if deleted {
                self.append_audit_tx(s, audit.clone()).await?;
            }
            Ok(deleted)
        })
    }

    pub async fn revoke_token(&self, id: &str, audit: AuditDraft) -> Result<bool> {
        in_transaction!(self, s => {
            let res = self
                .coll(TOKENS)
                .update_one(
                    doc! { "_id": id, "revoked": false },
                    doc! { "$set": { "revoked": true } },
                )
                .session(&mut *s)
                .await?;
            let revoked = res.matched_count == 1;
            if revoked {
                self.append_audit_tx(s, audit.clone()).await?;
            }
            Ok(revoked)
        })
    }
}
