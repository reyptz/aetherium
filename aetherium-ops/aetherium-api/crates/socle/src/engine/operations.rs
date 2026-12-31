//! Cycle de vie des opérations : planification, portes, approbations,
//! exécution (avec bail renouvelé et verrous), vérification et retour arrière.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::json;
use socle_core::CoreError;
use socle_core::gates::{self, GateDecision, GateInput, GateReport, OpenIncident};
use socle_core::incident::{IncidentSource, NewIncident, Severity};
use socle_core::operation::{
    Action, ApprovalDecision, GateStatus, Interruption, OpStatus, Operation, OperationKind,
    OperationRequest, Outcome, Plan, Resolved, Step,
};
use socle_core::planner::{self, PlanContext};
use socle_core::rbac::{Permission, Principal};
use socle_core::release::Release;
use socle_core::spec::{Policy, Spec, Tier};
use uuid::Uuid;

use super::Engine;
use crate::error::{Error, Result};
use crate::executor::{OpLogger, StepContext, StepData, StopReason, StopSignal};
use crate::model::{Deployment, LogLine, OperationFilter, Versioned};
use crate::notify::Event;

/// Résultat de la planification (aperçu ou soumission).
#[derive(Debug, Clone, Serialize)]
pub struct Prepared {
    pub plan: Plan,
    pub plan_hash: String,
    pub description: Vec<String>,
    pub report: GateReport,
    pub resolved: Resolved,
}

/// Essais de clôture d'une opération quand la base ne répond plus.
const FINISH_ATTEMPTS: u32 = 12;
const FINISH_PAUSE: Duration = Duration::from_secs(5);

/// Pourquoi une série d'étapes ne va pas à son terme.
enum Halt {
    Failed(String),
    Stopped(StopReason),
}

/// État d'exécution partagé par les phases d'une même opération.
struct Progress<'a> {
    op: &'a Operation,
    logger: &'a OpLogger,
    data: StepData,
    /// Étapes lancées, toutes phases confondues.
    launched: usize,
}

/// Résultat à enregistrer pour une opération qui se termine.
#[derive(Clone)]
struct Ending {
    status: OpStatus,
    message: String,
    rolled_back: bool,
    interruption: Option<Interruption>,
    data: StepData,
    started: Option<DateTime<Utc>>,
}

impl Ending {
    fn new(status: OpStatus, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
            rolled_back: false,
            interruption: None,
            data: StepData::new(),
            started: None,
        }
    }
}

/// Surveille une opération en cours : renouvelle son bail et ses verrous,
/// publie son journal et relaie les demandes d'arrêt.
struct Supervisor {
    task: tokio::task::JoinHandle<()>,
    stop: StopSignal,
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn op_resource(op: &Operation) -> String {
    format!("operation/{}", op.id)
}

fn op_event(op: &Operation, kind: &str, title: String) -> Event {
    let mut e = Event::new(kind, title);
    e.environment = Some(op.request.environment.clone());
    e.link = Some(format!("#/operations/{}", op.id));
    e.text = op.plan.summary.clone();
    e.data = json!({
        "operation": op.id, "kind": op.kind().as_str(), "status": op.status.as_str(),
        "subject": op.request.action.subject(), "requested_by": op.requested_by,
    });
    e
}

impl Engine {
    async fn open_incident_summaries(&self) -> Result<Vec<OpenIncident>> {
        Ok(self
            .store
            .list_incidents(true, 500)
            .await?
            .into_iter()
            .map(|i| OpenIncident {
                id: i.id,
                severity: i.severity,
                environment: i.environment,
                services: i.services,
            })
            .collect())
    }

    /// Statut de promotion : `None` si le service n'est pas déclaré dans
    /// l'environnement source (porte non applicable).
    async fn promotion_status(
        &self,
        spec: &Spec,
        src: &str,
        service: &str,
        release_id: &str,
    ) -> Result<Option<bool>> {
        let declared = spec
            .services
            .get(service)
            .is_some_and(|s| s.environments.contains_key(src));
        if !declared {
            return Ok(None);
        }
        Ok(Some(
            self.store
                .succeeded_in_env(src, service, release_id)
                .await?,
        ))
    }

    async fn latest_snapshot(&self, env: &str, policy: &str) -> Result<Option<String>> {
        let runs = self
            .store
            .succeeded_operations(env, &["backup"], policy, 50)
            .await?;
        Ok(runs.into_iter().find_map(|o| {
            o.outcome.and_then(|out| {
                out.data
                    .get("snapshot")
                    .and_then(|v| v.as_str().map(str::to_string))
            })
        }))
    }

    /// Résout le contexte, planifie et évalue les portes.
    pub(crate) async fn prepare(
        &self,
        spec: &Spec,
        p: &Principal,
        req: &OperationRequest,
        op_id: &str,
    ) -> Result<Prepared> {
        req.validate_basic()?;
        let env_name = req.environment.as_str();
        let env = spec.environment(env_name)?;
        let policy = spec.policy_for(env_name)?;
        let kind = req.action.kind();
        self.authorize(
            spec,
            p,
            kind.permission(),
            Some(env_name),
            req.action.service(),
        )?;
        let now = self.now();

        let mut resolved = Resolved {
            spec_hash: spec.hash(),
            ..Resolved::default()
        };
        let mut release: Option<Release> = None;
        let mut current: Option<Release> = None;
        let mut promoted_ok = None;
        let mut infra_summary: Option<String> = None;
        let mut snapshot: Option<String> = None;

        match &req.action {
            Action::Deploy {
                service,
                release: reference,
            } => {
                resolved.target = Some(
                    spec.service_in_env(service, env_name)?
                        .target_name
                        .to_string(),
                );
                let r = self.resolve_release(service, reference).await?;
                current = self.current_release(env_name, service).await?;
                if let Some(src) = &env.promote_from {
                    promoted_ok = self.promotion_status(spec, src, service, &r.id).await?;
                }
                release = Some(r);
            }
            Action::Rollback {
                service,
                to_release,
            } => {
                resolved.target = Some(
                    spec.service_in_env(service, env_name)?
                        .target_name
                        .to_string(),
                );
                current = self.current_release(env_name, service).await?;
                let cur = current.as_ref().ok_or_else(|| {
                    CoreError::invalid(format!(
                        "aucun déploiement connu de {service} en {env_name}"
                    ))
                })?;
                let target = match to_release {
                    Some(reference) => {
                        let r = self.resolve_release(service, reference).await?;
                        if !self
                            .store
                            .succeeded_in_env(env_name, service, &r.id)
                            .await?
                        {
                            return Err(CoreError::invalid(
                                "seule une release déjà déployée avec succès dans cet environnement peut être rétablie",
                            )
                            .into());
                        }
                        r
                    }
                    None => {
                        let history = self
                            .store
                            .succeeded_operations(env_name, &["deploy", "rollback"], service, 100)
                            .await?;
                        let previous = history
                            .iter()
                            .filter_map(|o| o.resolved.release_id.as_deref())
                            .find(|id| *id != cur.id)
                            .ok_or_else(|| {
                                CoreError::invalid("aucune release antérieure à rétablir")
                            })?;
                        self.store
                            .get_release(previous)
                            .await?
                            .ok_or_else(|| CoreError::not_found(format!("release {previous}")))?
                    }
                };
                if target.id == cur.id {
                    return Err(CoreError::invalid(format!(
                        "{} est déjà en place",
                        target.label()
                    ))
                    .into());
                }
                release = Some(target);
            }
            Action::Scale { service, .. } => {
                resolved.target = Some(
                    spec.service_in_env(service, env_name)?
                        .target_name
                        .to_string(),
                );
            }
            Action::InfraApply {
                stack,
                plan_operation,
            } => {
                let plan_op = self
                    .store
                    .get_operation(plan_operation)
                    .await?
                    .ok_or_else(|| CoreError::not_found(format!("opération {plan_operation}")))?
                    .value;
                if plan_op.kind() != OperationKind::InfraPlan
                    || plan_op.request.action.subject() != stack
                    || plan_op.environment() != env_name
                {
                    return Err(CoreError::invalid(format!(
                        "{plan_operation} n'est pas un plan de la stack {stack} en {env_name}"
                    ))
                    .into());
                }
                if plan_op.status != OpStatus::Succeeded {
                    return Err(CoreError::invalid(
                        "le plan d'infrastructure référencé n'a pas abouti",
                    )
                    .into());
                }
                if plan_op
                    .finished_at
                    .is_none_or(|t| now - t > chrono::TimeDelta::hours(24))
                {
                    return Err(CoreError::invalid(
                        "plan d'infrastructure trop ancien (24 h max.) : relancez infra plan",
                    )
                    .into());
                }
                let data = plan_op.outcome.as_ref().map(|o| &o.data);
                let changes = data
                    .and_then(|d| d.get("tf_changes"))
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                if changes == 0 {
                    return Err(CoreError::invalid(
                        "le plan référencé ne contient aucun changement",
                    )
                    .into());
                }
                infra_summary = data
                    .and_then(|d| d.get("tf_plan_summary"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
            }
            Action::Restore {
                policy: name,
                snapshot: requested,
                ..
            } => {
                snapshot = match requested {
                    Some(s) => Some(s.clone()),
                    None => self.latest_snapshot(env_name, name).await?,
                };
            }
            Action::RestoreDrill { policy: name } => {
                snapshot = self.latest_snapshot(env_name, name).await?;
            }
            Action::Patch { target } => resolved.target = Some(target.clone()),
            Action::InfraPlan { .. } | Action::Backup { .. } | Action::Runbook { .. } => {}
        }
        if let Some(r) = &release {
            resolved.release_id = Some(r.id.clone());
            resolved.image_ref = Some(r.image_ref());
        }
        if let Some(c) = &current {
            resolved.previous_release_id = Some(c.id.clone());
            resolved.previous_image_ref = Some(c.image_ref());
        }
        resolved.snapshot.clone_from(&snapshot);
        let inputs = self.input_check(spec, req).await?;

        let plan = planner::plan(&PlanContext {
            spec,
            request: req,
            operation_id: op_id,
            actor: &p.id,
            now,
            release: release.as_ref(),
            current: current.as_ref(),
            infra_plan_summary: infra_summary.as_deref(),
            snapshot: snapshot.as_deref(),
            stack_inputs: inputs
                .as_ref()
                .map(|c| c.stored.as_slice())
                .unwrap_or_default(),
        })?;
        let open_incidents = self.open_incident_summaries().await?;
        let maintenance_active = self
            .store
            .active_maintenance(env_name, &now)
            .await?
            .is_some();
        let report = gates::evaluate(&GateInput {
            env_name,
            env,
            policy,
            request: req,
            release: release.as_ref(),
            promoted_from_ok: promoted_ok,
            open_incidents: &open_incidents,
            maintenance_active,
            now,
            stack_inputs: inputs.as_ref().map(|c| c.problems.as_slice()),
        });
        Ok(Prepared {
            plan_hash: plan.hash(),
            description: plan.describe(),
            plan,
            report,
            resolved,
        })
    }

    /// Aperçu (« dry-run ») : rien n'est enregistré ni exécuté.
    pub async fn preview(&self, p: &Principal, req: &OperationRequest) -> Result<Prepared> {
        let spec = self.spec();
        self.prepare(
            &spec,
            p,
            req,
            &format!("apercu-{}", Uuid::new_v4().simple()),
        )
        .await
    }

    pub async fn submit(&self, p: &Principal, req: OperationRequest) -> Result<Operation> {
        let spec = self.spec();
        let id = Uuid::now_v7().to_string();
        let prepared = self.prepare(&spec, p, &req, &id).await?;
        let now = self.now();
        let status = match prepared.report.decision {
            GateDecision::Reject => OpStatus::Rejected,
            GateDecision::AwaitApproval => OpStatus::AwaitingApproval,
            GateDecision::Proceed => OpStatus::Queued,
        };
        let failures: Vec<String> = prepared
            .report
            .results
            .iter()
            .filter(|g| g.status == GateStatus::Failed)
            .map(|g| format!("{} : {}", g.gate, g.message))
            .collect();
        let overridden: Vec<&str> = prepared
            .report
            .results
            .iter()
            .filter(|g| g.status == GateStatus::Overridden)
            .map(|g| g.gate.as_str())
            .collect();
        let op = Operation {
            id,
            status,
            requested_by: p.id.clone(),
            created_at: now,
            updated_at: now,
            started_at: None,
            finished_at: (status == OpStatus::Rejected).then_some(now),
            plan_hash: prepared.plan_hash,
            plan: prepared.plan,
            gates: prepared.report.results.clone(),
            required_approvals: prepared.report.required_approvals,
            approvals: Vec::new(),
            approval_expires_at: (status == OpStatus::AwaitingApproval).then(|| {
                now + spec
                    .policy_for(&req.environment)
                    .map_or(Policy::DEFAULT_APPROVAL_TIMEOUT, Policy::approval_timeout)
                    .as_chrono()
            }),
            interruption: None,
            resolved: prepared.resolved,
            outcome: (status == OpStatus::Rejected).then(|| Outcome {
                message: format!(
                    "Refusée par les portes de contrôle : {}",
                    failures.join(" ; ")
                ),
                ..Outcome::default()
            }),
            request: req,
        };
        let audit = self.audit(
            p,
            "operation.submitted",
            &op_resource(&op),
            status.as_str(),
            json!({
                "kind": op.kind().as_str(),
                "environment": op.environment(),
                "subject": op.request.action.subject(),
                "plan_hash": op.plan_hash,
                "spec_hash": op.resolved.spec_hash,
                "release": op.resolved.release_id,
                "change_ticket": op.request.change_ticket,
                "emergency": op.request.emergency,
                "reason": op.request.reason,
                "gate_failures": failures,
                "gates_overridden": overridden,
            }),
        );
        self.store.insert_operation(&op, audit).await?;
        let (event, title) = match status {
            OpStatus::Rejected => (
                "operation.rejected",
                format!(
                    "{} refusée : {}",
                    op.kind().label(),
                    op.request.action.subject()
                ),
            ),
            OpStatus::AwaitingApproval => (
                "operation.awaiting_approval",
                format!(
                    "Approbation requise : {} de {} en {}",
                    op.kind().label(),
                    op.request.action.subject(),
                    op.environment()
                ),
            ),
            _ => (
                "operation.queued",
                format!(
                    "{} planifiée : {}",
                    op.kind().label(),
                    op.request.action.subject()
                ),
            ),
        };
        self.notify(op_event(&op, event, title)).await;
        if op.request.emergency {
            let mut e = op_event(
                &op,
                "operation.emergency",
                format!("Procédure d'urgence déclenchée par {}", p.id),
            );
            e.severity = Some(Severity::Sev3);
            self.notify(e).await;
        }
        Ok(op)
    }

    pub async fn get_operation(&self, p: &Principal, id: &str) -> Result<Operation> {
        let spec = self.spec();
        let op = self
            .store
            .get_operation(id)
            .await?
            .ok_or_else(|| CoreError::not_found(format!("opération {id}")))?
            .value;
        self.authorize(
            &spec,
            p,
            Permission::Read,
            Some(op.environment()),
            op.request.action.service(),
        )?;
        Ok(op)
    }

    pub async fn list_operations(
        &self,
        p: &Principal,
        filter: &OperationFilter,
    ) -> Result<Vec<Operation>> {
        let spec = self.spec();
        self.authorize(
            &spec,
            p,
            Permission::Read,
            filter.environment.as_deref(),
            None,
        )?;
        self.store.list_operations(filter).await
    }

    pub async fn operation_logs(
        &self,
        p: &Principal,
        id: &str,
        after: i64,
        limit: i64,
    ) -> Result<Vec<LogLine>> {
        self.get_operation(p, id).await?;
        self.store.logs(id, after, limit).await
    }

    /// Approbation ou refus (principe des quatre yeux, plan figé).
    pub async fn decide(
        &self,
        p: &Principal,
        id: &str,
        decision: ApprovalDecision,
        comment: &str,
    ) -> Result<Operation> {
        let spec = self.spec();
        for attempt in 0..3 {
            let Versioned {
                value: mut op,
                version,
            } = self
                .store
                .get_operation(id)
                .await?
                .ok_or_else(|| CoreError::not_found(format!("opération {id}")))?;
            self.authorize(
                &spec,
                p,
                Permission::Approve,
                Some(op.environment()),
                op.request.action.service(),
            )?;
            if op.resolved.spec_hash != spec.hash() && decision == ApprovalDecision::Approved {
                return Err(CoreError::Conflict(
                    "la spécification a changé depuis la planification : l'opération doit être soumise à nouveau"
                        .into(),
                )
                .into());
            }
            let now = self.now();
            let deadline = Self::approval_deadline(&spec, &op);
            if op.status == OpStatus::AwaitingApproval && deadline <= now {
                return Err(CoreError::InvalidTransition(format!(
                    "la demande a expiré le {} : l'opération doit être soumise à nouveau",
                    socle_core::format_ts(&deadline)
                ))
                .into());
            }
            let ready = op.decide(&p.id, decision, comment, now)?;
            let action = match decision {
                ApprovalDecision::Approved => "operation.approved",
                ApprovalDecision::Rejected => "operation.rejected",
            };
            let audit = self.audit(
                p,
                action,
                &op_resource(&op),
                op.status.as_str(),
                json!({"comment": comment, "plan_hash": op.plan_hash, "approvals": op.approvals_granted(), "required": op.required_approvals}),
            );
            match self
                .store
                .update_operation(&op, version, vec![audit], None)
                .await
            {
                Ok(_) => {
                    let title = match (decision, ready) {
                        (ApprovalDecision::Rejected, _) => {
                            format!("Opération refusée par {}", p.id)
                        }
                        (_, true) => {
                            format!("Opération approuvée par {} : exécution planifiée", p.id)
                        }
                        (_, false) => {
                            format!(
                                "Approbation {}/{} par {}",
                                op.approvals_granted(),
                                op.required_approvals,
                                p.id
                            )
                        }
                    };
                    self.notify(op_event(&op, action, title)).await;
                    return Ok(op);
                }
                Err(Error::Stale(_)) if attempt < 2 => continue,
                Err(e) => return Err(e),
            }
        }
        Err(Error::Stale(format!("opération {id}")))
    }

    /// Annulation (avant exécution) ou interruption (pendant), par le
    /// demandeur ou un administrateur. Une opération interrompue s'arrête à
    /// l'étape en cours, puis joue son retour arrière.
    pub async fn cancel(&self, p: &Principal, id: &str, reason: &str) -> Result<Operation> {
        let spec = self.spec();
        let reason = reason.trim();
        let is_admin = socle_core::rbac::is_allowed(&spec, p, Permission::Admin, None, None);
        for _ in 0..5 {
            let Versioned {
                value: mut op,
                version,
            } = self
                .store
                .get_operation(id)
                .await?
                .ok_or_else(|| CoreError::not_found(format!("opération {id}")))?;
            if !op.requested_by.eq_ignore_ascii_case(&p.id) && !is_admin {
                return Err(CoreError::forbidden(
                    "seul le demandeur ou un administrateur peut annuler",
                )
                .into());
            }
            let now = self.now();
            if op.status == OpStatus::Running {
                if op.interruption.is_some() {
                    return Ok(op);
                }
                let interruption = Interruption {
                    by: p.id.clone(),
                    reason: reason.to_string(),
                    at: now,
                };
                let audit = self.audit(
                    p,
                    "operation.interrupt_requested",
                    &op_resource(&op),
                    "running",
                    json!({"reason": reason}),
                );
                if self
                    .store
                    .request_interrupt(id, &interruption, audit)
                    .await?
                {
                    op.interruption = Some(interruption);
                    return Ok(op);
                }
                // Terminée ou interrompue entre-temps : relire.
                continue;
            }
            op.transition(OpStatus::Cancelled, now)?;
            op.outcome = Some(Outcome {
                message: if reason.is_empty() {
                    format!("Annulée par {}", p.id)
                } else {
                    format!("Annulée par {} : {reason}", p.id)
                },
                ..Outcome::default()
            });
            let audit = self.audit(
                p,
                "operation.cancelled",
                &op_resource(&op),
                "cancelled",
                json!({"reason": reason}),
            );
            match self
                .store
                .update_operation(&op, version, vec![audit], None)
                .await
            {
                Ok(_) => {
                    let mut e = op_event(
                        &op,
                        "operation.cancelled",
                        format!("Opération annulée par {}", p.id),
                    );
                    e.text = reason.to_string();
                    self.notify(e).await;
                    return Ok(op);
                }
                // Réservée par un exécutant entre-temps : l'interrompre.
                Err(Error::Stale(_)) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(Error::Stale(format!("opération {id}")))
    }

    /// Échéance d'une demande d'approbation (les opérations soumises par une
    /// version antérieure n'en portent pas).
    fn approval_deadline(spec: &Spec, op: &Operation) -> DateTime<Utc> {
        op.approval_expires_at.unwrap_or_else(|| {
            op.created_at
                + spec
                    .policy_for(op.environment())
                    .map_or(Policy::DEFAULT_APPROVAL_TIMEOUT, Policy::approval_timeout)
                    .as_chrono()
        })
    }

    /// Clôt les demandes restées sans approbation après leur échéance.
    pub async fn expire_approvals(&self) -> Result<usize> {
        let spec = self.spec();
        let system = Principal::system("scheduler");
        let now = self.now();
        let mut expired = 0;
        for Versioned {
            value: mut op,
            version,
        } in self.store.awaiting_approval().await?
        {
            let deadline = Self::approval_deadline(&spec, &op);
            if deadline > now {
                continue;
            }
            op.transition(OpStatus::Cancelled, now)?;
            op.outcome = Some(Outcome {
                message: format!(
                    "Expirée : {} approbation(s) sur {} avant le {}",
                    op.approvals_granted(),
                    op.required_approvals,
                    socle_core::format_ts(&deadline)
                ),
                ..Outcome::default()
            });
            let audit = self.audit(
                &system,
                "operation.expired",
                &op_resource(&op),
                "cancelled",
                json!({
                    "deadline": deadline,
                    "approvals": op.approvals_granted(),
                    "required": op.required_approvals,
                }),
            );
            match self
                .store
                .update_operation(&op, version, vec![audit], None)
                .await
            {
                Ok(_) => {
                    expired += 1;
                    self.notify(op_event(
                        &op,
                        "operation.expired",
                        format!(
                            "Demande expirée sans approbation : {} de {} en {}",
                            op.kind().label(),
                            op.request.action.subject(),
                            op.environment()
                        ),
                    ))
                    .await;
                }
                // Approuvée ou annulée entre-temps.
                Err(Error::Stale(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(expired)
    }

    // -----------------------------------------------------------------------
    // Exécution
    // -----------------------------------------------------------------------

    /// Réserve et exécute la prochaine opération prête (boucle des workers).
    pub async fn run_next(&self) -> Result<Option<Operation>> {
        let now_ms = self.now_ms();
        let lease_ms = i64::try_from(self.cfg.lease.as_millis()).unwrap_or(120_000);
        let Some(id) = self
            .store
            .claim_operation(&self.cfg.worker_id, now_ms + lease_ms, now_ms, None)
            .await?
        else {
            return Ok(None);
        };
        self.run_claimed(&id).await.map(Some)
    }

    /// Mode local : exécute immédiatement une opération prête.
    pub async fn run_now(&self, id: &str) -> Result<Operation> {
        let now_ms = self.now_ms();
        let lease_ms = i64::try_from(self.cfg.lease.as_millis()).unwrap_or(120_000);
        match self
            .store
            .claim_operation(&self.cfg.worker_id, now_ms + lease_ms, now_ms, Some(id))
            .await?
        {
            Some(_) => self.run_claimed(id).await,
            None => {
                let op = self.store.get_operation(id).await?.map(|v| v.value);
                Err(CoreError::Conflict(format!(
                    "l'opération {id} n'est pas prête à être exécutée (statut : {})",
                    op.map_or("inconnue", |o| o.status.as_str())
                ))
                .into())
            }
        }
    }

    async fn recheck(&self, spec: &Spec, op: &Operation) -> Result<Option<String>> {
        if op.resolved.spec_hash != spec.hash() {
            return Ok(Some(
                "la spécification a changé depuis la planification".into(),
            ));
        }
        let env_name = op.environment();
        let env = spec.environment(env_name)?;
        let policy = spec.policy_for(env_name)?;
        let release = match &op.resolved.release_id {
            Some(id) => self.store.get_release(id).await?,
            None => None,
        };
        let promoted_ok = match (&env.promote_from, &release, op.kind()) {
            (Some(src), Some(r), OperationKind::Deploy) => {
                self.promotion_status(spec, src, op.request.action.subject(), &r.id)
                    .await?
            }
            _ => None,
        };
        let now = self.now();
        let open = self.open_incident_summaries().await?;
        let inputs = self.input_check(spec, &op.request).await?;
        let report = gates::evaluate(&GateInput {
            env_name,
            env,
            policy,
            request: &op.request,
            release: release.as_ref(),
            promoted_from_ok: promoted_ok,
            open_incidents: &open,
            maintenance_active: self
                .store
                .active_maintenance(env_name, &now)
                .await?
                .is_some(),
            now,
            stack_inputs: inputs.as_ref().map(|c| c.problems.as_slice()),
        });
        let failures: Vec<String> = report
            .results
            .iter()
            .filter(|g| g.status == GateStatus::Failed)
            .map(|g| format!("{} : {}", g.gate, g.message))
            .collect();
        Ok((!failures.is_empty()).then(|| failures.join(" ; ")))
    }

    async fn run_steps(
        &self,
        progress: &mut Progress<'_>,
        steps: &[Step],
        phase: &str,
        stop: &StopSignal,
    ) -> std::result::Result<(), Halt> {
        let logger = progress.logger;
        for (i, step) in steps.iter().enumerate() {
            if let Some(reason) = stop.reason() {
                return Err(Halt::Stopped(reason));
            }
            let label = format!("{phase} {}/{} — {}", i + 1, steps.len(), step.name);
            logger.log("info", &label, &step.action.describe()).await;
            let ctx = StepContext {
                operation_id: &progress.op.id,
                label: &label,
                logger,
                data: &progress.data,
                stop,
                inputs: Some(&self.vault),
            };
            progress.launched += 1;
            let result = self.runner.run(step, &ctx).await;
            match result {
                Ok(out) => {
                    progress.data.extend(out);
                    logger.log("info", &label, "terminé").await;
                }
                Err(e) => {
                    if let Some(reason) = stop.reason() {
                        logger.log("warn", &label, &e).await;
                        return Err(Halt::Stopped(reason));
                    }
                    logger.log("error", &label, &e).await;
                    return Err(Halt::Failed(format!("{} : {e}", step.name)));
                }
            }
        }
        Ok(())
    }

    fn supervise(&self, op_id: String, holder: String, logger: Arc<OpLogger>) -> Supervisor {
        let (request, stop) = StopSignal::channel();
        let store = self.store.clone();
        let clock = self.clock.clone();
        let worker = self.cfg.worker_id.clone();
        let lease = self.cfg.lease;
        let lease_ms = i64::try_from(lease.as_millis()).unwrap_or(120_000);
        let pause = self.cfg.supervision.min(lease / 6);
        let task = tokio::spawn(async move {
            let mut renewed = Instant::now();
            loop {
                tokio::time::sleep(pause).await;
                logger.flush().await;
                if request.borrow().is_none() {
                    match store.interruption(&op_id).await {
                        Ok(Some(i)) => {
                            request.send_replace(Some(StopReason::Interrupted(i)));
                        }
                        Ok(None) => {}
                        Err(e) => {
                            tracing::warn!(operation = %op_id, "lecture des demandes d'arrêt : {e}");
                        }
                    }
                }
                if renewed.elapsed() < lease / 3 {
                    continue;
                }
                let started = Instant::now();
                let until = clock().timestamp_millis() + lease_ms;
                let lost = match store.renew_lease(&op_id, &worker, until).await {
                    Ok(true) => {
                        renewed = started;
                        if let Err(e) = store.renew_locks(&holder, until).await {
                            tracing::warn!(operation = %op_id, "renouvellement des verrous : {e}");
                        }
                        false
                    }
                    Ok(false) => true,
                    Err(e) => {
                        tracing::warn!(operation = %op_id, "renouvellement du bail impossible : {e}");
                        // S'arrêter avant l'échéance : une autre instance peut
                        // conclure à notre place dès l'expiration.
                        renewed.elapsed() >= lease - lease / 6
                    }
                };
                if lost {
                    tracing::error!(operation = %op_id, "bail perdu : arrêt de l'exécution");
                    request.send_replace(Some(StopReason::LeaseLost));
                    return;
                }
            }
        });
        Supervisor { task, stop }
    }

    async fn run_claimed(&self, id: &str) -> Result<Operation> {
        let spec = self.spec();
        let Versioned { value: op, version } = self
            .store
            .get_operation(id)
            .await?
            .ok_or_else(|| CoreError::not_found(format!("opération {id}")))?;
        let system = Principal::system(&format!("worker:{}", self.cfg.worker_id));

        // 1. Interruption demandée avant le début, intégrité du plan
        //    persisté, puis portes sensibles au temps.
        if let Some(interruption) = op.interruption.clone() {
            let mut ending = Ending::new(
                OpStatus::Cancelled,
                format!("{} avant sa première étape", interruption.describe()),
            );
            ending.interruption = Some(interruption);
            return self.finish(&spec, op, version, &system, ending).await;
        }
        let problem = if op.plan.hash() != op.plan_hash {
            Some("intégrité du plan compromise (empreinte différente)".to_string())
        } else {
            self.recheck(&spec, &op).await?
        };
        if let Some(reason) = problem {
            let ending = Ending::new(OpStatus::Failed, format!("Non exécutée : {reason}"));
            return self.finish(&spec, op, version, &system, ending).await;
        }

        // 2. Verrous (non bloquants ; nouvel essai différé si occupés).
        let holder = format!("{}:{}", self.cfg.worker_id, op.id);
        let now_ms = self.now_ms();
        let lease_ms = i64::try_from(self.cfg.lease.as_millis()).unwrap_or(120_000);
        if !self
            .store
            .try_locks(&op.plan.locks, &holder, &op.id, lease_ms, now_ms)
            .await?
        {
            self.store
                .requeue_operation(&op.id, now_ms + 15_000)
                .await?;
            let logger = OpLogger::new(self.store.clone(), &op.id).await?;
            logger
                .log(
                    "warn",
                    "verrous",
                    "une autre opération détient un verrou requis : nouvel essai dans 15 s",
                )
                .await;
            logger.flush().await;
            return Ok(self.store.get_operation(id).await?.map_or(op, |v| v.value));
        }

        // 3. Exécution ; les verrous sont rendus quel qu'en soit le résultat.
        let result = self
            .run_locked(&spec, op, version, &system, holder.clone())
            .await;
        if let Err(e) = self.store.release_locks(&holder).await {
            tracing::warn!(operation = %id, "verrous non rendus (ils expireront) : {e}");
        }
        result
    }

    async fn run_locked(
        &self,
        spec: &Spec,
        mut op: Operation,
        version: i64,
        system: &Principal,
        holder: String,
    ) -> Result<Operation> {
        let logger = Arc::new(OpLogger::new(self.store.clone(), &op.id).await?);
        let supervisor = self.supervise(op.id.clone(), holder, Arc::clone(&logger));
        let stop = supervisor.stop.clone();

        let started = self.now();
        op.started_at = Some(started);
        op.updated_at = started;
        let audit = self.audit(
            system,
            "operation.started",
            &op_resource(&op),
            "running",
            json!({"worker": self.cfg.worker_id}),
        );
        let version = self
            .store
            .update_operation(&op, version, vec![audit], None)
            .await?;
        self.notify(op_event(
            &op,
            "operation.started",
            format!(
                "{} démarrée : {}",
                op.kind().label(),
                op.request.action.subject()
            ),
        ))
        .await;
        logger.log("info", "début", &op.plan.summary).await;

        let mut progress = Progress {
            op: &op,
            logger: &logger,
            data: StepData::new(),
            launched: 0,
        };
        let ending = self.execute_plan(spec, &mut progress, &stop).await;
        let Some(mut ending) = ending else {
            logger
                .log(
                    "error",
                    "fin",
                    "bail perdu : exécution abandonnée sans retour arrière",
                )
                .await;
            logger.flush().await;
            return Err(CoreError::Conflict(format!(
                "opération {} : bail perdu, exécution abandonnée (vérifiez l'état réel)",
                op.id
            ))
            .into());
        };
        ending.started = Some(started);
        ending.data = progress.data;
        let level = if ending.status == OpStatus::Succeeded {
            "info"
        } else {
            "error"
        };
        logger.log(level, "fin", &ending.message).await;
        logger.flush().await;

        // Le bail reste renouvelé pendant la clôture : une base momentanément
        // injoignable ne doit pas faire perdre le résultat d'une opération.
        let mut attempt = 0;
        loop {
            attempt += 1;
            match self
                .finish(spec, op.clone(), version, system, ending.clone())
                .await
            {
                Err(Error::Db(e)) if attempt < FINISH_ATTEMPTS => {
                    tracing::warn!(operation = %op.id, "clôture impossible, nouvel essai : {e}");
                    tokio::time::sleep(FINISH_PAUSE).await;
                }
                // Un essai précédent a pu aboutir sans que la réponse arrive.
                Err(Error::Stale(e)) if attempt > 1 => {
                    return match self.store.get_operation(&op.id).await? {
                        Some(v) if v.value.status == ending.status => Ok(v.value),
                        _ => Err(Error::Stale(e)),
                    };
                }
                result => return result,
            }
        }
    }

    /// Exécution, vérification, compensation puis clôture. `None` si le bail
    /// est perdu : plus rien ne doit être modifié ni enregistré d'ici.
    async fn execute_plan(
        &self,
        spec: &Spec,
        progress: &mut Progress<'_>,
        stop: &StopSignal,
    ) -> Option<Ending> {
        let op = progress.op;
        let plan = &op.plan;
        let mut result = self
            .run_steps(progress, &plan.steps, "exécution", stop)
            .await;
        if result.is_ok() {
            result = self
                .run_steps(progress, &plan.verify, "vérification", stop)
                .await;
        }
        let mut too_late = false;
        if result.is_ok()
            && let Ok(Some(interruption)) = self.store.interruption(&op.id).await
        {
            // Demande arrivée pendant ou après la dernière étape.
            if plan.rollback.is_empty() {
                too_late = true;
            } else {
                result = Err(Halt::Stopped(StopReason::Interrupted(interruption)));
            }
        }

        let auto_rollback = spec
            .policy_for(op.environment())
            .map(|p| p.auto_rollback)
            .unwrap_or(true);
        let after = stop.lease_only();
        let mut ending = match result {
            Ok(()) if too_late => Ending::new(
                OpStatus::Succeeded,
                "Opération réussie (demande d'interruption arrivée après la dernière étape)",
            ),
            Ok(()) => Ending::new(OpStatus::Succeeded, "Opération réussie"),
            Err(Halt::Stopped(StopReason::LeaseLost)) => return None,
            Err(Halt::Stopped(StopReason::Interrupted(interruption))) => {
                let who = interruption.describe();
                let mut ending = if progress.launched == 0 {
                    Ending::new(
                        OpStatus::Cancelled,
                        format!("{who} avant sa première étape"),
                    )
                } else if plan.rollback.is_empty() {
                    Ending::new(
                        OpStatus::Failed,
                        format!(
                            "{who} : aucun retour arrière n'est prévu pour cette opération, \
                             vérifiez l'état réel"
                        ),
                    )
                } else {
                    // Demandé explicitement : joué même si la politique
                    // désactive le retour arrière automatique.
                    self.compensate(progress, &after, &who).await?
                };
                ending.interruption = Some(interruption);
                ending
            }
            Err(Halt::Failed(err)) if auto_rollback && !plan.rollback.is_empty() => {
                self.compensate(progress, &after, &format!("Échec ({err})"))
                    .await?
            }
            Err(Halt::Failed(err)) => Ending::new(OpStatus::Failed, format!("Échec : {err}")),
        };

        for step in &plan.finally {
            match self
                .run_steps(progress, std::slice::from_ref(step), "clôture", &after)
                .await
            {
                Ok(()) => {}
                Err(Halt::Failed(e)) => ending
                    .message
                    .push_str(&format!(" ; clôture incomplète : {e}")),
                Err(Halt::Stopped(_)) => return None,
            }
        }
        for file in &plan.cleanup {
            if socle_core::names::is_safe_relative_path(file) {
                let _ = tokio::fs::remove_file(self.cfg.repo_root.join(file)).await;
            }
        }
        Some(ending)
    }

    async fn compensate(
        &self,
        progress: &mut Progress<'_>,
        stop: &StopSignal,
        cause: &str,
    ) -> Option<Ending> {
        progress
            .logger
            .log(
                "warn",
                "retour arrière",
                &format!("{cause} : retour arrière"),
            )
            .await;
        let steps = &progress.op.plan.rollback;
        match self
            .run_steps(progress, steps, "retour arrière", stop)
            .await
        {
            Ok(()) => {
                let mut ending = Ending::new(
                    OpStatus::RolledBack,
                    format!("{cause} : état précédent rétabli"),
                );
                ending.rolled_back = true;
                Some(ending)
            }
            Err(Halt::Failed(e)) => Some(Ending::new(
                OpStatus::Failed,
                format!("{cause} ; le retour arrière a également échoué : {e}"),
            )),
            Err(Halt::Stopped(_)) => None,
        }
    }

    /// Clôture une opération : statut terminal, résultat, déploiement,
    /// incident éventuel, audit et notifications.
    async fn finish(
        &self,
        spec: &Spec,
        mut op: Operation,
        version: i64,
        actor: &Principal,
        ending: Ending,
    ) -> Result<Operation> {
        let Ending {
            status,
            message,
            rolled_back,
            interruption,
            mut data,
            started,
        } = ending;
        let now = self.now();
        let interrupted = interruption.is_some();
        if interrupted {
            op.interruption = interruption;
        }
        op.transition(status, now)?;
        if status == OpStatus::Succeeded {
            for (k, v) in &op.plan.outputs {
                data.insert(k.clone(), json!(v));
            }
        }
        if let Some(s) = started {
            data.insert("duration_secs".into(), json!((now - s).num_seconds()));
        }
        let mut outcome = Outcome {
            message,
            rolled_back,
            incident_id: None,
            data: data.into_iter().collect::<BTreeMap<_, _>>(),
        };
        let kind = op.kind();
        let deployment = (status == OpStatus::Succeeded
            && matches!(kind, OperationKind::Deploy | OperationKind::Rollback))
        .then(|| {
            Some(Deployment {
                environment: op.environment().to_string(),
                service: op.request.action.subject().to_string(),
                release_id: op.resolved.release_id.clone()?,
                version: String::new(),
                image_ref: op.resolved.image_ref.clone()?,
                operation_id: op.id.clone(),
                deployed_by: op.requested_by.clone(),
                deployed_at: now,
            })
        })
        .flatten();
        let deployment = match deployment {
            Some(mut d) => {
                if let Some(r) = self.store.get_release(&d.release_id).await? {
                    d.version = r.version;
                }
                Some(d)
            }
            None => None,
        };

        let production = spec
            .environment(op.environment())
            .map(|e| e.tier == Tier::Production)
            .unwrap_or(false);
        // Une interruption voulue dont le retour arrière a réussi n'est pas un
        // incident.
        let expected = interrupted && (rolled_back || status == OpStatus::Cancelled);
        if status != OpStatus::Succeeded
            && !expected
            && production
            && matches!(
                kind,
                OperationKind::Deploy
                    | OperationKind::Rollback
                    | OperationKind::Scale
                    | OperationKind::InfraApply
                    | OperationKind::Restore
                    | OperationKind::Patch
                    | OperationKind::Runbook
            )
        {
            let incident = self
                .open_system_incident(
                    NewIncident {
                        title: format!(
                            "{} en échec : {} en {}",
                            kind.label(),
                            op.request.action.subject(),
                            op.environment()
                        ),
                        severity: if rolled_back {
                            Severity::Sev3
                        } else {
                            Severity::Sev2
                        },
                        environment: Some(op.environment().to_string()),
                        services: op
                            .request
                            .action
                            .service()
                            .map(|s| vec![s.to_string()])
                            .unwrap_or_default(),
                        summary: outcome.message.clone(),
                    },
                    IncidentSource::Operation {
                        operation_id: op.id.clone(),
                    },
                    format!("op:{}", op.id),
                    Some(&op.id),
                )
                .await;
            match incident {
                Ok(i) => outcome.incident_id = Some(i.id),
                Err(e) => {
                    tracing::error!(operation = %op.id, "ouverture d'incident impossible : {e}")
                }
            }
        }
        let drift = kind == OperationKind::InfraPlan
            && status == OpStatus::Succeeded
            && op.requested_by.starts_with("system:")
            && outcome
                .data
                .get("tf_changes")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
                > 0;
        op.outcome = Some(outcome);
        let audit = self.audit(
            actor,
            "operation.finished",
            &op_resource(&op),
            status.as_str(),
            json!({
                "message": op.outcome.as_ref().map(|o| o.message.clone()),
                "rolled_back": rolled_back,
                "incident": op.outcome.as_ref().and_then(|o| o.incident_id.clone()),
                "duration_secs": op.outcome.as_ref().and_then(|o| o.data.get("duration_secs").cloned()),
            }),
        );
        self.store
            .update_operation(&op, version, vec![audit], deployment.as_ref())
            .await?;

        let (event, title) = match status {
            _ if interrupted => (
                "operation.interrupted",
                format!(
                    "{} interrompue : {}",
                    kind.label(),
                    op.request.action.subject()
                ),
            ),
            OpStatus::Succeeded => (
                "operation.succeeded",
                format!("{} réussie : {}", kind.label(), op.request.action.subject()),
            ),
            OpStatus::RolledBack => (
                "operation.rolled_back",
                format!(
                    "{} annulée par retour arrière : {}",
                    kind.label(),
                    op.request.action.subject()
                ),
            ),
            _ => (
                "operation.failed",
                format!(
                    "{} en échec : {}",
                    kind.label(),
                    op.request.action.subject()
                ),
            ),
        };
        let mut e = op_event(&op, event, title);
        if let Some(o) = &op.outcome {
            e.text = o.message.clone();
        }
        self.notify(e).await;
        if drift {
            let mut e = op_event(
                &op,
                "drift.detected",
                format!(
                    "Dérive détectée sur la stack {} en {}",
                    op.request.action.subject(),
                    op.environment()
                ),
            );
            e.severity = Some(Severity::Sev4);
            self.notify(e).await;
        }
        Ok(op)
    }

    /// Marque en échec les opérations dont le worker a disparu (bail expiré).
    pub async fn reap_expired(&self) -> Result<usize> {
        let spec = self.spec();
        let ids = self.store.expired_leases(self.now_ms()).await?;
        let system = Principal::system("reaper");
        let mut n = 0;
        for id in ids {
            let Some(Versioned { value: op, version }) = self.store.get_operation(&id).await?
            else {
                continue;
            };
            if op.status != OpStatus::Running {
                continue;
            }
            let ending = Ending::new(
                OpStatus::Failed,
                "Exécution interrompue (perte du worker) : vérifiez l'état réel avant de relancer",
            );
            match self.finish(&spec, op, version, &system, ending).await {
                Ok(_) => {
                    self.store.release_locks_for_operation(&id).await?;
                    n += 1;
                }
                Err(e) => tracing::warn!(operation = %id, "clôture d'un bail expiré : {e}"),
            }
        }
        Ok(n)
    }
}
