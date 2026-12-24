//! Fiabilité du moteur : interruption, perte de bail, expiration des
//! demandes, réessai des notifications, cadence des exercices.

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::http::StatusCode;
use axum::routing::post;
use common::{Harness, SPEC, good_release, harness, harness_with, principal};
use socle::model::OperationFilter;
use socle_core::audit::AuditDraft;
use socle_core::incident::AlertmanagerPayload;
use socle_core::operation::{
    Action, ApprovalDecision, OpStatus, Operation, OperationKind, OperationRequest,
};
use socle_core::rbac::Principal;

fn request(env: &str, action: Action) -> OperationRequest {
    OperationRequest {
        environment: env.into(),
        action,
        reason: "essai de fiabilité".into(),
        change_ticket: Some("CHG-1".into()),
        emergency: false,
    }
}

fn deploy(env: &str, version: &str) -> OperationRequest {
    request(
        env,
        Action::Deploy {
            service: "erp-app".into(),
            release: version.into(),
        },
    )
}

fn backup() -> OperationRequest {
    request(
        "prod",
        Action::Backup {
            policy: "erp-files".into(),
        },
    )
}

fn admin() -> Principal {
    principal("root@example.org", &["platform"])
}

/// 1.0.0 en place en dev, 1.1.0 enregistrée : le prochain déploiement a un
/// retour arrière.
async fn with_previous_release(h: &Harness) {
    let e = &h.engine;
    for (v, fill) in [("1.0.0", 'a'), ("1.1.0", 'b')] {
        e.register_release(&admin(), good_release(v, fill))
            .await
            .unwrap();
    }
    e.submit(&admin(), deploy("dev", "1.0.0")).await.unwrap();
    let done = e.run_next().await.unwrap().unwrap();
    assert_eq!(done.status, OpStatus::Succeeded);
    h.runner.executed.lock().unwrap().clear();
}

/// Lance l'opération suivante et attend qu'elle soit bloquée sur `step`.
async fn start_hanging(
    h: &Harness,
    step: &str,
) -> tokio::task::JoinHandle<socle::Result<Option<Operation>>> {
    *h.runner.hang_on.lock().unwrap() = Some(step.into());
    let engine = Arc::clone(&h.engine);
    let task = tokio::spawn(async move { engine.run_next().await });
    h.runner.wait_for(step).await;
    *h.runner.hang_on.lock().unwrap() = None;
    task
}

#[tokio::test]
async fn interruption_stops_the_step_and_rolls_back() {
    let h = harness().await;
    with_previous_release(&h).await;
    let e = &h.engine;
    let op = e.submit(&admin(), deploy("dev", "1.1.0")).await.unwrap();
    let first = op.plan.steps[0].name.clone();
    let task = start_hanging(&h, &first).await;

    let stranger = principal("eve@example.org", &["erp"]);
    assert!(
        e.cancel(&stranger, &op.id, "").await.is_err(),
        "réservé au demandeur et aux administrateurs"
    );
    let asked = e
        .cancel(&admin(), &op.id, "mauvaise version")
        .await
        .unwrap();
    assert_eq!(asked.status, OpStatus::Running);
    assert_eq!(asked.interruption.unwrap().by, "root@example.org");
    // Répéter la demande est sans effet.
    e.cancel(&admin(), &op.id, "encore").await.unwrap();

    let done = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("arrêt attendu en quelques instants")
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(done.status, OpStatus::RolledBack);
    let outcome = done.outcome.unwrap();
    assert!(outcome.rolled_back);
    assert_eq!(
        outcome.message,
        "Interrompue par root@example.org (mauvaise version) : état précédent rétabli"
    );
    assert!(h.runner.ran(&op.plan.rollback[0].name));
    let stored = e.get_operation(&admin(), &op.id).await.unwrap();
    assert_eq!(stored.interruption.unwrap().reason, "mauvaise version");
    assert!(
        e.list_incidents(&admin(), true, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        e.store().list_locks().await.unwrap().is_empty(),
        "verrous rendus"
    );
    let audit = e.store().audit_latest(20).await.unwrap();
    assert_eq!(
        audit
            .iter()
            .filter(|a| a.action == "operation.interrupt_requested")
            .count(),
        1
    );
}

#[tokio::test]
async fn interruption_without_rollback_is_reported_as_such() {
    let h = harness().await;
    let e = &h.engine;
    let op = e.submit(&admin(), backup()).await.unwrap();
    let step = op.plan.steps[0].name.clone();
    let task = start_hanging(&h, &step).await;
    e.cancel(&admin(), &op.id, "").await.unwrap();
    let done = task.await.unwrap().unwrap().unwrap();
    assert_eq!(done.status, OpStatus::Failed);
    let message = done.outcome.unwrap().message;
    assert!(message.contains("aucun retour arrière"), "{message}");
}

#[tokio::test]
async fn interruption_seen_before_the_first_step_changes_nothing() {
    let h = harness().await;
    with_previous_release(&h).await;
    let e = &h.engine;
    let op = e.submit(&admin(), deploy("dev", "1.1.0")).await.unwrap();
    // Réservée par un exécutant, demande enregistrée, puis remise en file.
    let now = h.clock.now().timestamp_millis();
    e.store()
        .claim_operation("w", now + 60_000, now, Some(&op.id))
        .await
        .unwrap()
        .unwrap();
    e.cancel(&admin(), &op.id, "trop tôt").await.unwrap();
    e.store().requeue_operation(&op.id, 0).await.unwrap();

    let done = e.run_next().await.unwrap().unwrap();
    assert_eq!(done.status, OpStatus::Cancelled);
    assert!(h.runner.executed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn losing_the_lease_stops_everything_without_rollback() {
    let h = harness_with(SPEC, |cfg| cfg.lease = Duration::from_millis(600)).await;
    with_previous_release(&h).await;
    let e = &h.engine;
    let op = e.submit(&admin(), deploy("dev", "1.1.0")).await.unwrap();
    let step = op.plan.steps[0].name.clone();
    let task = start_hanging(&h, &step).await;

    // Une autre instance constate l'expiration et conclut à notre place.
    h.clock.advance(3_600);
    while e.reap_expired().await.unwrap() == 0 {
        h.clock.advance(3_600);
    }
    let result = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("arrêt attendu")
        .unwrap();
    let error = result.unwrap_err().to_string();
    assert!(error.contains("bail perdu"), "{error}");
    assert!(
        !h.runner.ran(&op.plan.rollback[0].name),
        "l'opération ne nous appartient plus"
    );
    let stored = e.get_operation(&admin(), &op.id).await.unwrap();
    assert_eq!(stored.status, OpStatus::Failed);
    assert!(
        stored.outcome.unwrap().message.contains("perte du worker"),
        "le résultat de l'autre instance est conservé"
    );
}

#[tokio::test]
async fn logs_are_published_while_a_step_is_running() {
    let h = harness().await;
    let e = &h.engine;
    let op = e.submit(&admin(), backup()).await.unwrap();
    let step = op.plan.steps[0].name.clone();
    let task = start_hanging(&h, &step).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let logs = e.operation_logs(&admin(), &op.id, 0, 100).await.unwrap();
    assert!(
        logs.iter().any(|l| l.message.contains("simulé")),
        "moins de 25 lignes, mais visibles sans attendre la fin : {logs:?}"
    );
    e.cancel(&admin(), &op.id, "").await.unwrap();
    task.await.unwrap().unwrap();
    let logs = e.operation_logs(&admin(), &op.id, 0, 100).await.unwrap();
    let seqs: Vec<i64> = logs.iter().map(|l| l.seq).collect();
    let expected: Vec<i64> = (1..=i64::try_from(logs.len()).unwrap()).collect();
    assert_eq!(seqs, expected);
}

#[tokio::test]
async fn closing_steps_run_even_after_a_failure() {
    let spec = format!("{SPEC}observability:\n  alertmanager_url: http://alertmanager:9093\n");
    let h = harness_with(&spec, |_| {}).await;
    let e = &h.engine;
    let patch = request(
        "dev",
        Action::Patch {
            target: "rhel-prod".into(),
        },
    );
    e.submit(&admin(), patch).await.unwrap();
    *h.runner.fail_on.lock().unwrap() = Some("Correctifs".into());
    let done = e.run_next().await.unwrap().unwrap();
    assert_eq!(done.status, OpStatus::Failed);
    assert!(h.runner.ran("Levée du silence"));
}

#[tokio::test]
async fn forgotten_approvals_expire() {
    let spec = SPEC.replace(
        "    approvals: 1\n",
        "    approvals: 1\n    approval_timeout: 4h\n",
    );
    let h = harness_with(&spec, |_| {}).await;
    let e = &h.engine;
    let sre = principal("sre@example.org", &["sre"]);
    e.register_release(&admin(), good_release("1.0.0", 'a'))
        .await
        .unwrap();
    e.submit(&admin(), deploy("dev", "1.0.0")).await.unwrap();
    e.run_next().await.unwrap().unwrap();
    let op = e.submit(&admin(), deploy("prod", "1.0.0")).await.unwrap();
    assert_eq!(op.status, OpStatus::AwaitingApproval);
    assert_eq!(
        op.approval_expires_at.unwrap(),
        op.created_at + chrono::TimeDelta::hours(4)
    );

    h.clock.advance(4 * 3_600 - 1);
    assert_eq!(e.expire_approvals().await.unwrap(), 0);
    h.clock.advance(1);
    // Même avant le passage de l'ordonnanceur, une demande échue est refusée.
    let late = e
        .decide(&sre, &op.id, ApprovalDecision::Approved, "")
        .await
        .unwrap_err()
        .to_string();
    assert!(late.contains("expiré"), "{late}");
    assert_eq!(e.expire_approvals().await.unwrap(), 1);
    let op = e.get_operation(&admin(), &op.id).await.unwrap();
    assert_eq!(op.status, OpStatus::Cancelled);
    assert!(op.outcome.unwrap().message.starts_with("Expirée"));
    assert_eq!(e.expire_approvals().await.unwrap(), 0);
    // Une demande qui n'a rien changé n'est pas un changement non conforme.
    let report = e.compliance_report(&admin(), 30).await.unwrap();
    let markdown = report.to_markdown();
    assert!(markdown.contains("0/0 changements de production"));
}

#[tokio::test]
async fn failed_notifications_are_retried_in_order() {
    let received = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let app = axum::Router::new().route(
        "/hook",
        post({
            let (received, calls) = (Arc::clone(&received), Arc::clone(&calls));
            move |axum::Json(body): axum::Json<serde_json::Value>| async move {
                if calls.fetch_add(1, Ordering::SeqCst) < 2 {
                    return StatusCode::BAD_GATEWAY;
                }
                received.lock().unwrap().push(body);
                StatusCode::OK
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("hook");
    std::fs::write(&secret, url).unwrap();
    let spec = format!(
        "{SPEC}notifications:\n  channels:\n    ops: {{ kind: webhook, url: 'file:{}' }}\n  routes:\n    - {{ events: [\"operation.queued\", \"operation.cancelled\"], channels: [ops] }}\n",
        secret.display()
    );
    let h = harness_with(&spec, |_| {}).await;
    let e = &h.engine;
    let op = e.submit(&admin(), backup()).await.unwrap();

    assert_eq!(
        e.deliver_notifications().await.unwrap(),
        0,
        "messagerie en panne"
    );
    assert_eq!(e.store().count_notifications().await.unwrap(), (1, 0));
    assert_eq!(
        e.deliver_notifications().await.unwrap(),
        0,
        "pas de nouvel essai immédiat"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    h.clock.advance(31);
    e.deliver_notifications().await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    h.clock.advance(31);
    e.deliver_notifications().await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2, "l'attente double");
    h.clock.advance(31);
    assert_eq!(e.deliver_notifications().await.unwrap(), 1);
    assert_eq!(e.store().count_notifications().await.unwrap(), (0, 0));
    {
        let received = received.lock().unwrap();
        assert_eq!(received[0]["event"], "operation.queued");
        assert_eq!(received[0]["data"]["operation"], op.id.as_str());
        assert!(received[0]["id"].is_string());
    }

    // Abandon après 24 h, sans disparaître des métriques.
    calls.store(0, Ordering::SeqCst);
    e.cancel(&admin(), &op.id, "").await.unwrap();
    h.clock.advance(25 * 3_600);
    e.deliver_notifications().await.unwrap();
    assert_eq!(e.store().count_notifications().await.unwrap(), (0, 1));
}

#[tokio::test]
async fn simultaneous_alerts_open_a_single_incident() {
    let h = harness().await;
    let payload: AlertmanagerPayload = serde_json::from_value(serde_json::json!({
        "status": "firing",
        "alerts": [{"status": "firing", "fingerprint": "f00d",
                    "labels": {"alertname": "Panne", "severity": "critical", "env": "prod"},
                    "annotations": {}}]
    }))
    .unwrap();
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let (engine, payload) = (Arc::clone(&h.engine), payload.clone());
            tokio::spawn(async move {
                let sre = principal("sre@example.org", &["sre"]);
                engine.ingest_alerts(&sre, &payload).await.unwrap()
            })
        })
        .collect();
    let mut ids = std::collections::BTreeSet::new();
    for t in tasks {
        ids.extend(t.await.unwrap());
    }
    assert_eq!(ids.len(), 1, "{ids:?}");
    let open = h.engine.list_incidents(&admin(), true, 50).await.unwrap();
    assert_eq!(open.len(), 1);
}

#[tokio::test]
async fn frequent_backups_do_not_hide_the_last_drill() {
    let h = harness().await;
    let e = &h.engine;
    e.submit(&admin(), backup()).await.unwrap();
    let backup = e.run_next().await.unwrap().unwrap();
    e.scheduler_tick().await.unwrap();
    let drill = e.run_next().await.unwrap().unwrap();
    assert_eq!(drill.kind(), OperationKind::RestoreDrill);

    // Cinq jours et demi de sauvegardes toutes les 15 minutes.
    for i in 1..=520_i32 {
        let mut op = backup.clone();
        let at = backup.created_at + chrono::TimeDelta::minutes(15) * i;
        op.id = format!("{}-{i:04}", backup.id);
        (op.created_at, op.started_at, op.finished_at) = (at, Some(at), Some(at));
        let audit = AuditDraft::new("test", "test", "test", "ok", serde_json::Value::Null);
        e.store().insert_operation(&op, audit).await.unwrap();
    }
    h.clock.advance(520 * 15 * 60);
    let status = &e.backup_statuses(&admin()).await.unwrap()[0];
    assert!(status.compliant, "{status:?}");
    e.scheduler_tick().await.unwrap();
    let drills = e
        .list_operations(
            &admin(),
            &OperationFilter {
                kind: Some("restore_drill".into()),
                ..OperationFilter::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(drills.len(), 1, "exercice hebdomadaire relancé trop tôt");
}
