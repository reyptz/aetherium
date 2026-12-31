//! Entrées de stack saisies dans la console : chiffrées en base, jamais
//! renvoyées, transmises à Terraform par référence et déchiffrées par
//! l'exécuteur seulement.

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use common::{TestClock, principal};
use mongodb::bson::{Document, doc};
use socle::engine::{Engine, EngineConfig, InputState, StackInputsView};
use socle::executor::{StepContext, StepData, StepRunner};
use socle::model::OperationFilter;
use socle::store::Store;
use socle::vault::Cipher;
use socle_core::CoreError;
use socle_core::operation::{
    Action, EnvValue, GateStatus, OpStatus, OperationRequest, Step, StepAction,
};
use socle_core::spec::Spec;

/// Stack `core` (dev, prod) : deux variables, deux identifiants.
fn spec_with(extra_variable: bool) -> String {
    let node_count = if extra_variable {
        "      node_count: { description: \"Nombre de nœuds\" }\n"
    } else {
        ""
    };
    common::SPEC.replace(
        "environments:\n  dev:",
        &format!(
            "stacks:
  core:
    provider: aws-eu
    path: infra
    environments: [dev, prod]
    drift_check: 1h
    variables:
      subscription_id: {{ required: true, description: \"Abonnement cible\" }}
{node_count}    credentials:
      ARM_CLIENT_SECRET: {{ description: \"Secret du principal de service\" }}
      GOOGLE_CREDENTIALS: {{ multiline: true }}
environments:
  dev:"
        ),
    )
}

fn key(seed: u8) -> Arc<Cipher> {
    let bytes: Vec<u8> = (0..32u8)
        .map(|i| i.wrapping_mul(13).wrapping_add(seed))
        .collect();
    Arc::new(Cipher::new(&bytes).unwrap())
}

/// Exécuteur qui déchiffre les références comme le ferait le vrai, et
/// retient ce que chaque étape a reçu.
#[derive(Default)]
struct Capture {
    received: Mutex<Vec<(String, BTreeMap<String, String>)>>,
}

#[async_trait]
impl StepRunner for Capture {
    async fn run(&self, step: &Step, ctx: &StepContext<'_>) -> Result<StepData, String> {
        let mut data = StepData::new();
        match &step.action {
            StepAction::Exec(e) => {
                let mut env = BTreeMap::new();
                for (k, v) in &e.env {
                    let EnvValue::Secret { secret } = v else {
                        return Err(format!("{k} : valeur en clair dans le plan"));
                    };
                    let value = ctx.inputs.ok_or("pas de coffre")?.reveal(secret).await?;
                    env.insert(k.clone(), value);
                }
                self.received.lock().unwrap().push((step.name.clone(), env));
            }
            StepAction::TfPlanGuard { .. } => {
                data.insert("tf_plan_summary".into(), serde_json::json!("f".repeat(64)));
                data.insert("tf_changes".into(), serde_json::json!(1));
            }
            _ => {}
        }
        Ok(data)
    }
}

struct Bench {
    engine: Arc<Engine>,
    store: Store,
    runner: Arc<Capture>,
    _dir: tempfile::TempDir,
}

fn engine_on(
    store: &Store,
    spec: &str,
    secrets: Option<Arc<Cipher>>,
    runner: Arc<Capture>,
) -> Arc<Engine> {
    let mut cfg = EngineConfig::new(std::env::temp_dir());
    cfg.supervision = std::time::Duration::from_millis(50);
    cfg.secrets = secrets;
    let clock = TestClock::new();
    Arc::new(
        Engine::new(
            Spec::from_yaml(spec).unwrap(),
            None,
            store.clone(),
            runner,
            cfg,
        )
        .with_clock(Arc::new(move || clock.now())),
    )
}

async fn bench(secrets: Option<Arc<Cipher>>) -> Bench {
    let dir = tempfile::tempdir().unwrap();
    let store = common::test_store(dir.path()).await;
    let runner = Arc::new(Capture::default());
    Bench {
        engine: engine_on(&store, &spec_with(true), secrets, runner.clone()),
        store,
        runner,
        _dir: dir,
    }
}

fn admin() -> socle_core::rbac::Principal {
    principal("root@example.org", &["platform"])
}

fn plan(env: &str) -> OperationRequest {
    OperationRequest {
        environment: env.into(),
        action: Action::InfraPlan {
            stack: "core".into(),
        },
        reason: "essai".into(),
        change_ticket: Some("CHG-1".into()),
        emergency: false,
    }
}

fn state(view: &StackInputsView, name: &str) -> InputState {
    view.inputs.iter().find(|i| i.name == name).unwrap().state
}

/// Document brut tel qu'il est écrit dans MongoDB.
async fn raw_document(store: &Store, id: &str) -> Document {
    let url = std::env::var("AETHERIUM_TEST_MONGODB_URL")
        .ok()
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "mongodb://127.0.0.1:27017/?directConnection=true".into());
    mongodb::Client::with_uri_str(&url)
        .await
        .unwrap()
        .database(store.database_name())
        .collection::<Document>("socle_stack_inputs")
        .find_one(doc! { "_id": id })
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn values_are_encrypted_write_only_and_audited() {
    let b = bench(Some(key(1))).await;
    let e = &b.engine;
    let before = e.stack_inputs(&admin(), "core", "dev").await.unwrap();
    assert!(before.vault.configured);
    assert_eq!(before.vault.kid.as_deref(), Some(key(1).kid()));
    assert_eq!(state(&before, "subscription_id"), InputState::Missing);

    let secret = "0f1e2d3c-aaaa-4bbb-8ccc-0123456789ab";
    let first = e
        .set_stack_input(&admin(), "core", "dev", "subscription_id", secret)
        .await
        .unwrap();
    assert_eq!(first.state, InputState::Stored);
    assert_eq!(first.version, Some(1));
    assert_eq!(first.env, "TF_VAR_subscription_id");
    assert_eq!(first.updated_by.as_deref(), Some("root@example.org"));
    let second = e
        .set_stack_input(&admin(), "core", "dev", "subscription_id", "autre-valeur")
        .await
        .unwrap();
    assert_eq!(second.version, Some(2));

    // Rien en clair : ni dans la vue, ni en base, ni dans l'audit.
    let view = e.stack_inputs(&admin(), "core", "dev").await.unwrap();
    assert_eq!(state(&view, "subscription_id"), InputState::Stored);
    assert_eq!(state(&view, "ARM_CLIENT_SECRET"), InputState::Missing);
    let shown = serde_json::to_string(&view).unwrap();
    assert!(
        !shown.contains("autre-valeur") && !shown.contains(secret),
        "{shown}"
    );

    let raw = raw_document(&b.store, "core/dev/subscription_id").await;
    let stored = raw.to_string();
    assert!(!stored.contains("autre-valeur"), "{stored}");
    assert!(!stored.contains(&hex::encode("autre-valeur")), "{stored}");
    assert_eq!(
        raw.get_document("sealed")
            .unwrap()
            .get_str("scheme")
            .unwrap(),
        socle::vault::SCHEME
    );

    let audit = b.store.audit_latest(20).await.unwrap();
    let set: Vec<_> = audit
        .iter()
        .filter(|a| a.action == "stack_input.set")
        .collect();
    assert_eq!(set.len(), 2);
    assert_eq!(set[0].resource, "stack/core/dev/subscription_id");
    let journal = serde_json::to_string(&audit).unwrap();
    assert!(!journal.contains("autre-valeur") && !journal.contains(secret));
    assert!(e.verify_audit(&admin()).await.unwrap().valid);
}

#[tokio::test]
async fn plans_reference_values_and_only_the_executor_decrypts_them() {
    let b = bench(Some(key(1))).await;
    let e = &b.engine;
    e.set_stack_input(&admin(), "core", "dev", "subscription_id", "abonnement-42")
        .await
        .unwrap();
    e.set_stack_input(
        &admin(),
        "core",
        "dev",
        "ARM_CLIENT_SECRET",
        "secret-du-principal",
    )
    .await
    .unwrap();
    let json_key = "{\n  \"type\": \"service_account\",\n  \"private_key\": \"x\"\n}";
    e.set_stack_input(&admin(), "core", "dev", "GOOGLE_CREDENTIALS", json_key)
        .await
        .unwrap();

    let op = e.submit(&admin(), plan("dev")).await.unwrap();
    assert_eq!(op.status, OpStatus::Queued, "{:#?}", op.gates);
    assert!(
        op.gates
            .iter()
            .any(|g| g.gate == "variables" && g.status == GateStatus::Passed)
    );
    // Le plan enregistré (et haché) ne porte que des références.
    let recorded = serde_json::to_string(&op.plan).unwrap();
    for value in ["abonnement-42", "secret-du-principal", "service_account"] {
        assert!(!recorded.contains(value), "{recorded}");
    }
    assert!(recorded.contains("socle:core/dev/ARM_CLIENT_SECRET"));

    let done = e.run_next().await.unwrap().unwrap();
    let done = e.get_operation(&admin(), &done.id).await.unwrap();
    assert_eq!(done.status, OpStatus::Succeeded, "{:?}", done.outcome);
    let received = b.runner.received.lock().unwrap().clone();
    let env_of = |step: &str| {
        received
            .iter()
            .find(|(name, _)| name == step)
            .map(|(_, env)| env.clone())
            .unwrap()
    };
    let init = env_of("Initialisation");
    assert_eq!(
        init.get("ARM_CLIENT_SECRET").map(String::as_str),
        Some("secret-du-principal")
    );
    assert_eq!(
        init.get("GOOGLE_CREDENTIALS").map(String::as_str),
        Some(json_key)
    );
    assert!(
        !init.contains_key("TF_VAR_subscription_id"),
        "variables : au plan seulement"
    );
    let planned = env_of("Plan");
    assert_eq!(
        planned.get("TF_VAR_subscription_id").map(String::as_str),
        Some("abonnement-42")
    );
    assert_eq!(planned.len(), 3);

    // Une valeur supprimée après la planification n'est pas devinée.
    let again = e.submit(&admin(), plan("dev")).await.unwrap();
    e.delete_stack_input(&admin(), "core", "dev", "ARM_CLIENT_SECRET")
        .await
        .unwrap();
    let failed = e.run_next().await.unwrap().unwrap();
    assert_eq!(failed.id, again.id);
    let failed = e.get_operation(&admin(), &failed.id).await.unwrap();
    assert_eq!(failed.status, OpStatus::Failed);
    let why = failed.outcome.unwrap().message;
    assert!(why.contains("supprimée depuis la planification"), "{why}");
}

#[tokio::test]
async fn a_missing_required_value_blocks_the_plan_once_per_cadence() {
    let b = bench(Some(key(1))).await;
    let e = &b.engine;
    let op = e.submit(&admin(), plan("dev")).await.unwrap();
    assert_eq!(op.status, OpStatus::Rejected);
    let gate = op.gates.iter().find(|g| g.gate == "variables").unwrap();
    assert_eq!(gate.status, GateStatus::Failed);
    assert!(
        gate.message.contains("subscription_id (à renseigner)"),
        "{}",
        gate.message
    );
    // Les identifiants non requis peuvent venir de l'environnement du serveur.
    assert!(
        !gate.message.contains("ARM_CLIENT_SECRET"),
        "{}",
        gate.message
    );

    // Détection de dérive : un refus attend l'échéance suivante.
    let prod = || OperationFilter {
        environment: Some("prod".into()),
        kind: Some("infra_plan".into()),
        subject: Some("core".into()),
        ..OperationFilter::default()
    };
    e.scheduler_tick().await.unwrap();
    e.scheduler_tick().await.unwrap();
    let drift = e.list_operations(&admin(), &prod()).await.unwrap();
    assert_eq!(drift.len(), 1, "{drift:#?}");
    assert_eq!(drift[0].status, OpStatus::Rejected);
}

#[tokio::test]
async fn values_follow_the_server_key() {
    let b = bench(Some(key(1))).await;
    b.engine
        .set_stack_input(&admin(), "core", "dev", "subscription_id", "abonnement-42")
        .await
        .unwrap();

    // Autre clé : la valeur est signalée, jamais déchiffrée au hasard.
    let rotated = engine_on(&b.store, &spec_with(true), Some(key(2)), b.runner.clone());
    let view = rotated.stack_inputs(&admin(), "core", "dev").await.unwrap();
    assert_eq!(state(&view, "subscription_id"), InputState::Unreadable);
    let op = rotated.submit(&admin(), plan("dev")).await.unwrap();
    assert_eq!(op.status, OpStatus::Rejected);
    assert!(
        op.gates
            .iter()
            .any(|g| g.gate == "variables" && g.message.contains("chiffrée avec une autre clé"))
    );

    // Sans clé : rien ne s'enregistre, rien ne se déchiffre.
    let keyless = engine_on(&b.store, &spec_with(true), None, b.runner.clone());
    let view = keyless.stack_inputs(&admin(), "core", "dev").await.unwrap();
    assert!(!view.vault.configured);
    assert_eq!(state(&view, "subscription_id"), InputState::Unreadable);
    let refused = keyless
        .set_stack_input(&admin(), "core", "dev", "ARM_CLIENT_SECRET", "secret")
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, socle::Error::Core(CoreError::Conflict(m)) if m.contains("rien n'est enregistré en clair")),
        "{refused}"
    );
    let op = keyless.submit(&admin(), plan("dev")).await.unwrap();
    assert!(
        op.gates
            .iter()
            .any(|g| g.gate == "variables" && g.message.contains("aucune clé de chiffrement"))
    );

    // Ressaisie avec la nouvelle clé : la stack redevient utilisable.
    rotated
        .set_stack_input(&admin(), "core", "dev", "subscription_id", "abonnement-42")
        .await
        .unwrap();
    let op = rotated.submit(&admin(), plan("dev")).await.unwrap();
    assert_eq!(op.status, OpStatus::Queued, "{:#?}", op.gates);
}

fn forbidden<T>(r: socle::Result<T>) -> bool {
    matches!(r, Err(socle::Error::Core(CoreError::Forbidden(_))))
}

fn invalid<T>(r: socle::Result<T>) -> bool {
    matches!(r, Err(socle::Error::Core(CoreError::InvalidRequest(_))))
}

#[tokio::test]
async fn only_administrators_enter_values_and_values_are_checked() {
    let b = bench(Some(key(1))).await;
    let e = &b.engine;

    let viewer = principal("auditor@example.org", &["audit"]);
    assert!(e.stack_inputs(&viewer, "core", "prod").await.is_ok());
    for who in [
        viewer,
        principal("dev@example.org", &["erp"]),
        principal("sre@example.org", &["sre"]),
    ] {
        let r = e
            .set_stack_input(&who, "core", "dev", "subscription_id", "x-1")
            .await;
        assert!(forbidden(r), "{}", who.id);
        let r = e
            .delete_stack_input(&who, "core", "dev", "subscription_id")
            .await;
        assert!(forbidden(r), "{}", who.id);
    }
    assert!(forbidden(
        e.stack_inputs(&principal("x@example.org", &[]), "core", "dev")
            .await
    ));

    for bad in [
        String::new(),
        "ligne\nseconde".into(),
        "a\0b".into(),
        "x".repeat(33 * 1024),
    ] {
        let r = e
            .set_stack_input(&admin(), "core", "dev", "subscription_id", &bad)
            .await;
        assert!(invalid(r), "{} octets", bad.len());
    }
    // Plusieurs lignes : seulement pour une entrée déclarée `multiline`.
    e.set_stack_input(&admin(), "core", "dev", "GOOGLE_CREDENTIALS", "{\n}")
        .await
        .unwrap();
    assert!(matches!(
        e.set_stack_input(&admin(), "core", "dev", "inconnue", "x")
            .await,
        Err(socle::Error::Core(CoreError::NotFound(_)))
    ));
    // Environnement hors de la stack.
    assert!(invalid(
        e.set_stack_input(&admin(), "core", "staging", "subscription_id", "x")
            .await
    ));
}

#[tokio::test]
async fn deleting_a_value_returns_to_the_server_environment() {
    let b = bench(Some(key(1))).await;
    let e = &b.engine;
    e.set_stack_input(&admin(), "core", "dev", "node_count", "3")
        .await
        .unwrap();
    e.set_stack_input(&admin(), "core", "dev", "ARM_CLIENT_SECRET", "secret")
        .await
        .unwrap();
    e.delete_stack_input(&admin(), "core", "dev", "ARM_CLIENT_SECRET")
        .await
        .unwrap();
    let view = e.stack_inputs(&admin(), "core", "dev").await.unwrap();
    assert_eq!(state(&view, "ARM_CLIENT_SECRET"), InputState::Missing);
    assert!(matches!(
        e.delete_stack_input(&admin(), "core", "dev", "ARM_CLIENT_SECRET")
            .await,
        Err(socle::Error::Core(CoreError::NotFound(_)))
    ));
    let audit = b.store.audit_latest(10).await.unwrap();
    assert!(audit.iter().any(|a| a.action == "stack_input.deleted"));

    // Entrée retirée de la spécification : signalée, jamais transmise, supprimable.
    let trimmed = engine_on(&b.store, &spec_with(false), Some(key(1)), b.runner.clone());
    let view = trimmed.stack_inputs(&admin(), "core", "dev").await.unwrap();
    assert!(view.inputs.iter().all(|i| i.name != "node_count"));
    assert_eq!(view.orphans.len(), 1);
    assert_eq!(view.orphans[0].name, "node_count");
    trimmed
        .delete_stack_input(&admin(), "core", "dev", "node_count")
        .await
        .unwrap();
    let view = trimmed.stack_inputs(&admin(), "core", "dev").await.unwrap();
    assert!(view.orphans.is_empty());
}
