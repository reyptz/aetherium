//! Exécuteur réel : dépôt Git local, petits serveurs HTTP, processus.

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use axum::Json;
use axum::response::Redirect;
use axum::routing::get;
use serde_json::json;
use socle::executor::{
    InputSource, OpLogger, ProcessRunner, StepContext, StepData, StepRunner, StopReason, StopSignal,
};
use socle::store::Store;
use socle_core::operation::{EnvValue, FileEdit, Step, StepAction};

struct Bench {
    runner: ProcessRunner,
    logger: OpLogger,
    /// Journal relu par les tests de processus (unix).
    #[cfg_attr(not(unix), allow(dead_code))]
    store: Store,
    stop: StopSignal,
    request: tokio::sync::watch::Sender<Option<StopReason>>,
    dir: tempfile::TempDir,
}

async fn bench(programs: &[&str]) -> Bench {
    let dir = tempfile::tempdir().unwrap();
    let store = common::test_store(dir.path()).await;
    let (request, stop) = StopSignal::channel();
    Bench {
        runner: ProcessRunner::new(
            dir.path().join("work"),
            Some(programs.iter().map(|p| (*p).to_string()).collect()),
            Vec::new(),
        ),
        logger: OpLogger::new(store.clone(), "op").await.unwrap(),
        store,
        stop,
        request,
        dir,
    }
}

impl Bench {
    async fn run(&self, action: StepAction) -> Result<StepData, String> {
        self.run_with(action, None).await
    }

    async fn run_with(
        &self,
        action: StepAction,
        inputs: Option<&dyn InputSource>,
    ) -> Result<StepData, String> {
        let step = Step {
            name: "essai".into(),
            action,
        };
        let data = StepData::new();
        let ctx = StepContext {
            operation_id: "op",
            label: "essai",
            logger: &self.logger,
            data: &data,
            stop: &self.stop,
            inputs,
        };
        self.runner.run(&step, &ctx).await
    }
}

// ---------------------------------------------------------------------------
// GitOps
// ---------------------------------------------------------------------------

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(["-c", "user.name=Dev", "-c", "user.email=dev@example.org"])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} : {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// `origin.git` (nu) et sa copie `work`, avec un overlay.
async fn repo() -> Bench {
    let b = bench(&["git"]).await;
    let root = b.dir.path();
    git(
        root,
        &[
            "init",
            "--quiet",
            "--bare",
            "--initial-branch=main",
            "origin.git",
        ],
    );
    git(root, &["clone", "--quiet", "origin.git", "work"]);
    let work = root.join("work");
    git(&work, &["checkout", "--quiet", "-B", "main"]);
    std::fs::create_dir(work.join("app")).unwrap();
    std::fs::write(
        work.join("app/kustomization.yaml"),
        "resources: []\npatches:\n  - path: replicas.yaml\n",
    )
    .unwrap();
    std::fs::write(work.join("app/replicas.yaml"), "a: 1\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "--quiet", "-m", "base"]);
    git(&work, &["push", "--quiet", "origin", "main"]);
    b
}

fn write(content: &str) -> StepAction {
    StepAction::GitopsUpdate {
        repo: ".".into(),
        branch: "main".into(),
        edits: vec![FileEdit::Write {
            file: "app/replicas.yaml".into(),
            content: content.into(),
        }],
        message: "socle : essai".into(),
        push: true,
    }
}

#[tokio::test]
async fn gitops_pushes_its_own_change() {
    let b = repo().await;
    let data = b.run(write("a: 2\n")).await.unwrap();
    let origin = b.dir.path().join("origin.git");
    assert_eq!(data["gitops_commit"], git(&origin, &["rev-parse", "main"]));
    let again = b.run(write("a: 2\n")).await.unwrap();
    assert_eq!(again["gitops_changed"], false);
}

#[tokio::test]
async fn gitops_never_publishes_someone_elses_commits() {
    let b = repo().await;
    let work = b.dir.path().join("work");
    let origin = b.dir.path().join("origin.git");
    let before = git(&origin, &["rev-parse", "main"]);
    std::fs::write(work.join("brouillon.txt"), "pas prêt").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "--quiet", "-m", "travail en cours"]);
    let local = git(&work, &["rev-parse", "HEAD"]);

    let error = b.run(write("a: 2\n")).await.unwrap_err();
    assert!(error.contains("commit(s) local(aux)"), "{error}");
    assert_eq!(git(&origin, &["rev-parse", "main"]), before);
    assert_eq!(git(&work, &["rev-parse", "HEAD"]), local, "travail intact");
}

#[tokio::test]
async fn gitops_failed_push_leaves_no_commit_behind() {
    let b = repo().await;
    let work = b.dir.path().join("work");
    let base = git(&work, &["rev-parse", "HEAD"]);
    git(&work, &["config", "remote.origin.pushurl", "./absent.git"]);
    let error = b.run(write("a: 2\n")).await.unwrap_err();
    assert!(error.contains("commit local retiré"), "{error}");
    assert_eq!(git(&work, &["rev-parse", "HEAD"]), base);
    assert_eq!(git(&work, &["status", "--porcelain"]), "");

    git(&work, &["config", "--unset", "remote.origin.pushurl"]);
    b.run(write("a: 3\n")).await.unwrap();
}

#[tokio::test]
async fn gitops_recovers_from_its_own_leftover_and_follows_origin() {
    let b = repo().await;
    let work = b.dir.path().join("work");
    std::fs::write(work.join("app/replicas.yaml"), "a: 9\n").unwrap();
    git(
        &work,
        &[
            "-c",
            "user.email=socle@socle.invalid",
            "commit",
            "--quiet",
            "-am",
            "reste",
        ],
    );
    // Un collègue pousse entre-temps.
    let other = b.dir.path().join("collegue");
    git(
        b.dir.path(),
        &["clone", "--quiet", "origin.git", "collegue"],
    );
    std::fs::write(other.join("autre.txt"), "x").unwrap();
    git(&other, &["add", "."]);
    git(&other, &["commit", "--quiet", "-m", "autre"]);
    git(&other, &["push", "--quiet", "origin", "main"]);

    b.run(write("a: 2\n")).await.unwrap();
    let origin = b.dir.path().join("origin.git");
    let log = git(&origin, &["log", "--format=%s", "main"]);
    assert_eq!(log, "socle : essai\nautre\nbase");
}

// ---------------------------------------------------------------------------
// Sondes et mesures
// ---------------------------------------------------------------------------

async fn serve(app: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

#[tokio::test]
async fn a_redirect_is_not_a_healthy_answer() {
    let url = serve(
        axum::Router::new()
            .route("/health", get(|| async { Redirect::temporary("/login") }))
            .route("/login", get(|| async { "connectez-vous" })),
    )
    .await;
    let b = bench(&[]).await;
    let check = |expect_status| StepAction::HttpCheck {
        url: format!("{url}/health"),
        expect_status,
        retries: 1,
        interval_secs: 0,
        timeout_secs: 5,
    };
    assert!(b.run(check(200)).await.is_err());
    assert!(b.run(check(307)).await.is_ok());
}

#[tokio::test]
async fn a_silent_prometheus_query_proves_nothing() {
    let answer = |result: serde_json::Value| {
        get(move || async move {
            Json(json!({"status": "success", "data": {"resultType": "vector", "result": result}}))
        })
    };
    let url = serve(
        axum::Router::new()
            .route("/vide/api/v1/query", answer(json!([])))
            .route(
                "/nan/api/v1/query",
                answer(json!([{"metric": {}, "value": [0, "NaN"]}])),
            )
            .route(
                "/ok/api/v1/query",
                answer(json!([{"metric": {}, "value": [0, "0.002"]}])),
            ),
    )
    .await;
    let b = bench(&[]).await;
    let check = |base: &str| StepAction::PromCheck {
        prometheus_url: format!("{url}/{base}"),
        query: "x".into(),
        max: 0.01,
        samples: 2,
        interval_secs: 0,
    };
    for base in ["vide", "nan"] {
        let error = b.run(check(base)).await.unwrap_err();
        assert!(error.contains("n'a rien vérifié"), "{error}");
    }
    assert_eq!(b.run(check("ok")).await.unwrap()["prom_last"], 0.002);
}

#[tokio::test]
async fn a_wait_ends_as_soon_as_a_stop_is_requested() {
    let b = bench(&[]).await;
    let wait = b.run(StepAction::HttpCheck {
        url: "http://127.0.0.1:9/".into(),
        expect_status: 200,
        retries: 100,
        interval_secs: 60,
        timeout_secs: 1,
    });
    let ask = async {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        b.request.send_replace(Some(StopReason::LeaseLost));
    };
    let both = async { tokio::join!(wait, ask).0 };
    let result = tokio::time::timeout(std::time::Duration::from_secs(10), both)
        .await
        .expect("attente abandonnée");
    assert!(result.is_err());
}

#[tokio::test]
async fn refused_program_names_the_setting_to_change() {
    let b = bench(&["git"]).await;
    std::fs::create_dir(b.dir.path().join("work")).unwrap();
    let error = b.run(exec("curl", &[], 5)).await.unwrap_err();
    assert!(error.contains("SOCLE_ALLOWED_PROGRAMS"), "{error}");
    assert!(error.contains("AETHERIUM_SOCLE_PROGRAMS"), "{error}");
}

fn exec(program: &str, args: &[&str], timeout_secs: u64) -> StepAction {
    StepAction::Exec(socle_core::operation::ExecStep {
        program: program.into(),
        args: args.iter().map(|a| (*a).to_string()).collect(),
        cwd: None,
        env: BTreeMap::new(),
        timeout_secs,
        success_codes: Vec::new(),
    })
}

// ---------------------------------------------------------------------------
// Entrées de stack (références `socle:` des plans)
// ---------------------------------------------------------------------------

/// Coffre simulé : une seule valeur connue.
struct OneValue(&'static str, &'static str);

#[async_trait::async_trait]
impl InputSource for OneValue {
    async fn reveal(&self, reference: &str) -> Result<String, String> {
        if reference == self.0 {
            Ok(self.1.into())
        } else {
            Err(format!("{reference} : inconnue"))
        }
    }
}

fn exec_with_input(program: &str, args: &[&str], var: &str, reference: &str) -> StepAction {
    let StepAction::Exec(mut e) = exec(program, args, 30) else {
        unreachable!()
    };
    e.env.insert(
        var.into(),
        EnvValue::Secret {
            secret: reference.into(),
        },
    );
    StepAction::Exec(e)
}

#[tokio::test]
async fn a_stack_input_without_its_vault_stops_before_launch() {
    let b = bench(&["git"]).await;
    std::fs::create_dir(b.dir.path().join("work")).unwrap();
    let action = exec_with_input("git", &["--version"], "TF_VAR_x", "socle:core/dev/x");
    let error = b.run(action.clone()).await.unwrap_err();
    assert!(
        error.contains("coffre des entrées de stack indisponible"),
        "{error}"
    );
    let other = OneValue("socle:core/dev/y", "valeur");
    let error = b.run_with(action, Some(&other)).await.unwrap_err();
    assert!(error.contains("inconnue"), "{error}");
}

// ---------------------------------------------------------------------------
// Processus (groupes et signaux : Unix)
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod processes {
    use std::time::{Duration, Instant};

    use super::*;

    async fn shell(
        script: &str,
        timeout: u64,
        stop_after: Option<Duration>,
    ) -> (Bench, Result<StepData, String>, Duration) {
        let b = bench(&["sh"]).await;
        std::fs::create_dir(b.dir.path().join("work")).unwrap();
        let started = Instant::now();
        let result = {
            let run = b.run(exec("sh", &["-c", script], timeout));
            let ask = async {
                if let Some(d) = stop_after {
                    tokio::time::sleep(d).await;
                    b.request.send_replace(Some(StopReason::LeaseLost));
                }
            };
            tokio::join!(run, ask).0
        };
        (b, result, started.elapsed())
    }

    /// La valeur atteint l'outil ; le journal ne la montre jamais.
    #[tokio::test]
    async fn a_stack_input_reaches_the_tool_and_never_the_journal() {
        let b = bench(&["sh"]).await;
        std::fs::create_dir(b.dir.path().join("work")).unwrap();
        let secret = "valeur-tres-secrete-42";
        let action = exec_with_input(
            "sh",
            &["-c", "echo \"reçue : $TF_VAR_x\""],
            "TF_VAR_x",
            "socle:core/dev/x",
        );
        let vault = OneValue("socle:core/dev/x", secret);
        b.run_with(action, Some(&vault)).await.unwrap();
        b.logger.flush().await;
        let lines = b.store.logs("op", 0, 100).await.unwrap();
        let messages: Vec<&str> = lines.iter().map(|l| l.message.as_str()).collect();
        assert!(
            messages.iter().any(|m| m.contains("reçue : ***")),
            "{messages:?}"
        );
        assert!(messages.iter().all(|m| !m.contains(secret)), "{messages:?}");
    }

    fn alive(b: &Bench) -> bool {
        let pid = std::fs::read_to_string(b.dir.path().join("work/pid")).unwrap();
        let state = std::fs::read_to_string(format!("/proc/{}/stat", pid.trim()));
        // Un zombie attend seulement d'être ramassé par init.
        state.is_ok_and(|s| !s.contains(") Z"))
    }

    #[tokio::test]
    async fn stopping_reaches_the_whole_family_and_lets_it_clean_up() {
        let (b, result, elapsed) = shell(
            "trap 'echo propre > fin; exit 1' INT; sleep 60 & echo $! > pid; wait",
            60,
            Some(Duration::from_millis(500)),
        )
        .await;
        assert!(result.unwrap_err().contains("arrêté"));
        assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
        let end = std::fs::read_to_string(b.dir.path().join("work/fin")).unwrap();
        assert_eq!(end.trim(), "propre", "le programme a pu se terminer");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!alive(&b), "descendant encore en vie");
    }

    #[tokio::test]
    async fn timeout_kills_descendants_too() {
        let (b, result, _) = shell("sleep 60 & echo $! > pid; wait", 1, None).await;
        assert!(result.unwrap_err().contains("délai dépassé"));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!alive(&b));
    }

    #[tokio::test]
    async fn a_background_child_holding_the_output_does_not_block() {
        let (_b, result, elapsed) = shell("sleep 30 & echo fini", 60, None).await;
        assert!(result.is_ok());
        assert!(elapsed < Duration::from_secs(15), "{elapsed:?}");
    }
}
