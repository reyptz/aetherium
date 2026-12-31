//! Exécuteur générique des étapes de plan. Une seule implémentation pour
//! tous les types d'opérations : processus (sans shell, environnement
//! filtré, délai, liste blanche de programmes), mises à jour GitOps,
//! attente Argo CD, sondes HTTP, contrôles Prometheus, garde de plan
//! Terraform, silences Alertmanager.

mod process;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use socle_core::operation::{EnvValue, ExecStep, FileEdit, Interruption, Step, StepAction};
use socle_core::{kustomize, names, now_micros};
use tokio::io::{AsyncRead, AsyncReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::watch;

use crate::model::LogLine;
use crate::secrets::SecretResolver;
use crate::store::Store;
use process::{End, ProcessGroup};

pub type StepData = BTreeMap<String, Value>;

/// Programmes autorisés par défaut (surchargeable : `SOCLE_ALLOWED_PROGRAMS`).
pub const DEFAULT_PROGRAMS: &[&str] = &[
    "git",
    "kubectl",
    "kustomize",
    "argocd",
    "helm",
    "ansible",
    "ansible-playbook",
    "terraform",
    "tofu",
    "velero",
    "restic",
    "pbm",
    "aws",
    "az",
    "gcloud",
    "scw",
    "ovhcloud",
    "vault",
];

/// Préfixes de variables transmises aux processus enfants. Les variables
/// `SOCLE_*` (base de données, jetons…) ne sont jamais transmises.
pub const DEFAULT_ENV_PREFIXES: &[&str] = &[
    "AWS_",
    "AZURE_",
    "ARM_",
    "GOOGLE_",
    "CLOUDSDK_",
    "OS_",
    "SCW_",
    "OVH_",
    "VAULT_",
    "TF_",
    "ANSIBLE_",
    "KUBE",
    "RESTIC_",
    "PBM_",
    "GIT_",
    "SSH_",
    "LC_",
    "XDG_",
];
const DEFAULT_ENV_NAMES: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "TZ",
    "TMPDIR",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "SYSTEMROOT",
    "SystemRoot",
    "WINDIR",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PATHEXT",
    "COMSPEC",
    "TEMP",
    "TMP",
    "ProgramData",
    "ProgramFiles",
];

const MAX_LOG_LINE: usize = 4_000;
const MAX_CAPTURE: usize = 64 * 1024 * 1024;

const GIT_EMAIL: &str = "socle@socle.invalid";
const GIT_EMAIL_CONFIG: &str = "user.email=socle@socle.invalid";

// ---------------------------------------------------------------------------
// Journal d'opération
// ---------------------------------------------------------------------------

/// Journal d'exécution d'une opération : masquage des secrets, troncature,
/// écriture en base par lots.
pub struct OpLogger {
    store: Store,
    operation_id: String,
    pending: tokio::sync::Mutex<Pending>,
    secrets: StdMutex<Vec<String>>,
}

struct Pending {
    seq: i64,
    lines: Vec<LogLine>,
}

const LOG_BATCH: usize = 25;
/// Lignes gardées en mémoire quand la base ne répond plus.
const LOG_BACKLOG: usize = 5_000;

impl OpLogger {
    pub async fn new(store: Store, operation_id: &str) -> crate::Result<Self> {
        let last = store.last_log_seq(operation_id).await?;
        Ok(Self {
            store,
            operation_id: operation_id.to_string(),
            pending: tokio::sync::Mutex::new(Pending {
                seq: last,
                lines: Vec::new(),
            }),
            secrets: StdMutex::new(Vec::new()),
        })
    }

    pub fn register_secret(&self, value: &str) {
        if value.len() >= 4
            && let Ok(mut s) = self.secrets.lock()
        {
            s.push(value.to_string());
        }
    }

    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_string();
        if let Ok(secrets) = self.secrets.lock() {
            for s in secrets.iter() {
                out = out.replace(s.as_str(), "***");
            }
        }
        out
    }

    pub async fn log(&self, level: &str, step: &str, message: &str) {
        let mut message = self.redact(message);
        if message.len() > MAX_LOG_LINE {
            let mut cut = MAX_LOG_LINE;
            while !message.is_char_boundary(cut) {
                cut -= 1;
            }
            message.truncate(cut);
            message.push_str(" […]");
        }
        tracing::debug!(operation = %self.operation_id, level, step, message = %message);
        // Numérotation et écriture sous le même verrou : un lecteur qui
        // demande « après n » ne doit jamais voir n+1 arriver après n+2.
        let mut pending = self.pending.lock().await;
        pending.seq += 1;
        let line = LogLine {
            seq: pending.seq,
            ts: now_micros(),
            level: level.to_string(),
            step: step.to_string(),
            message,
        };
        pending.lines.push(line);
        if pending.lines.len() % LOG_BATCH == 0 {
            self.write(&mut pending).await;
        }
    }

    pub async fn flush(&self) {
        let mut pending = self.pending.lock().await;
        self.write(&mut pending).await;
    }

    async fn write(&self, pending: &mut Pending) {
        match self
            .store
            .append_logs(&self.operation_id, &pending.lines)
            .await
        {
            Ok(()) => pending.lines.clear(),
            Err(e) => {
                tracing::warn!(operation = %self.operation_id, "écriture du journal impossible : {e}");
                let excess = pending.lines.len().saturating_sub(LOG_BACKLOG);
                pending.lines.drain(..excess);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Contrat d'exécution
// ---------------------------------------------------------------------------

/// Raison d'arrêter une opération en cours d'exécution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReason {
    /// Demande d'un utilisateur : le retour arrière est joué.
    Interrupted(Interruption),
    /// Une autre instance a pu reprendre l'opération : plus rien ne doit être
    /// modifié d'ici.
    LeaseLost,
}

/// Demande d'arrêt, observée par les étapes en cours.
#[derive(Clone)]
pub struct StopSignal {
    requested: watch::Receiver<Option<StopReason>>,
    lease_only: bool,
}

impl StopSignal {
    pub fn channel() -> (watch::Sender<Option<StopReason>>, Self) {
        let (tx, requested) = watch::channel(None);
        let signal = Self {
            requested,
            lease_only: false,
        };
        (tx, signal)
    }

    /// Variante pour le retour arrière, que seule la perte du bail arrête.
    #[must_use]
    pub fn lease_only(&self) -> Self {
        Self {
            requested: self.requested.clone(),
            lease_only: true,
        }
    }

    pub fn reason(&self) -> Option<StopReason> {
        self.requested
            .borrow()
            .clone()
            .filter(|r| !self.lease_only || *r == StopReason::LeaseLost)
    }

    /// Se termine dès qu'un arrêt est demandé (jamais sinon).
    pub async fn stopped(&self) -> StopReason {
        let mut requested = self.requested.clone();
        loop {
            requested.mark_unchanged();
            if let Some(reason) = self.reason() {
                return reason;
            }
            if requested.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
}

pub struct StepContext<'a> {
    pub operation_id: &'a str,
    pub label: &'a str,
    pub logger: &'a OpLogger,
    /// Résultats des étapes précédentes.
    pub data: &'a StepData,
    pub stop: &'a StopSignal,
    /// Coffre des entrées de stack (références `socle:` des plans).
    pub inputs: Option<&'a dyn InputSource>,
}

/// Valeurs des entrées de stack conservées par socle, déchiffrées à la
/// demande de l'exécuteur, jamais avant.
#[async_trait]
pub trait InputSource: Send + Sync {
    async fn reveal(&self, reference: &str) -> Result<String, String>;
}

#[async_trait]
pub trait StepRunner: Send + Sync {
    async fn run(&self, step: &Step, ctx: &StepContext<'_>) -> Result<StepData, String>;
}

// ---------------------------------------------------------------------------
// Exécuteur réel
// ---------------------------------------------------------------------------

pub struct ProcessRunner {
    repo_root: PathBuf,
    allowed_programs: BTreeSet<String>,
    env_prefixes: Vec<String>,
    http: reqwest::Client,
    /// Sondes : une redirection (vers une page de connexion, par exemple)
    /// n'est pas la réponse attendue du service.
    probe: reqwest::Client,
    secrets: SecretResolver,
    git_lock: tokio::sync::Mutex<()>,
    poll_interval: Duration,
}

impl ProcessRunner {
    pub fn new(
        repo_root: PathBuf,
        allowed_programs: Option<Vec<String>>,
        extra_env_prefixes: Vec<String>,
    ) -> Self {
        let allowed = allowed_programs
            .unwrap_or_else(|| DEFAULT_PROGRAMS.iter().map(|s| (*s).to_string()).collect())
            .into_iter()
            .collect();
        let mut env_prefixes: Vec<String> = DEFAULT_ENV_PREFIXES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        env_prefixes.extend(extra_env_prefixes);
        let client = || {
            reqwest::Client::builder()
                .user_agent(concat!("socle/", env!("CARGO_PKG_VERSION")))
                .timeout(Duration::from_secs(30))
        };
        let http = client().build().unwrap_or_default();
        let probe = client()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();
        Self {
            repo_root,
            allowed_programs: allowed,
            env_prefixes,
            http,
            probe,
            secrets: SecretResolver,
            git_lock: tokio::sync::Mutex::new(()),
            poll_interval: Duration::from_secs(10),
        }
    }

    fn passes_env(&self, key: &str) -> bool {
        !key.starts_with("SOCLE_")
            && (DEFAULT_ENV_NAMES.contains(&key)
                || self
                    .env_prefixes
                    .iter()
                    .any(|p| key.starts_with(p.as_str())))
    }

    /// Chemin relatif sûr, résolu sous `base` (refuse toute évasion, liens
    /// symboliques compris).
    fn safe_path(&self, base: &Path, rel: &str) -> Result<PathBuf, String> {
        if !names::is_safe_relative_path(rel) {
            return Err(format!("chemin refusé : {rel}"));
        }
        let path = base.join(rel);
        let root = self
            .repo_root
            .canonicalize()
            .map_err(|e| format!("racine du dépôt inaccessible : {e}"))?;
        let probe = if path.exists() {
            path.clone()
        } else {
            path.parent().map(Path::to_path_buf).unwrap_or_default()
        };
        if probe.exists() {
            let canon = probe.canonicalize().map_err(|e| format!("{rel} : {e}"))?;
            if !canon.starts_with(&root) {
                return Err(format!("chemin hors du dépôt refusé : {rel}"));
            }
        }
        Ok(path)
    }

    fn command(&self, program: &str, args: &[String], cwd: &Path) -> Result<Command, String> {
        if !self.allowed_programs.contains(program) {
            return Err(format!(
                "programme non autorisé : {program} (l'ajouter à SOCLE_ALLOWED_PROGRAMS, ou à \
                 AETHERIUM_SOCLE_PROGRAMS derrière la passerelle)"
            ));
        }
        let mut cmd = Command::new(program);
        cmd.args(args)
            .current_dir(cwd)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for (k, v) in std::env::vars() {
            if self.passes_env(&k) {
                cmd.env(k, v);
            }
        }
        Ok(cmd)
    }

    /// Exécute une commande en capturant sa sortie standard (non journalisée).
    async fn capture(
        &self,
        program: &str,
        args: &[String],
        cwd: &Path,
        timeout: Duration,
    ) -> Result<(i32, String, String), String> {
        let mut cmd = self.command(program, args, cwd)?;
        let mut group = ProcessGroup::spawn(&mut cmd)
            .map_err(|e| format!("lancement de {program} impossible : {e}"))?;
        let stdout = group.child.stdout.take();
        let stderr = group.child.stderr.take();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let end = {
            let output = async {
                tokio::join!(
                    read_all(stdout, MAX_CAPTURE, &mut out),
                    read_all(stderr, 1024 * 1024, &mut err),
                );
            };
            tokio::pin!(output);
            // L'appelant qui veut interrompre abandonne la capture entière.
            let (_keep, never) = StopSignal::channel();
            group
                .wait(output, timeout, Duration::from_secs(5), &never)
                .await
        };
        match end {
            Ok(End::Exited(status)) => Ok((
                status.code().unwrap_or(-1),
                String::from_utf8_lossy(&out).into_owned(),
                String::from_utf8_lossy(&err).into_owned(),
            )),
            Ok(_) => Err(format!(
                "{program} : délai dépassé ({}s)",
                timeout.as_secs()
            )),
            Err(e) => Err(format!("{program} : {e}")),
        }
    }

    async fn run_exec(&self, e: &ExecStep, ctx: &StepContext<'_>) -> Result<StepData, String> {
        let cwd = match &e.cwd {
            Some(c) => self.safe_path(&self.repo_root, c)?,
            None => self.repo_root.clone(),
        };
        let mut cmd = self.command(&e.program, &e.args, &cwd)?;
        cmd.env("SOCLE_OPERATION", ctx.operation_id);
        for (k, v) in &e.env {
            let value = match v {
                EnvValue::Literal(s) => s.clone(),
                EnvValue::Secret { secret } => {
                    let s = if secret.starts_with(names::STACK_INPUT_PREFIX) {
                        ctx.inputs
                            .ok_or("coffre des entrées de stack indisponible")?
                            .reveal(secret)
                            .await?
                    } else {
                        self.secrets.resolve(secret).await?
                    };
                    ctx.logger.register_secret(&s);
                    s
                }
            };
            cmd.env(k, value);
        }
        let mut group = ProcessGroup::spawn(&mut cmd)
            .map_err(|err| format!("lancement de {} impossible : {err}", e.program))?;
        let stdout = group.child.stdout.take();
        let stderr = group.child.stderr.take();
        let end = {
            let output = async {
                tokio::join!(pump(stdout, "out", ctx), pump(stderr, "err", ctx));
            };
            tokio::pin!(output);
            group
                .wait(
                    output,
                    Duration::from_secs(e.timeout_secs.max(1)),
                    process::grace_for(&e.program),
                    ctx.stop,
                )
                .await
                .map_err(|err| format!("{} : {err}", e.program))?
        };
        let status = match end {
            End::Exited(s) => s,
            End::TimedOut => {
                return Err(format!(
                    "{} : délai dépassé ({}s), processus arrêté",
                    e.program, e.timeout_secs
                ));
            }
            End::Stopped => return Err(format!("{} arrêté", e.program)),
        };
        let ok_codes = if e.success_codes.is_empty() {
            vec![0]
        } else {
            e.success_codes.clone()
        };
        match status.code() {
            Some(c) if ok_codes.contains(&c) => {
                Ok(BTreeMap::from([("exit_code".into(), json!(c))]))
            }
            Some(c) => Err(format!("{} a échoué (code de sortie {c})", e.program)),
            None => Err(format!("{} interrompu par un signal", e.program)),
        }
    }

    async fn git(
        &self,
        repo: &Path,
        args: &[&str],
        ctx: &StepContext<'_>,
    ) -> Result<String, String> {
        let args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let (code, out, err) = self
            .capture("git", &args, repo, Duration::from_secs(300))
            .await?;
        for line in err.lines().filter(|l| !l.trim().is_empty()) {
            ctx.logger.log("git", ctx.label, line).await;
        }
        if code != 0 {
            return Err(format!(
                "git {} a échoué (code {code})",
                args.iter()
                    .find(|a| !a.starts_with('-') && !a.starts_with("user."))
                    .map_or("", String::as_str)
            ));
        }
        Ok(out)
    }

    async fn run_gitops(
        &self,
        repo: &str,
        branch: &str,
        edits: &[FileEdit],
        message: &str,
        push: bool,
        ctx: &StepContext<'_>,
    ) -> Result<StepData, String> {
        let _guard = self.git_lock.lock().await;
        let repo_dir = self.safe_path(&self.repo_root, repo)?;
        let files: Vec<&str> = edits
            .iter()
            .map(|e| match e {
                FileEdit::SetImage { file, .. } | FileEdit::Write { file, .. } => file.as_str(),
            })
            .collect();

        let mut status_args = vec!["status", "--porcelain", "--"];
        status_args.extend(files.iter().copied());
        let dirty = self.git(&repo_dir, &status_args, ctx).await?;
        if !dirty.trim().is_empty() {
            return Err(format!(
                "modifications locales non commitées sur {} : refus de les écraser",
                files.join(", ")
            ));
        }
        if push {
            self.sync_branch(&repo_dir, branch, ctx).await?;
        }

        let mut changed = false;
        for edit in edits {
            match edit {
                FileEdit::SetImage {
                    file,
                    image,
                    new_name,
                    digest,
                } => {
                    let path = self.safe_path(&repo_dir, file)?;
                    let content = tokio::fs::read_to_string(&path)
                        .await
                        .map_err(|e| format!("lecture de {file} impossible : {e}"))?;
                    let updated = kustomize::set_image(&content, image, new_name, digest)?;
                    if updated != content {
                        tokio::fs::write(&path, updated)
                            .await
                            .map_err(|e| format!("écriture de {file} : {e}"))?;
                        changed = true;
                    }
                }
                FileEdit::Write { file, content } => {
                    let path = self.safe_path(&repo_dir, file)?;
                    let dir = path.parent().ok_or("chemin sans dossier parent")?;
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or_default();
                    let kustomization = tokio::fs::read_to_string(dir.join("kustomization.yaml"))
                        .await
                        .unwrap_or_default();
                    if !kustomization.contains(name) {
                        return Err(format!(
                            "{file} n'est référencé par aucun kustomization.yaml du dossier : ajoutez-le aux patches de l'overlay"
                        ));
                    }
                    let old = tokio::fs::read_to_string(&path).await.unwrap_or_default();
                    if &old != content {
                        tokio::fs::write(&path, content)
                            .await
                            .map_err(|e| format!("écriture de {file} : {e}"))?;
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            ctx.logger
                .log(
                    "info",
                    ctx.label,
                    "dépôt GitOps déjà à jour : aucun commit nécessaire",
                )
                .await;
            return Ok(BTreeMap::from([("gitops_changed".into(), json!(false))]));
        }

        let mut add = vec!["add", "--"];
        add.extend(files.iter().copied());
        self.git(&repo_dir, &add, ctx).await?;
        let mut commit = vec![
            "-c",
            "user.name=socle",
            "-c",
            GIT_EMAIL_CONFIG,
            "commit",
            "--quiet",
            "-m",
            message,
            "--",
        ];
        commit.extend(files.iter().copied());
        self.git(&repo_dir, &commit, ctx).await?;
        if push && let Err(e) = self.push_commit(&repo_dir, branch, ctx).await {
            // Sans cela, ce commit partirait avec la prochaine opération.
            let _ = self.git(&repo_dir, &["rebase", "--abort"], ctx).await;
            if let Err(undo) = self
                .git(&repo_dir, &["reset", "--keep", "HEAD~1"], ctx)
                .await
            {
                return Err(format!(
                    "{e} ; le commit local n'a pas pu être retiré ({undo})"
                ));
            }
            return Err(format!("{e} ; commit local retiré"));
        }
        let sha = self
            .git(&repo_dir, &["rev-parse", "HEAD"], ctx)
            .await?
            .trim()
            .to_string();
        ctx.logger
            .log("info", ctx.label, &format!("commit GitOps {sha}"))
            .await;
        Ok(BTreeMap::from([
            ("gitops_changed".into(), json!(true)),
            ("gitops_commit".into(), json!(sha)),
        ]))
    }

    /// Aligne la copie de travail sur la branche distante. Les commits locaux
    /// non poussés sont refusés : ils partiraient en production avec le nôtre.
    async fn sync_branch(
        &self,
        repo: &Path,
        branch: &str,
        ctx: &StepContext<'_>,
    ) -> Result<(), String> {
        self.git(repo, &["fetch", "origin", branch], ctx).await?;
        let ahead = self
            .git(repo, &["log", "--format=%ae", "FETCH_HEAD..HEAD"], ctx)
            .await?;
        let authors: Vec<&str> = ahead.lines().filter(|l| !l.is_empty()).collect();
        if authors.is_empty() {
            self.git(repo, &["merge", "--ff-only", "FETCH_HEAD"], ctx)
                .await?;
            return Ok(());
        }
        if authors.iter().any(|a| *a != GIT_EMAIL) {
            return Err(format!(
                "{} commit(s) local(aux) absent(s) de origin/{branch} : poussez-les ou retirez-les, \
                 socle ne publie que ses propres commits",
                authors.len()
            ));
        }
        ctx.logger
            .log(
                "warn",
                ctx.label,
                "commit socle resté local après une opération interrompue : retiré",
            )
            .await;
        self.git(repo, &["reset", "--keep", "FETCH_HEAD"], ctx)
            .await?;
        Ok(())
    }

    async fn push_commit(
        &self,
        repo: &Path,
        branch: &str,
        ctx: &StepContext<'_>,
    ) -> Result<(), String> {
        let refspec = format!("HEAD:{branch}");
        let mut attempt = 0;
        loop {
            attempt += 1;
            match self.git(repo, &["push", "origin", &refspec], ctx).await {
                Ok(_) => return Ok(()),
                Err(e) if attempt < 3 => {
                    ctx.logger
                        .log(
                            "warn",
                            ctx.label,
                            &format!("push refusé ({e}) : rebase puis nouvel essai"),
                        )
                        .await;
                    self.git(
                        repo,
                        &[
                            "-c",
                            "user.name=socle",
                            "-c",
                            GIT_EMAIL_CONFIG,
                            "pull",
                            "--rebase",
                            "origin",
                            branch,
                        ],
                        ctx,
                    )
                    .await?;
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn wait_argo(
        &self,
        context: &str,
        namespace: &str,
        application: &str,
        image_ref: Option<&str>,
        timeout_secs: u64,
        ctx: &StepContext<'_>,
    ) -> Result<StepData, String> {
        let base = vec![
            format!("--context={context}"),
            format!("--namespace={namespace}"),
        ];
        let resource = format!("applications.argoproj.io/{application}");
        let mut refresh = base.clone();
        refresh.extend([
            "annotate".into(),
            resource.clone(),
            "argocd.argoproj.io/refresh=normal".into(),
            "--overwrite".into(),
        ]);
        let _ = self
            .capture(
                "kubectl",
                &refresh,
                &self.repo_root,
                Duration::from_secs(60),
            )
            .await;

        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        let mut last_state = String::new();
        let mut degraded = 0;
        let mut get = base;
        get.extend(["get".into(), resource, "--output=json".into()]);
        loop {
            match self
                .capture("kubectl", &get, &self.repo_root, Duration::from_secs(60))
                .await
            {
                Ok((0, out, _)) => {
                    let v: Value = serde_json::from_str(&out).unwrap_or(Value::Null);
                    let sync = v
                        .pointer("/status/sync/status")
                        .and_then(Value::as_str)
                        .unwrap_or("?");
                    let health = v
                        .pointer("/status/health/status")
                        .and_then(Value::as_str)
                        .unwrap_or("?");
                    let images: Vec<&str> = v
                        .pointer("/status/summary/images")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default();
                    let image_ok = image_ref.is_none_or(|r| images.contains(&r));
                    let state = format!(
                        "sync={sync} santé={health}{}",
                        if image_ref.is_some() {
                            if image_ok {
                                " image=à jour"
                            } else {
                                " image=en attente"
                            }
                        } else {
                            ""
                        }
                    );
                    if state != last_state {
                        ctx.logger.log("info", ctx.label, &state).await;
                        last_state = state;
                    }
                    if sync == "Synced" && health == "Healthy" && image_ok {
                        let revision = v
                            .pointer("/status/sync/revision")
                            .cloned()
                            .unwrap_or(Value::Null);
                        return Ok(BTreeMap::from([("argo_revision".into(), revision)]));
                    }
                    if image_ok && health == "Degraded" {
                        degraded += 1;
                        if degraded >= 3 {
                            return Err(format!(
                                "application {application} dégradée selon Argo CD"
                            ));
                        }
                    } else {
                        degraded = 0;
                    }
                }
                Ok((code, _, err)) => {
                    let msg = format!(
                        "kubectl get (code {code}) : {}",
                        err.lines().next().unwrap_or("")
                    );
                    ctx.logger.log("warn", ctx.label, &msg).await;
                }
                Err(e) => ctx.logger.log("warn", ctx.label, &e).await,
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "délai de convergence dépassé ({timeout_secs}s), dernier état : {last_state}"
                ));
            }
            tokio::time::sleep(self.poll_interval).await;
        }
    }

    async fn http_check(
        &self,
        url: &str,
        expect: u16,
        retries: u32,
        interval: u64,
        timeout: u64,
        ctx: &StepContext<'_>,
    ) -> Result<StepData, String> {
        let retries = retries.max(1);
        for attempt in 1..=retries {
            match self
                .probe
                .get(url)
                .timeout(Duration::from_secs(timeout.max(1)))
                .send()
                .await
            {
                Ok(resp) if resp.status().as_u16() == expect => {
                    ctx.logger
                        .log(
                            "info",
                            ctx.label,
                            &format!("{url} → {expect} (essai {attempt})"),
                        )
                        .await;
                    return Ok(BTreeMap::from([("http_status".into(), json!(expect))]));
                }
                Ok(resp) => {
                    let msg = format!(
                        "{url} → {} (attendu {expect}, essai {attempt}/{retries})",
                        resp.status().as_u16()
                    );
                    ctx.logger.log("warn", ctx.label, &msg).await;
                }
                Err(e) => {
                    let msg = format!("{url} injoignable (essai {attempt}/{retries}) : {e}");
                    ctx.logger.log("warn", ctx.label, &msg).await;
                }
            }
            if attempt < retries {
                tokio::time::sleep(Duration::from_secs(interval)).await;
            }
        }
        Err(format!(
            "{url} n'a pas répondu {expect} après {retries} essais"
        ))
    }

    /// Valeur maximale renvoyée ; `None` si la requête ne renvoie rien.
    async fn prom_value(&self, base: &str, query: &str) -> Result<Option<f64>, String> {
        let url = format!("{}/api/v1/query", base.trim_end_matches('/'));
        let v: Value = self
            .http
            .get(&url)
            .query(&[("query", query)])
            .send()
            .await
            .map_err(|e| format!("Prometheus injoignable : {e}"))?
            .json()
            .await
            .map_err(|e| format!("réponse Prometheus illisible : {e}"))?;
        if v.get("status").and_then(Value::as_str) != Some("success") {
            return Err(format!(
                "requête PromQL refusée : {}",
                v.get("error").and_then(Value::as_str).unwrap_or("?")
            ));
        }
        let parse = |x: &Value| {
            x.get(1)
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<f64>().ok())
        };
        let data = v.get("data").cloned().unwrap_or(Value::Null);
        let values: Vec<f64> = match data.get("resultType").and_then(Value::as_str) {
            Some("scalar") => data.get("result").and_then(parse).into_iter().collect(),
            _ => data
                .get("result")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|r| r.get("value").and_then(parse))
                        .collect()
                })
                .unwrap_or_default(),
        };
        Ok(values.into_iter().filter(|v| !v.is_nan()).reduce(f64::max))
    }

    async fn prom_check(
        &self,
        base: &str,
        query: &str,
        max: f64,
        samples: u32,
        interval_secs: u64,
        ctx: &StepContext<'_>,
    ) -> Result<StepData, String> {
        let samples = samples.max(1);
        let mut last = None;
        for i in 1..=samples {
            let message = match self.prom_value(base, query).await? {
                Some(value) if value > max => {
                    return Err(format!("indicateur au-dessus du seuil : {value} > {max}"));
                }
                Some(value) => {
                    last = Some(value);
                    format!("mesure {i}/{samples} : {value} (seuil {max})")
                }
                None => format!("mesure {i}/{samples} : pas de donnée"),
            };
            ctx.logger.log("info", ctx.label, &message).await;
            if i < samples {
                tokio::time::sleep(Duration::from_secs(interval_secs)).await;
            }
        }
        // L'absence de mesure n'est pas une bonne nouvelle : la requête ou la
        // collecte est en cause, et rien n'a été vérifié.
        let last = last.ok_or(
            "aucune mesure n'a renvoyé de donnée : le contrôle n'a rien vérifié \
             (requête PromQL ou collecte à corriger)",
        )?;
        Ok(BTreeMap::from([("prom_last".into(), json!(last))]))
    }

    async fn tf_plan_guard(
        &self,
        program: &str,
        chdir: &str,
        planfile: &str,
        expected: Option<&str>,
        ctx: &StepContext<'_>,
    ) -> Result<StepData, String> {
        if !names::is_safe_relative_path(chdir) || !names::is_safe_relative_path(planfile) {
            return Err("chemin de plan refusé".into());
        }
        let args = vec![
            format!("-chdir={chdir}"),
            "show".into(),
            "-json".into(),
            "-no-color".into(),
            planfile.to_string(),
        ];
        let (code, out, err) = self
            .capture(program, &args, &self.repo_root, Duration::from_secs(600))
            .await?;
        if code != 0 {
            return Err(format!(
                "{program} show a échoué : {}",
                err.lines().last().unwrap_or("")
            ));
        }
        let v: Value =
            serde_json::from_str(&out).map_err(|e| format!("plan JSON illisible : {e}"))?;
        let (digest, lines) = plan_digest(&v);
        for l in lines.iter().take(200) {
            ctx.logger.log("plan", ctx.label, l).await;
        }
        ctx.logger
            .log(
                "info",
                ctx.label,
                &format!("{} changement(s), empreinte {}", lines.len(), &digest[..12]),
            )
            .await;
        if let Some(exp) = expected
            && exp != digest
        {
            return Err(format!(
                "le plan actuel diffère du plan approuvé ({} ≠ {}) : relancez `socle infra plan` et faites approuver le nouveau plan",
                &digest[..12],
                &exp[..exp.len().min(12)]
            ));
        }
        Ok(BTreeMap::from([
            ("tf_plan_summary".into(), json!(digest)),
            ("tf_changes".into(), json!(lines.len())),
            (
                "tf_changes_list".into(),
                json!(lines.iter().take(200).collect::<Vec<_>>()),
            ),
        ]))
    }

    async fn silence(
        &self,
        url: &str,
        matchers: &BTreeMap<String, String>,
        duration_secs: u64,
        comment: &str,
        ctx: &StepContext<'_>,
    ) -> Result<StepData, String> {
        let id = create_silence(&self.http, url, matchers, duration_secs, comment).await?;
        ctx.logger
            .log("info", ctx.label, &format!("silence Alertmanager {id}"))
            .await;
        Ok(BTreeMap::from([("silence_id".into(), json!(id))]))
    }
}

/// Empreinte canonique d'un plan Terraform/OpenTofu (`show -json`) : seules
/// les ressources réellement modifiées sont prises en compte.
pub fn plan_digest(plan: &Value) -> (String, Vec<String>) {
    let mut changes: Vec<(String, Value)> = plan
        .get("resource_changes")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|rc| {
                    let change = rc.get("change")?;
                    let actions = change.get("actions")?.clone();
                    if actions == json!(["no-op"]) || actions == json!(["read"]) {
                        return None;
                    }
                    let address = rc.get("address")?.as_str()?.to_string();
                    Some((
                        address,
                        json!({
                            "actions": actions,
                            "before": change.get("before"),
                            "after": change.get("after"),
                            "after_unknown": change.get("after_unknown"),
                        }),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    changes.sort_by(|a, b| a.0.cmp(&b.0));
    let digest = hex::encode(Sha256::digest(
        serde_json::to_vec(&changes).unwrap_or_default(),
    ));
    let lines = changes
        .iter()
        .map(|(addr, c)| {
            let actions: Vec<&str> = c["actions"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let symbol = match actions.as_slice() {
                ["create"] => "+",
                ["delete"] => "-",
                ["update"] => "~",
                _ => "±",
            };
            format!("{symbol} {addr} ({})", actions.join("/"))
        })
        .collect();
    (digest, lines)
}

pub async fn create_silence(
    http: &reqwest::Client,
    url: &str,
    matchers: &BTreeMap<String, String>,
    duration_secs: u64,
    comment: &str,
) -> Result<String, String> {
    let now = chrono::Utc::now();
    let end = now + chrono::TimeDelta::seconds(i64::try_from(duration_secs).unwrap_or(7_200));
    let body = json!({
        "matchers": matchers.iter().map(|(k, v)| json!({"name": k, "value": v, "isRegex": false, "isEqual": true})).collect::<Vec<_>>(),
        "startsAt": now.to_rfc3339(),
        "endsAt": end.to_rfc3339(),
        "createdBy": "socle",
        "comment": comment,
    });
    let v: Value = http
        .post(format!("{}/api/v2/silences", url.trim_end_matches('/')))
        .json(&body)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|e| format!("création du silence impossible : {e}"))?
        .json()
        .await
        .map_err(|e| format!("réponse Alertmanager illisible : {e}"))?;
    v.get("silenceID")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| "Alertmanager n'a pas renvoyé d'identifiant de silence".into())
}

pub async fn expire_silence(http: &reqwest::Client, url: &str, id: &str) -> Result<(), String> {
    http.delete(format!("{}/api/v2/silence/{id}", url.trim_end_matches('/')))
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map(|_| ())
        .map_err(|e| format!("expiration du silence {id} impossible : {e}"))
}

/// Lit un flux jusqu'au bout, en ne gardant que les `max` premiers octets.
async fn read_all<R: AsyncRead + Unpin>(stream: Option<R>, max: usize, out: &mut Vec<u8>) {
    if let Some(s) = stream {
        let mut s = s.take(max as u64);
        let _ = s.read_to_end(out).await;
        let _ = tokio::io::copy(&mut s.into_inner(), &mut tokio::io::sink()).await;
    }
}

/// Recopie un flux, ligne à ligne, dans le journal de l'opération.
async fn pump<R: AsyncRead + Unpin>(stream: Option<R>, level: &str, ctx: &StepContext<'_>) {
    if let Some(s) = stream {
        let mut reader = BufReader::new(s);
        while let Some(line) = process::next_line(&mut reader).await {
            ctx.logger.log(level, ctx.label, &line).await;
        }
    }
}

/// Abandonne une attente ou une sonde dès qu'un arrêt est demandé.
async fn until_stopped<F>(ctx: &StepContext<'_>, step: F) -> Result<StepData, String>
where
    F: Future<Output = Result<StepData, String>>,
{
    tokio::select! {
        result = step => result,
        _ = ctx.stop.stopped() => Err("étape arrêtée".into()),
    }
}

#[async_trait]
impl StepRunner for ProcessRunner {
    async fn run(&self, step: &Step, ctx: &StepContext<'_>) -> Result<StepData, String> {
        match &step.action {
            StepAction::Exec(e) => self.run_exec(e, ctx).await,
            // Va toujours à son terme : un push coupé en deux laisserait le
            // dépôt dans un état inconnu.
            StepAction::GitopsUpdate {
                repo,
                branch,
                edits,
                message,
                push,
            } => {
                self.run_gitops(repo, branch, edits, message, *push, ctx)
                    .await
            }
            StepAction::WaitArgo {
                context,
                namespace,
                application,
                image_ref,
                timeout_secs,
            } => {
                let wait = self.wait_argo(
                    context,
                    namespace,
                    application,
                    image_ref.as_deref(),
                    *timeout_secs,
                    ctx,
                );
                until_stopped(ctx, wait).await
            }
            StepAction::HttpCheck {
                url,
                expect_status,
                retries,
                interval_secs,
                timeout_secs,
            } => {
                let check = self.http_check(
                    url,
                    *expect_status,
                    *retries,
                    *interval_secs,
                    *timeout_secs,
                    ctx,
                );
                until_stopped(ctx, check).await
            }
            StepAction::PromCheck {
                prometheus_url,
                query,
                max,
                samples,
                interval_secs,
            } => {
                let check =
                    self.prom_check(prometheus_url, query, *max, *samples, *interval_secs, ctx);
                until_stopped(ctx, check).await
            }
            StepAction::TfPlanGuard {
                program,
                chdir,
                planfile,
                expected,
            } => {
                let guard = self.tf_plan_guard(program, chdir, planfile, expected.as_deref(), ctx);
                until_stopped(ctx, guard).await
            }
            StepAction::Silence {
                alertmanager_url,
                matchers,
                duration_secs,
                comment,
            } => {
                self.silence(alertmanager_url, matchers, *duration_secs, comment, ctx)
                    .await
            }
            StepAction::ExpireSilence { alertmanager_url } => {
                let Some(id) = ctx.data.get("silence_id").and_then(Value::as_str) else {
                    ctx.logger
                        .log("info", ctx.label, "aucun silence n'a été posé")
                        .await;
                    return Ok(StepData::new());
                };
                expire_silence(&self.http, alertmanager_url, id).await?;
                Ok(StepData::new())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_digest_ignores_noop_and_is_order_independent() {
        let a = json!({"resource_changes": [
            {"address": "aws_s3_bucket.b", "change": {"actions": ["update"], "before": {"x": 1}, "after": {"x": 2}}},
            {"address": "aws_vpc.main", "change": {"actions": ["no-op"], "before": {}, "after": {}}},
            {"address": "aws_instance.a", "change": {"actions": ["create"], "before": null, "after": {"t": "m5"}}}
        ]});
        let b = json!({"resource_changes": [
            {"address": "aws_instance.a", "change": {"actions": ["create"], "before": null, "after": {"t": "m5"}}},
            {"address": "aws_s3_bucket.b", "change": {"actions": ["update"], "before": {"x": 1}, "after": {"x": 2}}}
        ]});
        let (da, la) = plan_digest(&a);
        let (db, _) = plan_digest(&b);
        assert_eq!(da, db);
        assert_eq!(
            la,
            vec!["+ aws_instance.a (create)", "~ aws_s3_bucket.b (update)"]
        );
        let c = json!({"resource_changes": [
            {"address": "aws_instance.a", "change": {"actions": ["create"], "before": null, "after": {"t": "m6"}}},
            {"address": "aws_s3_bucket.b", "change": {"actions": ["update"], "before": {"x": 1}, "after": {"x": 2}}}
        ]});
        assert_ne!(
            plan_digest(&c).0,
            da,
            "une valeur différente change l'empreinte"
        );
    }

    #[test]
    fn environment_filter_never_leaks_socle_variables() {
        let r = ProcessRunner::new(PathBuf::from("."), None, vec![]);
        assert!(r.passes_env("PATH"));
        assert!(r.passes_env("AWS_REGION"));
        assert!(r.passes_env("KUBECONFIG"));
        assert!(!r.passes_env("SOCLE_DATABASE_URL"));
        assert!(!r.passes_env("DATABASE_PASSWORD"));
    }
}
