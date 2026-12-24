//! Conteneurs des leurres, pilotés par le CLI Docker ou Podman.
//!
//! Shinra n'agit que sur les conteneurs qu'il a créés, reconnus à leur
//! étiquette [`LABEL`] : les autres conteneurs de l'hôte ne sont ni listés,
//! ni lus, ni supprimés, même si leur identifiant est connu.
//!
//! Un leurre est fait pour être attaqué : il tourne sur un réseau à part, avec
//! des ressources bornées et le moins de droits possible.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::process::Command;

/// Étiquette des conteneurs de Shinra ; sa valeur est le numéro du leurre.
pub const LABEL: &str = "io.aetherium.shinra.honeypot";
const NETWORK: &str = "shinra-honeypots";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
/// Téléchargement de l'image compris.
const CREATE_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_LOG_LINES: u32 = 2_000;

/// Recette d'un leurre conteneurisé.
struct Decoy {
    image: &'static str,
    port: u16,
    env: &'static [(&'static str, &'static str)],
    /// Capacités rendues après `--cap-drop ALL` ; `None` garde celles du
    /// moteur (image dont l'initialisation en a besoin).
    capabilities: Option<&'static [&'static str]>,
    /// Fichier déposé dans le conteneur avant son démarrage.
    config: Option<(&'static str, &'static str)>,
    /// Dossier où les attaquants déposent des fichiers, conservé sur l'hôte.
    drop_dir: Option<&'static str>,
}

fn decoy(kind: &str) -> Option<Decoy> {
    match kind {
        "ssh" => Some(Decoy {
            image: "cowrie/cowrie:3.1",
            port: 2222,
            env: &[("COWRIE_TELNET_ENABLED", "false")],
            capabilities: Some(&[]),
            config: None,
            drop_dir: None,
        }),
        "http" => Some(Decoy {
            image: "nginx:stable-alpine",
            port: 80,
            env: &[],
            capabilities: Some(&["CHOWN", "SETGID", "SETUID"]),
            config: None,
            drop_dir: None,
        }),
        "smb" => Some(Decoy {
            image: "crazymax/samba:4.23.8",
            port: 445,
            // Par défaut l'image n'accepte que les réseaux privés.
            env: &[("TZ", "UTC"), ("SAMBA_HOSTS_ALLOW", "0.0.0.0/0")],
            capabilities: None,
            config: Some((
                "/data/config.yml",
                "share:\n  - name: honeypot\n    path: /samba/honeypot\n    browsable: yes\n    readonly: no\n    guestok: yes\n    veto: no\n",
            )),
            drop_dir: Some("/samba/honeypot"),
        }),
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Container {
    pub id: String,
    pub name: String,
    pub image: String,
    /// État donné par le moteur : `running`, `exited`, `restarting`…
    pub status: String,
    pub created_at: Option<DateTime<Utc>>,
    pub honeypot_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ContainerStats {
    pub cpu_percent: Option<f64>,
    pub memory_bytes: Option<u64>,
    pub memory_limit_bytes: Option<u64>,
    pub network_rx_bytes: Option<u64>,
    pub network_tx_bytes: Option<u64>,
    pub processes: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ContainerManager {
    runtime: String,
    /// Dossier de l'hôte pour les fichiers déposés dans les leurres. Absent :
    /// un volume du moteur, qui évite de les écrire dans un dossier personnel.
    data_dir: Option<PathBuf>,
    /// Images qui remplacent celles par défaut, par type de leurre.
    images: BTreeMap<String, String>,
}

impl ContainerManager {
    pub fn new(
        runtime: Option<String>,
        data_dir: Option<PathBuf>,
        images: BTreeMap<String, String>,
    ) -> Self {
        Self {
            runtime: runtime.unwrap_or_else(|| "docker".to_string()),
            data_dir,
            images,
        }
    }

    /// Vrai si Shinra sait lancer un conteneur pour ce type de leurre.
    pub fn can_provision(kind: &str) -> bool {
        decoy(kind).is_some()
    }

    fn is_podman(&self) -> bool {
        PathBuf::from(&self.runtime)
            .file_stem()
            .is_some_and(|name| name == "podman")
    }

    /// Exécute le CLI ; `Err` porte le motif donné par sa sortie d'erreur.
    async fn run<S: AsRef<OsStr>>(&self, args: &[S], limit: Duration) -> Result<(String, String)> {
        let running = Command::new(&self.runtime)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output();
        let output = tokio::time::timeout(limit, running)
            .await
            .map_err(|_| anyhow::anyhow!("{} n'a pas répondu à temps", self.runtime))?
            .with_context(|| format!("{} est introuvable ou inutilisable", self.runtime))?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        if !output.status.success() {
            bail!("{} : {}", self.runtime, failure_reason(&stderr));
        }
        Ok((stdout, stderr))
    }

    async fn query(&self, args: &[&str]) -> Result<String> {
        let (stdout, _) = self.run(args, COMMAND_TIMEOUT).await?;
        Ok(stdout.trim().to_string())
    }

    /// Crée et démarre le conteneur d'un leurre. S'il ne démarre pas, il est
    /// supprimé : il ne reste rien à nettoyer.
    pub async fn create(&self, kind: &str, honeypot: i64, listen: SocketAddr) -> Result<String> {
        let decoy = decoy(kind).with_context(|| format!("type de leurre inconnu : {kind}"))?;
        self.ensure_network().await?;
        if let (Some(_), Some(dir)) = (decoy.drop_dir, &self.data_dir) {
            // Au mieux : si l'API est dans un conteneur, ce chemin est celui
            // de l'hôte et c'est le moteur qui crée le dossier.
            let _ = tokio::fs::create_dir_all(dir.join(format!("{kind}-{honeypot}"))).await;
        }
        let args = self.create_args(&decoy, kind, honeypot, listen);
        let (stdout, _) = self.run(&args, CREATE_TIMEOUT).await?;
        let id = stdout.trim().to_string();
        if let Err(error) = self.configure_and_start(&id, &decoy).await {
            let _ = self.query(&["rm", "-f", "-v", &id]).await;
            return Err(error);
        }
        Ok(id)
    }

    async fn configure_and_start(&self, id: &str, decoy: &Decoy) -> Result<()> {
        if let Some((path, content)) = decoy.config {
            // `cp` passe par le moteur : l'API peut elle-même tourner dans un
            // conteneur, sans dossier commun avec l'hôte.
            let file = std::env::temp_dir().join(format!("shinra-{}", uuid::Uuid::new_v4()));
            tokio::fs::write(&file, content).await?;
            let target = format!("{id}:{path}");
            let copied = self
                .run(
                    &[OsStr::new("cp"), file.as_os_str(), OsStr::new(&target)],
                    COMMAND_TIMEOUT,
                )
                .await;
            let _ = tokio::fs::remove_file(&file).await;
            copied?;
        }
        self.query(&["start", id]).await.map(|_| ())
    }

    fn create_args(
        &self,
        decoy: &Decoy,
        kind: &str,
        honeypot: i64,
        listen: SocketAddr,
    ) -> Vec<String> {
        let mut args: Vec<String> = vec![
            "create".into(),
            format!("--name=shinra-{kind}-{honeypot}"),
            format!("--label={LABEL}={honeypot}"),
            format!("--network={NETWORK}"),
            format!("--publish={listen}:{}", decoy.port),
            "--restart=unless-stopped".into(),
            "--security-opt=no-new-privileges".into(),
            "--memory=256m".into(),
            "--cpus=0.5".into(),
            "--pids-limit=256".into(),
        ];
        if !self.is_podman() {
            args.extend([
                "--log-driver=json-file".into(),
                "--log-opt=max-size=10m".into(),
                "--log-opt=max-file=3".into(),
            ]);
        }
        if let Some(capabilities) = decoy.capabilities {
            args.push("--cap-drop=ALL".into());
            args.extend(capabilities.iter().map(|c| format!("--cap-add={c}")));
        }
        for (key, value) in decoy.env {
            args.push(format!("--env={key}={value}"));
        }
        if let Some(target) = decoy.drop_dir {
            let source = match &self.data_dir {
                Some(dir) => {
                    let folder = dir.join(format!("{kind}-{honeypot}"));
                    folder.display().to_string()
                }
                None => format!("shinra-{kind}-{honeypot}"),
            };
            args.push(format!("--volume={source}:{target}"));
        }
        args.push(
            self.images
                .get(kind)
                .cloned()
                .unwrap_or_else(|| decoy.image.to_string()),
        );
        args
    }

    /// Réseau réservé aux leurres : ils ne voient ni les autres conteneurs de
    /// l'hôte, ni les autres leurres.
    async fn ensure_network(&self) -> Result<()> {
        if self.query(&["network", "inspect", NETWORK]).await.is_ok() {
            return Ok(());
        }
        let isolation = if self.is_podman() {
            "--opt=isolate=true"
        } else {
            "--opt=com.docker.network.bridge.enable_icc=false"
        };
        let created = self
            .query(&["network", "create", isolation, NETWORK])
            .await
            .map(|_| ());
        // Créé entre-temps par une autre requête : rien à faire.
        if created.is_err() && self.query(&["network", "inspect", NETWORK]).await.is_ok() {
            return Ok(());
        }
        created
    }

    /// Conteneurs de Shinra, arrêtés compris.
    pub async fn list(&self) -> Result<Vec<Container>> {
        let label = format!("--filter=label={LABEL}");
        let mut ids = self.query(&["ps", "-aq", "--no-trunc", &label]).await?;
        // Leurres créés avant l'ajout de l'étiquette ; `inspect` vérifie le nom.
        ids.push('\n');
        ids.push_str(
            &self
                .query(&["ps", "-aq", "--no-trunc", "--filter=name=shinra-"])
                .await?,
        );
        let mut ids: Vec<&str> = ids.lines().filter(|id| !id.is_empty()).collect();
        ids.sort_unstable();
        ids.dedup();
        self.inspect(&ids).await
    }

    /// Conteneur de Shinra portant cet identifiant ou ce nom.
    pub async fn find(&self, id: &str) -> Result<Option<Container>> {
        if !is_container_id(id) {
            return Ok(None);
        }
        match self.inspect(&[id]).await {
            Ok(found) => Ok(found.into_iter().next()),
            Err(error) if error.to_string().to_lowercase().contains("no such") => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn inspect(&self, ids: &[&str]) -> Result<Vec<Container>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let format = format!(
            "--format={{{{.Id}}}}\t{{{{.Name}}}}\t{{{{.Config.Image}}}}\t{{{{.State.Status}}}}\t\
             {{{{json .Created}}}}\t{{{{index .Config.Labels \"{LABEL}\"}}}}"
        );
        let args = [&["container", "inspect", format.as_str()], ids].concat();
        Ok(self
            .query(&args)
            .await?
            .lines()
            .filter_map(parse_inspect)
            .collect())
    }

    /// Arrête et supprime un conteneur de Shinra. `false` : cet identifiant
    /// ne désigne aucun conteneur créé par Shinra, rien n'a été touché.
    pub async fn remove(&self, id: &str) -> Result<bool> {
        let Some(container) = self.find(id).await? else {
            return Ok(false);
        };
        self.query(&["rm", "-f", "-v", &container.id]).await?;
        Ok(true)
    }

    pub async fn stats(&self, container: &Container) -> Result<ContainerStats> {
        let raw = self
            .query(&[
                "stats",
                "--no-stream",
                "--format={{.CPUPerc}}\t{{.MemUsage}}\t{{.NetIO}}\t{{.PIDs}}",
                &container.id,
            ])
            .await?;
        Ok(parse_stats(&raw))
    }

    /// Dernières lignes des deux sorties du conteneur, dans l'ordre.
    pub async fn logs(&self, container: &Container, tail: u32) -> Result<String> {
        let tail = format!("--tail={}", tail.clamp(1, MAX_LOG_LINES));
        let args = ["logs", "--timestamps", &tail, &container.id];
        let (stdout, stderr) = self.run(&args, COMMAND_TIMEOUT).await?;
        Ok(merge_logs(&stdout, &stderr))
    }
}

/// Motif d'un échec du CLI : la première ligne d'erreur, la suivante ne fait
/// souvent que répéter l'identifiant du conteneur.
fn failure_reason(stderr: &str) -> &str {
    let mut lines = stderr
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.contains("--help"));
    let line = lines
        .clone()
        .find(|line| line.contains("Error"))
        .or_else(|| lines.next_back())
        .unwrap_or("échec sans message");
    line.trim_start_matches("docker: ")
        .trim_start_matches("Error response from daemon: ")
        .trim_start_matches("Error: ")
}

fn is_container_id(id: &str) -> bool {
    id.len() <= 128
        && id.starts_with(|c: char| c.is_ascii_alphanumeric())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn parse_inspect(line: &str) -> Option<Container> {
    let mut fields = line.split('\t');
    let id = fields.next()?.to_string();
    let name = fields.next()?.trim_start_matches('/').to_string();
    let image = fields.next()?.to_string();
    let status = fields.next()?.to_string();
    let created_at = serde_json::from_str(fields.next()?).ok();
    let label = fields.next().unwrap_or_default().trim();
    let honeypot_id = if label.is_empty() || label == "<no value>" {
        // Ancien leurre : reconnu à son nom exact.
        Some(legacy_honeypot(&name)?)
    } else {
        label.parse().ok()
    };
    Some(Container {
        id,
        name,
        image,
        status,
        created_at,
        honeypot_id,
    })
}

/// Numéro du leurre d'un conteneur nommé `shinra-<type>-<numéro>`.
fn legacy_honeypot(name: &str) -> Option<i64> {
    let (kind, number) = name.strip_prefix("shinra-")?.split_once('-')?;
    decoy(kind)?;
    number.parse().ok()
}

fn parse_stats(raw: &str) -> ContainerStats {
    let mut fields = raw.trim().split('\t');
    let mut next = || fields.next().unwrap_or_default();
    let cpu_percent = next().trim_end_matches('%').trim().parse().ok();
    let pair = |field: &str| {
        let (a, b) = field.split_once('/').unwrap_or((field, ""));
        (parse_size(a), parse_size(b))
    };
    let (memory_bytes, memory_limit_bytes) = pair(next());
    let (network_rx_bytes, network_tx_bytes) = pair(next());
    ContainerStats {
        cpu_percent,
        memory_bytes,
        memory_limit_bytes,
        network_rx_bytes,
        network_tx_bytes,
        processes: next().trim().parse().ok(),
    }
}

/// `1.5kB`, `45.3MiB`, `0B`… en octets.
fn parse_size(text: &str) -> Option<u64> {
    let text = text.trim();
    let digits = text.find(|c: char| !c.is_ascii_digit() && c != '.')?;
    let (number, unit) = text.split_at(digits);
    let factor: f64 = match unit.trim() {
        "B" => 1.0,
        "kB" | "KB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        "TB" => 1e12,
        "KiB" => 1024.0,
        "MiB" => 1024.0 * 1024.0,
        "GiB" => 1024.0 * 1024.0 * 1024.0,
        "TiB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((number.parse::<f64>().ok()? * factor).round() as u64)
}

/// Réunit les deux sorties d'un conteneur, chaque ligne étant précédée de son
/// horodatage RFC 3339.
fn merge_logs(stdout: &str, stderr: &str) -> String {
    let mut lines: Vec<&str> = stdout.lines().chain(stderr.lines()).collect();
    lines.sort_by_key(|line| line.split_whitespace().next().unwrap_or_default());
    lines.join("\n")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn manager(runtime: &str) -> ContainerManager {
        ContainerManager::new(
            Some(runtime.to_string()),
            None,
            BTreeMap::from([("http".to_string(), "registre/leurre:1".to_string())]),
        )
    }

    fn args(runtime: &str, kind: &str) -> Vec<String> {
        manager(runtime).create_args(
            &decoy(kind).unwrap(),
            kind,
            7,
            "127.0.0.1:2222".parse().unwrap(),
        )
    }

    #[test]
    fn decoys_are_labelled_isolated_and_bounded() {
        let args = args("docker", "ssh");
        for expected in [
            "--name=shinra-ssh-7",
            "--label=io.aetherium.shinra.honeypot=7",
            "--network=shinra-honeypots",
            "--publish=127.0.0.1:2222:2222",
            "--security-opt=no-new-privileges",
            "--cap-drop=ALL",
            "--memory=256m",
            "--pids-limit=256",
            "--log-opt=max-size=10m",
        ] {
            assert!(
                args.iter().any(|a| a == expected),
                "{expected} absent de {args:?}"
            );
        }
        assert_eq!(args.last().unwrap(), "cowrie/cowrie:3.1");
    }

    #[test]
    fn images_can_be_replaced_and_podman_keeps_its_log_driver() {
        assert_eq!(args("docker", "http").last().unwrap(), "registre/leurre:1");
        let podman = args("/usr/bin/podman", "ssh");
        assert!(!podman.iter().any(|a| a.starts_with("--log")));
    }

    #[test]
    fn dropped_files_go_to_a_volume_or_to_the_chosen_folder() {
        let volume = "--volume=shinra-smb-7:/samba/honeypot";
        assert!(args("docker", "smb").iter().any(|a| a == volume));
        let chosen = ContainerManager::new(None, Some("/srv/leurres".into()), BTreeMap::new());
        let listen = "0.0.0.0:445".parse().unwrap();
        let args = chosen.create_args(&decoy("smb").unwrap(), "smb", 7, listen);
        let folder = PathBuf::from("/srv/leurres").join("smb-7");
        let bind = format!("--volume={}:/samba/honeypot", folder.display());
        assert!(args.contains(&bind), "{args:?}");
    }

    #[test]
    fn only_containers_created_by_shinra_are_recognised() {
        let line = |name: &str, label: &str| {
            format!("abc\t/{name}\timg\trunning\t\"2026-12-19T10:00:00.5Z\"\t{label}")
        };
        let ours = parse_inspect(&line("shinra-ssh-3", "3")).unwrap();
        assert_eq!(ours.honeypot_id, Some(3));
        assert_eq!(ours.status, "running");
        assert_eq!(
            ours.created_at.unwrap().to_rfc3339(),
            "2026-12-19T10:00:00.500+00:00"
        );
        // Créé avant l'ajout de l'étiquette.
        assert_eq!(
            parse_inspect(&line("shinra-smb-12", ""))
                .unwrap()
                .honeypot_id,
            Some(12)
        );
        for foreign in ["mongodb", "shinra", "shinra-ssh-x", "mon-shinra-ssh-3"] {
            assert!(parse_inspect(&line(foreign, "")).is_none(), "{foreign}");
            assert!(
                parse_inspect(&line(foreign, "<no value>")).is_none(),
                "{foreign}"
            );
        }
    }

    #[test]
    fn identifiers_cannot_become_options() {
        assert!(is_container_id("shinra-ssh-3"));
        assert!(is_container_id(&"a".repeat(64)));
        for refused in [
            "",
            "-f",
            "--all",
            "a b",
            "a;b",
            "../x",
            "é",
            &"a".repeat(129),
        ] {
            assert!(!is_container_id(refused), "{refused}");
        }
    }

    #[test]
    fn stats_are_read_from_the_cli_output() {
        assert_eq!(
            parse_stats("12.50%\t45.5MiB / 7.6GiB\t1.2kB / 0B\t3"),
            ContainerStats {
                cpu_percent: Some(12.5),
                memory_bytes: Some(47_710_208),
                memory_limit_bytes: Some(8_160_437_862),
                network_rx_bytes: Some(1200),
                network_tx_bytes: Some(0),
                processes: Some(3),
            }
        );
        // Valeur absente ou illisible : inconnue, jamais zéro.
        assert_eq!(
            parse_stats("--\t-- / --\t--\t--"),
            ContainerStats {
                cpu_percent: None,
                memory_bytes: None,
                memory_limit_bytes: None,
                network_rx_bytes: None,
                network_tx_bytes: None,
                processes: None,
            }
        );
    }

    #[test]
    fn failures_keep_the_useful_line() {
        let docker = "Error response from daemon: Bind for 127.0.0.1:80 failed: port is already \
                      allocated\nError: failed to start containers: 3313b07aee86\n";
        assert_eq!(
            failure_reason(docker),
            "Bind for 127.0.0.1:80 failed: port is already allocated"
        );
        let create = "Unable to find image 'x:1' locally\ndocker: Error response from daemon: \
                      pull access denied for x\n\nRun 'docker create --help' for more information";
        assert_eq!(failure_reason(create), "pull access denied for x");
        assert_eq!(failure_reason("a\nb\n"), "b");
        assert_eq!(failure_reason(""), "échec sans message");
    }

    #[test]
    fn both_outputs_are_merged_in_order() {
        let stdout = "2026-12-19T10:00:00.1Z a\n2026-12-19T10:00:00.3Z c\n";
        let stderr = "2026-12-19T10:00:00.2Z b\n";
        let merged = merge_logs(stdout, stderr);
        let order: Vec<&str> = merged.lines().map(|l| &l[l.len() - 1..]).collect();
        assert_eq!(order, ["a", "b", "c"]);
    }
}
