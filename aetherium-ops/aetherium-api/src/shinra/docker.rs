//! Gestion des conteneurs honeypots via le CLI Docker/Podman
//! (port de `container_manager.py`, sans dépendance SDK).

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::Value;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::process::Command;

#[derive(Debug, Clone)]
pub struct ContainerManager {
    runtime: String,
    data_dir: PathBuf,
}

#[derive(Debug, Deserialize)]
struct DockerStats {
    #[serde(rename = "cpu_stats")]
    cpu_stats: Option<Value>,
    #[serde(rename = "memory_stats")]
    memory_stats: Option<Value>,
    networks: Option<std::collections::BTreeMap<String, Value>>,
}

impl ContainerManager {
    pub fn new(runtime: Option<String>, data_dir: PathBuf) -> Self {
        Self {
            runtime: runtime.unwrap_or_else(|| "docker".to_string()),
            data_dir,
        }
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::new(&self.runtime);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    async fn output(&self, args: &[&str]) -> Result<String> {
        let out = self
            .cmd()
            .args(args)
            .output()
            .await
            .with_context(|| format!("{} {}", self.runtime, args.join(" ")))?;
        if !out.status.success() {
            bail!(
                "{} a échoué : {}",
                self.runtime,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    /// `docker run -d` paramétré par type de leurre. Retourne l'ID du conteneur.
    pub async fn create(&self, kind: &str, name: &str, port: u16, network: &str) -> Result<String> {
        let (image, container_port, envs, volumes): (&str, &str, Vec<(&str, &str)>, Vec<String>) =
            match kind.to_ascii_lowercase().as_str() {
                "smb" => (
                    "crazymax/samba:latest",
                    "445",
                    vec![
                        ("TZ", "UTC"),
                        ("SMB_WORKGROUP", "WORKGROUP"),
                        ("SMB_SHARE", "honeypot"),
                        ("SMB_SHARE_PATH", "/data"),
                    ],
                    vec![format!("{}:/data:rw", self.data_dir.display())],
                ),
                "ssh" => (
                    "dtagdevsec/cowrie:latest",
                    "2222",
                    vec![("COWRIE_TELNET_ENABLED", "false")],
                    Vec::new(),
                ),
                "http" => ("honeypot/honeytrap:latest", "80", Vec::new(), Vec::new()),
                other => bail!("type de honeypot inconnu : {other}"),
            };

        let mut args: Vec<String> = vec![
            "run".into(),
            "-d".into(),
            "--name".into(),
            name.to_string(),
            "--network".into(),
            network.to_string(),
            "-p".into(),
            format!("{port}:{container_port}"),
        ];
        for (k, v) in envs {
            args.push("-e".into());
            args.push(format!("{k}={v}"));
        }
        for v in volumes {
            args.push("-v".into());
            args.push(v);
        }
        args.push(image.to_string());

        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.output(&arg_refs)
            .await
            .map(|id| id.chars().take(64).collect())
    }

    pub async fn stop(&self, container_id: &str) -> Result<()> {
        self.output(&["stop", container_id]).await.map(|_| ())
    }

    pub async fn remove(&self, container_id: &str, force: bool) -> Result<()> {
        let flag = if force { "-f" } else { "" };
        self.output(&["rm", flag, container_id]).await.map(|_| ())
    }

    pub async fn stats(&self, container_id: &str) -> Result<Value> {
        let raw = self
            .output(&[
                "stats",
                "--no-stream",
                "--format",
                "{{json .}}",
                container_id,
            ])
            .await?;
        let parsed: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
        let stats: Option<DockerStats> = serde_json::from_value(parsed.clone()).ok();
        let cpu = stats
            .as_ref()
            .and_then(|s| s.cpu_stats.as_ref())
            .and_then(|c| c.pointer("/cpu_usage/total_usage"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let mem = stats
            .as_ref()
            .and_then(|s| s.memory_stats.as_ref())
            .and_then(|m| m.get("usage"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let (rx, tx) = stats
            .as_ref()
            .and_then(|s| s.networks.as_ref())
            .and_then(|n| n.values().next())
            .map(|net| {
                (
                    net.get("rx_bytes").and_then(Value::as_u64).unwrap_or(0),
                    net.get("tx_bytes").and_then(Value::as_u64).unwrap_or(0),
                )
            })
            .unwrap_or((0, 0));
        Ok(serde_json::json!({
            "container_id": container_id,
            "cpu_usage": cpu,
            "memory_usage": mem,
            "network_rx": rx,
            "network_tx": tx,
        }))
    }

    pub async fn logs(&self, container_id: &str, tail: u32) -> Result<String> {
        self.output(&["logs", "--tail", &tail.to_string(), container_id])
            .await
    }

    /// Conteneurs dont le nom contient un mot-clé de leurre.
    pub async fn list_honeypots(&self) -> Result<Vec<Value>> {
        let raw = self
            .output(&["ps", "-a", "--format", "{{json .}}"])
            .await
            .unwrap_or_default();
        let keywords = ["honeypot", "cowrie", "samba", "honeytrap", "shinra"];
        let mut out = Vec::new();
        for line in raw.lines() {
            let Ok(entry) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let name = entry
                .get("Names")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_lowercase();
            if keywords.iter().any(|k| name.contains(k)) {
                out.push(serde_json::json!({
                    "id": entry.get("ID").and_then(Value::as_str).unwrap_or(""),
                    "name": entry.get("Names").and_then(Value::as_str).unwrap_or(""),
                    "status": entry.get("Status").and_then(Value::as_str).unwrap_or(""),
                    "image": entry.get("Image").and_then(Value::as_str).unwrap_or(""),
                }));
            }
        }
        Ok(out)
    }

    /// Supprime les leurres plus vieux que `max_age_hours`.
    pub async fn cleanup_old(&self, max_age_hours: u64) -> Result<usize> {
        let raw = self
            .output(&[
                "ps",
                "-a",
                "--filter",
                "name=honeypot",
                "--format",
                "{{.ID}} {{.CreatedAt}}",
            ])
            .await
            .unwrap_or_default();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut removed = 0usize;
        for line in raw.lines() {
            let mut parts = line.split_whitespace();
            let (Some(id), Some(created)) = (parts.next(), parts.next()) else {
                continue;
            };
            // Format Docker : "2026-12-19 10:00:00 +0000 UTC"
            let Ok(dt) = chrono::DateTime::parse_from_str(
                &format!("{created} +0000"),
                "%Y-%m-%d %H:%M:%S %z",
            ) else {
                continue;
            };
            if now.saturating_sub(dt.timestamp() as u64) > max_age_hours * 3600
                && self.remove(id, true).await.is_ok()
            {
                removed += 1;
            }
        }
        Ok(removed)
    }
}
