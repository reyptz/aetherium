//! Processus enfants : arrêt demandé, délai, et arrêt de toute la
//! descendance (un `terraform` ou un `ansible-playbook` lance ses propres
//! processus, qu'un simple `kill` laisserait vivre).

use std::io;
use std::pin::Pin;
use std::process::ExitStatus;
use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncBufReadExt};
use tokio::process::{Child, Command};

use super::StopSignal;

/// Délai entre la demande d'arrêt et l'arrêt forcé.
const GRACE: Duration = Duration::from_secs(30);
/// Terraform et OpenTofu doivent pouvoir écrire leur état et rendre leur verrou.
const GRACE_TERRAFORM: Duration = Duration::from_secs(300);
/// Un petit-fils détaché peut garder la sortie ouverte après la fin du programme.
const DRAIN: Duration = Duration::from_secs(5);
/// Au-delà, le reste de la ligne est ignoré (barres de progression, JSON…).
const MAX_RAW_LINE: usize = 16 * 1024;

pub(super) enum End {
    Exited(ExitStatus),
    TimedOut,
    Stopped,
}

pub(super) fn grace_for(program: &str) -> Duration {
    match program {
        "terraform" | "tofu" => GRACE_TERRAFORM,
        _ => GRACE,
    }
}

/// Processus enfant dans son propre groupe ; tout le groupe est arrêté si la
/// valeur est abandonnée avant la fin.
pub(super) struct ProcessGroup {
    pub child: Child,
    pid: Option<u32>,
    ended: bool,
}

impl ProcessGroup {
    pub fn spawn(cmd: &mut Command) -> io::Result<Self> {
        // Hors du groupe du terminal : Ctrl-C est traité par socle, qui
        // choisit d'interrompre proprement.
        #[cfg(unix)]
        cmd.process_group(0);
        #[cfg(windows)]
        cmd.creation_flags(0x0000_0200); // CREATE_NEW_PROCESS_GROUP
        let child = cmd.spawn()?;
        Ok(Self {
            pid: child.id(),
            child,
            ended: false,
        })
    }

    /// Attend la fin du programme en consommant ses sorties (`output`), avec
    /// délai et demande d'arrêt.
    pub async fn wait(
        &mut self,
        mut output: Pin<&mut (dyn Future<Output = ()> + Send)>,
        timeout: Duration,
        grace: Duration,
        stop: &StopSignal,
    ) -> io::Result<End> {
        let deadline = tokio::time::sleep(timeout);
        tokio::pin!(deadline);
        let mut drained = false;
        let end = loop {
            tokio::select! {
                () = &mut output, if !drained => drained = true,
                status = self.child.wait() => {
                    self.ended = true;
                    break End::Exited(status?);
                }
                () = &mut deadline => break End::TimedOut,
                _ = stop.stopped() => break End::Stopped,
            }
        };
        if !matches!(end, End::Exited(_)) {
            let terminate = self.terminate(grace);
            tokio::pin!(terminate);
            loop {
                tokio::select! {
                    () = &mut output, if !drained => drained = true,
                    () = &mut terminate => break,
                }
            }
        }
        if !drained {
            let _ = tokio::time::timeout(DRAIN, output).await;
        }
        Ok(end)
    }

    /// Demande l'arrêt (SIGINT), puis force après `grace`.
    async fn terminate(&mut self, grace: Duration) {
        #[cfg(unix)]
        if let Some(pid) = self.pid {
            signal_group(pid, rustix::process::Signal::INT);
            let _ = tokio::time::timeout(grace, self.child.wait()).await;
            // Le programme a pu finir en laissant des descendants.
            signal_group(pid, rustix::process::Signal::KILL);
        }
        #[cfg(windows)]
        if let Some(pid) = self.pid {
            // Windows n'a pas d'équivalent fiable de SIGINT hors console.
            let _ = grace;
            let _ = taskkill(pid).status().await;
        }
        let _ = self.child.kill().await;
        self.ended = true;
    }
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        if self.ended {
            return;
        }
        let Some(pid) = self.pid else { return };
        #[cfg(unix)]
        signal_group(pid, rustix::process::Signal::KILL);
        #[cfg(windows)]
        let _ = taskkill(pid).spawn();
    }
}

#[cfg(unix)]
fn signal_group(pid: u32, signal: rustix::process::Signal) {
    if let Some(pid) = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process_group(pid, signal);
    }
}

#[cfg(windows)]
fn taskkill(pid: u32) -> Command {
    let mut cmd = Command::new("taskkill");
    cmd.args(["/PID", &pid.to_string(), "/T", "/F"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    cmd
}

/// Ligne suivante, sans supposer de l'UTF-8 ni une longueur raisonnable.
/// `None` en fin de flux ou sur erreur de lecture.
pub(super) async fn next_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> Option<String> {
    let mut line: Vec<u8> = Vec::new();
    let mut started = false;
    loop {
        let available = reader.fill_buf().await.ok()?;
        if available.is_empty() {
            if !started {
                return None;
            }
            break;
        }
        started = true;
        let newline = available.iter().position(|b| *b == b'\n');
        let chunk = &available[..newline.unwrap_or(available.len())];
        let room = MAX_RAW_LINE.saturating_sub(line.len());
        line.extend_from_slice(&chunk[..chunk.len().min(room)]);
        let used = chunk.len() + usize::from(newline.is_some());
        reader.consume(used);
        if newline.is_some() {
            break;
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Some(String::from_utf8_lossy(&line).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lines_survive_bad_utf8_and_excessive_length() {
        let mut raw = b"d\xe9but\r\n".to_vec();
        raw.extend(std::iter::repeat_n(b'x', MAX_RAW_LINE * 3));
        raw.extend(b"\n\nfin");
        let mut reader = tokio::io::BufReader::new(raw.as_slice());
        assert_eq!(
            next_line(&mut reader).await.as_deref(),
            Some("d\u{fffd}but")
        );
        assert_eq!(
            next_line(&mut reader).await.map(|l| l.len()),
            Some(MAX_RAW_LINE)
        );
        assert_eq!(next_line(&mut reader).await.as_deref(), Some(""));
        assert_eq!(next_line(&mut reader).await.as_deref(), Some("fin"));
        assert_eq!(next_line(&mut reader).await, None);
    }
}
