//! Configuration, lue dans l'environnement. Toute valeur illisible empêche
//! l'agent de démarrer : une surveillance mal réglée doit se voir.

use std::{env, fs};

use anyhow::{bail, ensure, Context, Result};
use reqwest::Url;

/// La clé côté noyau fait 256 octets, séparateur et zéro final compris.
const MAX_PATH: usize = 254;
const MAX_WATCHES: usize = 256;

/// Chemin surveillé, rattaché ou non à un leurre déclaré dans l'API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watch {
    pub path: String,
    pub honeypot_id: Option<i64>,
}

pub struct Config {
    pub api: Url,
    pub token: String,
    pub watches: Vec<Watch>,
    /// Actions suspectes d'un même processus, dans un leurre, avant de le tuer.
    /// `None`, par défaut : l'agent observe et ne tue rien.
    pub kill_threshold: Option<u32>,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        Self::read(|name| env::var(name).ok().filter(|v| !v.trim().is_empty()))
    }

    fn read(var: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let api = var("SHINRA_AGENT_API_URL").unwrap_or_else(|| "http://127.0.0.1:8080".into());
        let api = parse_api(&api, flag(&var, "SHINRA_AGENT_ALLOW_HTTP")?)?;

        let token = match (
            var("SHINRA_AGENT_TOKEN_FILE"),
            var("AETHERIUM_SHINRA_AGENT_TOKEN"),
        ) {
            (Some(path), _) => fs::read_to_string(&path)
                .with_context(|| format!("jeton illisible : {path}"))?
                .trim()
                .to_owned(),
            (None, Some(token)) => token.trim().to_owned(),
            (None, None) => bail!(
                "jeton absent : AETHERIUM_SHINRA_AGENT_TOKEN (le même que celui de l'API) \
                 ou SHINRA_AGENT_TOKEN_FILE"
            ),
        };
        ensure!(!token.is_empty(), "le jeton de l'agent est vide");

        let watches = parse_watches(&var("SHINRA_AGENT_WATCH").unwrap_or_default())?;
        let kill_threshold = flag(&var, "SHINRA_AGENT_KILL")?
            .then(|| parse_threshold(&var))
            .transpose()?;
        Ok(Self {
            api,
            token,
            watches,
            kill_threshold,
        })
    }
}

fn flag(var: &impl Fn(&str) -> Option<String>, name: &str) -> Result<bool> {
    match var(name).as_deref().map(str::trim) {
        None | Some("false" | "0") => Ok(false),
        Some("true" | "1") => Ok(true),
        Some(other) => bail!("{name} : « {other} » n'est ni true ni false"),
    }
}

fn parse_api(value: &str, allow_http: bool) -> Result<Url> {
    let base = Url::parse(value.trim()).context("SHINRA_AGENT_API_URL invalide")?;
    let local = matches!(base.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    match base.scheme() {
        "https" => {}
        "http" if local || allow_http => {}
        "http" => bail!(
            "SHINRA_AGENT_API_URL en http vers une autre machine : le jeton circulerait en clair. \
             Utilisez https, ou SHINRA_AGENT_ALLOW_HTTP=true sur un réseau déjà chiffré"
        ),
        other => bail!("SHINRA_AGENT_API_URL : schéma « {other} » non géré"),
    }
    let root = base.as_str().trim_end_matches('/');
    Url::parse(&format!("{root}/api/v1/shinra/")).context("SHINRA_AGENT_API_URL invalide")
}

/// `/chemin` ou `/chemin=<n° du leurre>`, séparés par des virgules.
fn parse_watches(value: &str) -> Result<Vec<Watch>> {
    let mut watches = Vec::new();
    for entry in value.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (path, honeypot_id) = match entry.rsplit_once('=') {
            Some((path, id)) => {
                let id = id.parse().with_context(|| {
                    format!("SHINRA_AGENT_WATCH : numéro de leurre invalide dans « {entry} »")
                })?;
                (path, Some(id))
            }
            None => (entry, None),
        };
        let path = path.trim_end_matches('/');
        ensure!(
            path.starts_with('/') && path.len() <= MAX_PATH,
            "SHINRA_AGENT_WATCH : « {entry} » n'est pas un chemin absolu de {MAX_PATH} octets au plus \
             (la racine n'est pas acceptée)"
        );
        watches.push(Watch {
            path: path.into(),
            honeypot_id,
        });
    }
    ensure!(
        watches.len() <= MAX_WATCHES,
        "SHINRA_AGENT_WATCH : {MAX_WATCHES} chemins au plus"
    );
    Ok(watches)
}

fn parse_threshold(var: &impl Fn(&str) -> Option<String>) -> Result<u32> {
    let threshold = match var("SHINRA_AGENT_KILL_THRESHOLD") {
        Some(value) => value
            .trim()
            .parse()
            .context("SHINRA_AGENT_KILL_THRESHOLD invalide")?,
        None => 3,
    };
    // 0 désactiverait en silence ce que SHINRA_AGENT_KILL vient d'activer.
    ensure!(
        threshold > 0,
        "SHINRA_AGENT_KILL_THRESHOLD doit valoir au moins 1"
    );
    Ok(threshold)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(vars: &[(&str, &str)]) -> Result<Config> {
        Config::read(|name| {
            vars.iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| v.to_string())
        })
    }

    const TOKEN: (&str, &str) = ("AETHERIUM_SHINRA_AGENT_TOKEN", "jeton-de-test");

    #[test]
    fn killing_is_off_unless_asked() {
        let threshold = |vars: &[(&str, &str)]| {
            config(&[&[TOKEN], vars].concat()).map(|config| config.kill_threshold)
        };
        let on = ("SHINRA_AGENT_KILL", "true");
        assert_eq!(threshold(&[]).unwrap(), None);
        // Un seuil sans l'activation ne tue rien.
        assert_eq!(
            threshold(&[("SHINRA_AGENT_KILL_THRESHOLD", "1")]).unwrap(),
            None
        );
        assert_eq!(threshold(&[on]).unwrap(), Some(3));
        assert!(threshold(&[("SHINRA_AGENT_KILL", "peut-être")]).is_err());
        assert!(threshold(&[on, ("SHINRA_AGENT_KILL_THRESHOLD", "0")]).is_err());
    }

    #[test]
    fn the_default_api_is_local() {
        let api = config(&[TOKEN]).unwrap().api;
        assert_eq!(api.as_str(), "http://127.0.0.1:8080/api/v1/shinra/");
    }

    #[test]
    fn the_token_is_required_and_never_sent_in_clear_to_another_host() {
        assert!(config(&[]).is_err());
        let remote = ("SHINRA_AGENT_API_URL", "http://api.example:8080");
        assert!(config(&[TOKEN, remote]).is_err());
        assert!(config(&[TOKEN, remote, ("SHINRA_AGENT_ALLOW_HTTP", "true")]).is_ok());
        assert!(config(&[TOKEN, ("SHINRA_AGENT_API_URL", "https://api.example/")]).is_ok());
    }

    #[test]
    fn watches_are_absolute_paths_with_an_optional_honeypot() {
        let watches = parse_watches("/srv/leurres/ssh/=3, /etc/faux.conf").unwrap();
        assert_eq!(
            watches[0],
            Watch {
                path: "/srv/leurres/ssh".into(),
                honeypot_id: Some(3)
            }
        );
        assert_eq!(
            watches[1],
            Watch {
                path: "/etc/faux.conf".into(),
                honeypot_id: None
            }
        );
        for invalid in ["/", "srv/leurre", "/srv/x=trois"] {
            assert!(parse_watches(invalid).is_err(), "{invalid}");
        }
    }
}
