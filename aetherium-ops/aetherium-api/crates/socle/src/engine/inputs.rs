//! Entrées de stack saisies dans la console : variables Terraform et
//! identifiants de fournisseur, conservés chiffrés (voir [`crate::vault`]).
//! Aucune valeur n'est jamais renvoyée : la console n'en voit que l'état.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::json;
use socle_core::CoreError;
use socle_core::names;
use socle_core::operation::{Action, OperationRequest};
use socle_core::rbac::{Permission, Principal};
use socle_core::spec::{InputKind, Spec, Stack, StackInput};

use super::Engine;
use crate::error::{Error, Result};
use crate::model::StoredInput;
use crate::vault::{MAX_VALUE_BYTES, Slot};

/// Entrées d'une stack dans un environnement.
#[derive(Debug, Clone, Serialize)]
pub struct StackInputsView {
    pub stack: String,
    pub environment: String,
    pub vault: VaultStatus,
    pub inputs: Vec<StackInputStatus>,
    /// Valeurs encore enregistrées pour des entrées retirées de la
    /// spécification : plus jamais transmises, à supprimer.
    pub orphans: Vec<OrphanInput>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultStatus {
    /// Une clé est chargée : les valeurs peuvent être enregistrées.
    pub configured: bool,
    /// Empreinte de la clé chargée (jamais la clé).
    pub kid: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InputState {
    /// Enregistrée dans socle, lisible avec la clé du serveur.
    Stored,
    /// Enregistrée, mais illisible sur ce serveur (autre clé, ou aucune) :
    /// à ressaisir.
    Unreadable,
    /// Absente de socle, fournie par l'environnement du serveur.
    Environment,
    Missing,
}

/// État d'une entrée déclarée ; sa valeur n'en fait jamais partie.
#[derive(Debug, Clone, Serialize)]
pub struct StackInputStatus {
    pub name: String,
    pub kind: InputKind,
    /// Variable d'environnement qui portera la valeur.
    pub env: String,
    pub description: Option<String>,
    pub required: bool,
    pub multiline: bool,
    pub state: InputState,
    pub version: Option<i64>,
    pub updated_at: Option<DateTime<Utc>>,
    pub updated_by: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OrphanInput {
    pub name: String,
    pub updated_at: DateTime<Utc>,
    pub updated_by: String,
}

/// Entrées de la stack visée par une opération d'infrastructure.
pub(crate) struct InputCheck {
    /// Valeurs enregistrées et lisibles : transmises au plan par référence.
    pub stored: Vec<String>,
    /// Manques bloquants (porte « variables »).
    pub problems: Vec<String>,
}

fn status(
    name: &str,
    kind: InputKind,
    decl: &StackInput,
    record: Option<&StoredInput>,
    kid: Option<&str>,
) -> StackInputStatus {
    let env = kind.env_name(name);
    let state = match record {
        Some(r) if Some(r.kid.as_str()) == kid => InputState::Stored,
        Some(_) => InputState::Unreadable,
        // L'exécuteur transmet l'environnement du serveur aux outils.
        None if std::env::var_os(&env).is_some() => InputState::Environment,
        None => InputState::Missing,
    };
    StackInputStatus {
        name: name.to_string(),
        kind,
        env,
        description: decl.description.clone(),
        required: decl.required,
        multiline: decl.multiline,
        state,
        version: record.map(|r| r.version),
        updated_at: record.map(|r| r.updated_at),
        updated_by: record.map(|r| r.updated_by.clone()),
    }
}

fn input_resource(stack: &str, environment: &str, name: &str) -> String {
    format!("stack/{stack}/{environment}/{name}")
}

fn no_key() -> Error {
    CoreError::Conflict(
        "aucune clé de chiffrement sur ce serveur (SOCLE_SECRETS_KEY, ou \
         AETHERIUM_SOCLE_SECRETS_KEY pour la passerelle) : rien n'est enregistré en clair"
            .into(),
    )
    .into()
}

fn check_value(name: &str, decl: &StackInput, value: &str) -> Result<()> {
    let problem = if value.is_empty() {
        Some("valeur vide (supprimez-la pour revenir à l'environnement du serveur)".to_string())
    } else if value.len() > MAX_VALUE_BYTES {
        Some(format!(
            "valeur trop longue ({} Kio au plus)",
            MAX_VALUE_BYTES / 1024
        ))
    } else if value.contains('\0') {
        Some("caractère nul refusé".into())
    } else if !decl.multiline && value.contains(['\n', '\r']) {
        Some("une seule ligne attendue".into())
    } else {
        None
    };
    match problem {
        Some(p) => Err(CoreError::invalid(format!("{name} : {p}")).into()),
        None => Ok(()),
    }
}

impl Engine {
    /// La stack, déclarée pour cet environnement.
    fn stack_in<'s>(spec: &'s Spec, stack: &str, environment: &str) -> Result<&'s Stack> {
        let s = spec.stack(stack)?;
        if !s.environments.iter().any(|e| e == environment) {
            return Err(CoreError::invalid(format!(
                "la stack {stack} n'est pas déclarée pour l'environnement {environment}"
            ))
            .into());
        }
        Ok(s)
    }

    fn vault_kid(&self) -> Option<&str> {
        self.vault.cipher().map(|c| c.kid())
    }

    /// Entrées déclarées et leur état : jamais leur valeur.
    pub async fn stack_inputs(
        &self,
        p: &Principal,
        stack: &str,
        environment: &str,
    ) -> Result<StackInputsView> {
        let spec = self.spec();
        self.authorize(&spec, p, Permission::Read, Some(environment), None)?;
        let s = Self::stack_in(&spec, stack, environment)?;
        let stored = self.store.list_stack_inputs(stack, environment).await?;
        let kid = self.vault_kid();
        let inputs = s
            .inputs()
            .map(|(name, kind, decl)| {
                status(
                    name,
                    kind,
                    decl,
                    stored.iter().find(|r| r.name == name),
                    kid,
                )
            })
            .collect();
        let orphans = stored
            .iter()
            .filter(|r| s.input(&r.name).is_none())
            .map(|r| OrphanInput {
                name: r.name.clone(),
                updated_at: r.updated_at,
                updated_by: r.updated_by.clone(),
            })
            .collect();
        Ok(StackInputsView {
            stack: stack.to_string(),
            environment: environment.to_string(),
            vault: VaultStatus {
                configured: kid.is_some(),
                kid: kid.map(str::to_string),
            },
            inputs,
            orphans,
        })
    }

    /// Chiffre et enregistre une valeur (la remplace si elle existe).
    pub async fn set_stack_input(
        &self,
        p: &Principal,
        stack: &str,
        environment: &str,
        name: &str,
        value: &str,
    ) -> Result<StackInputStatus> {
        let spec = self.spec();
        self.authorize(
            &spec,
            p,
            Permission::ManageStackInputs,
            Some(environment),
            None,
        )?;
        let s = Self::stack_in(&spec, stack, environment)?;
        let (kind, decl) = s.input(name).ok_or_else(|| {
            CoreError::not_found(format!("entrée « {name} » de la stack {stack}"))
        })?;
        check_value(name, decl, value)?;
        let cipher = self.vault.cipher().ok_or_else(no_key)?;
        let sealed = cipher
            .seal(
                Slot {
                    stack,
                    environment,
                    name,
                },
                value,
            )
            .map_err(Error::internal)?;
        let draft = StoredInput {
            stack: stack.to_string(),
            environment: environment.to_string(),
            name: name.to_string(),
            kid: sealed.kid.clone(),
            version: 0,
            updated_at: self.now(),
            updated_by: p.id.clone(),
        };
        let audit = self.audit(
            p,
            "stack_input.set",
            &input_resource(stack, environment, name),
            "success",
            json!({
                "stack": stack,
                "environment": environment,
                "name": name,
                "env": kind.env_name(name),
                "kid": sealed.kid,
            }),
        );
        let saved = self.store.put_stack_input(&draft, &sealed, audit).await?;
        Ok(status(name, kind, decl, Some(&saved), Some(cipher.kid())))
    }

    /// Supprime une valeur : la stack revient à l'environnement du serveur.
    /// Une entrée retirée de la spécification reste supprimable.
    pub async fn delete_stack_input(
        &self,
        p: &Principal,
        stack: &str,
        environment: &str,
        name: &str,
    ) -> Result<()> {
        let spec = self.spec();
        self.authorize(
            &spec,
            p,
            Permission::ManageStackInputs,
            Some(environment),
            None,
        )?;
        Self::stack_in(&spec, stack, environment)?;
        if !names::is_valid_tf_variable(name) && !names::is_valid_credential_env(name) {
            return Err(CoreError::invalid(format!("nom d'entrée invalide « {name} »")).into());
        }
        let audit = self.audit(
            p,
            "stack_input.deleted",
            &input_resource(stack, environment, name),
            "success",
            json!({"stack": stack, "environment": environment, "name": name}),
        );
        if self
            .store
            .delete_stack_input(stack, environment, name, audit)
            .await?
        {
            Ok(())
        } else {
            Err(CoreError::not_found(format!(
                "aucune valeur enregistrée pour {name} ({stack} en {environment})"
            ))
            .into())
        }
    }

    /// Entrées de la stack visée par une opération d'infrastructure ; `None`
    /// pour les autres opérations, ou si la stack n'en déclare pas.
    pub(crate) async fn input_check(
        &self,
        spec: &Spec,
        req: &OperationRequest,
    ) -> Result<Option<InputCheck>> {
        let (Action::InfraPlan { stack } | Action::InfraApply { stack, .. }) = &req.action else {
            return Ok(None);
        };
        // Stack inconnue : le planificateur le signale.
        let Ok(s) = spec.stack(stack) else {
            return Ok(None);
        };
        if !s.has_inputs() {
            return Ok(None);
        }
        let environment = req.environment.as_str();
        let stored = self.store.list_stack_inputs(stack, environment).await?;
        let kid = self.vault_kid();
        let mut check = InputCheck {
            stored: Vec::new(),
            problems: Vec::new(),
        };
        for (name, kind, decl) in s.inputs() {
            let st = status(
                name,
                kind,
                decl,
                stored.iter().find(|r| r.name == name),
                kid,
            );
            match st.state {
                InputState::Stored => check.stored.push(st.name),
                InputState::Unreadable if kid.is_none() => check
                    .problems
                    .push(format!("{name} (aucune clé de chiffrement sur ce serveur)")),
                InputState::Unreadable => check.problems.push(format!(
                    "{name} (chiffrée avec une autre clé : à ressaisir)"
                )),
                InputState::Missing if decl.required => {
                    check.problems.push(format!("{name} (à renseigner)"));
                }
                InputState::Missing | InputState::Environment => {}
            }
        }
        Ok(Some(check))
    }
}
