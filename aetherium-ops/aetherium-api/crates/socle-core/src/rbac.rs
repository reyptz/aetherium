//! Contrôle d'accès par rôles, porté par les équipes et restreint par
//! environnement et par service. Les liaisons sont déclarées dans
//! `socle.yaml` (section `access`), donc versionnées et revues comme du code.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::spec::Spec;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Lecture seule.
    Viewer,
    /// Lecture + journal d'audit et rapports de conformité.
    Auditor,
    /// Exploitation courante : retours arrière, sauvegardes, runbooks,
    /// incidents, maintenance, correctifs.
    Operator,
    /// Livraison : déploiements, mise à l'échelle, enregistrement de releases.
    Deployer,
    /// Approbation des changements (principe des quatre yeux).
    Approver,
    /// Administration complète.
    Admin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    Read,
    Audit,
    RegisterRelease,
    Deploy,
    Rollback,
    Scale,
    InfraPlan,
    InfraApply,
    Backup,
    Restore,
    Patch,
    Runbook,
    Approve,
    ManageIncidents,
    ManageMaintenance,
    /// Saisie des variables et identifiants des stacks (conservés chiffrés).
    /// Réservée aux administrateurs : ces valeurs pilotent `infra apply`.
    ManageStackInputs,
    Admin,
}

impl Role {
    pub fn grants(self, p: Permission) -> bool {
        use Permission as P;
        match self {
            Role::Admin => true,
            Role::Viewer => matches!(p, P::Read),
            Role::Auditor => matches!(p, P::Read | P::Audit),
            Role::Operator => matches!(
                p,
                P::Read
                    | P::Rollback
                    | P::Backup
                    | P::Runbook
                    | P::Patch
                    | P::ManageIncidents
                    | P::ManageMaintenance
                    | P::InfraPlan
            ),
            Role::Deployer => matches!(
                p,
                P::Read
                    | P::RegisterRelease
                    | P::Deploy
                    | P::Rollback
                    | P::Scale
                    | P::Backup
                    | P::Runbook
                    | P::ManageIncidents
                    | P::InfraPlan
            ),
            Role::Approver => matches!(p, P::Read | P::Audit | P::Approve | P::ManageIncidents),
        }
    }

    pub const ALL: [Role; 6] = [
        Role::Viewer,
        Role::Auditor,
        Role::Operator,
        Role::Deployer,
        Role::Approver,
        Role::Admin,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    /// Utilisateur authentifié par le fournisseur d'identité (OIDC).
    User,
    /// Jeton d'API (CI, automatisations).
    Token,
    /// Processus interne de socle (ordonnanceur).
    System,
    /// Opérateur local (mode `--local` de la CLI).
    Local,
}

/// Identité appelante, après authentification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub id: String,
    pub display_name: String,
    pub kind: PrincipalKind,
    pub teams: BTreeSet<String>,
}

impl Principal {
    pub fn system(name: &str) -> Self {
        Self {
            id: format!("system:{name}"),
            display_name: format!("socle ({name})"),
            kind: PrincipalKind::System,
            teams: BTreeSet::new(),
        }
    }
}

/// Équipes d'un sujet : appartenance explicite (`members`) ou par groupe
/// du fournisseur d'identité (`idp_groups`).
pub fn resolve_teams(spec: &Spec, subject: &str, idp_groups: &[String]) -> BTreeSet<String> {
    spec.teams
        .iter()
        .filter(|(_, team)| {
            team.members.iter().any(|m| m.eq_ignore_ascii_case(subject))
                || team.idp_groups.iter().any(|g| idp_groups.contains(g))
        })
        .map(|(name, _)| name.clone())
        .collect()
}

fn scope_matches(scope: &[String], value: Option<&str>) -> bool {
    let all = scope.is_empty() || scope.iter().any(|s| s == "*");
    match value {
        None => true,
        Some(v) => all || scope.iter().any(|s| s == v),
    }
}

fn scope_is_global(scope: &[String]) -> bool {
    scope.is_empty() || scope.iter().any(|s| s == "*")
}

/// Vérifie qu'un principal dispose d'une permission. Une dimension absente
/// (`None`) ne restreint pas ; la permission `Admin` exige en revanche une
/// liaison sans restriction d'environnement ni de service.
pub fn is_allowed(
    spec: &Spec,
    principal: &Principal,
    permission: Permission,
    environment: Option<&str>,
    service: Option<&str>,
) -> bool {
    if principal.kind == PrincipalKind::System {
        return true;
    }
    spec.access.iter().any(|b| {
        principal.teams.contains(&b.team)
            && b.role.grants(permission)
            && if permission == Permission::Admin {
                scope_is_global(&b.environments) && scope_is_global(&b.services)
            } else {
                scope_matches(&b.environments, environment) && scope_matches(&b.services, service)
            }
    })
}

/// Rôles effectifs d'un principal (pour l'affichage et la revue d'accès).
pub fn effective_bindings<'a>(
    spec: &'a Spec,
    principal: &Principal,
) -> Vec<&'a crate::spec::AccessBinding> {
    spec.access
        .iter()
        .filter(|b| principal.teams.contains(&b.team))
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// L'équipe `erp` livre `erp-app` en dev, `chefs` administre dev
    /// seulement, `platform` administre tout.
    fn spec() -> Spec {
        let mut spec = crate::spec::tests::sample();
        spec.access = serde_json::from_value(serde_json::json!([
            {"team": "erp", "role": "deployer", "environments": ["dev"], "services": ["erp-app"]},
            {"team": "chefs", "role": "admin", "environments": ["dev"]},
            {"team": "platform", "role": "admin"},
        ]))
        .unwrap();
        spec
    }

    fn member(team: &str) -> Principal {
        Principal {
            id: "a@example.org".into(),
            display_name: "a".into(),
            kind: PrincipalKind::User,
            teams: BTreeSet::from([team.to_string()]),
        }
    }

    #[test]
    fn a_binding_stops_at_its_environments_and_services() {
        let spec = spec();
        let can = |env, service| {
            is_allowed(
                &spec,
                &member("erp"),
                Permission::Deploy,
                Some(env),
                Some(service),
            )
        };
        assert!(can("dev", "erp-app"));
        assert!(!can("prod", "erp-app"));
        assert!(!can("dev", "autre"));
        assert!(!is_allowed(
            &spec,
            &member("erp"),
            Permission::Approve,
            Some("dev"),
            None
        ));
        assert!(!is_allowed(
            &spec,
            &member("inconnue"),
            Permission::Read,
            None,
            None
        ));
    }

    #[test]
    fn a_scoped_admin_does_not_administer_the_platform() {
        let spec = spec();
        let admin = |team| is_allowed(&spec, &member(team), Permission::Admin, None, None);
        assert!(admin("platform"));
        assert!(!admin("chefs"));
        assert!(is_allowed(
            &spec,
            &member("chefs"),
            Permission::Deploy,
            Some("dev"),
            None
        ));
    }

    #[test]
    fn only_administrators_enter_stack_values_in_their_environments() {
        let spec = spec();
        let can = |team, env| {
            is_allowed(
                &spec,
                &member(team),
                Permission::ManageStackInputs,
                Some(env),
                None,
            )
        };
        assert!(can("platform", "prod"));
        assert!(can("chefs", "dev"));
        assert!(!can("chefs", "prod"));
        assert!(!can("erp", "dev"));
        assert!(
            Role::ALL
                .iter()
                .all(|r| *r == Role::Admin || !r.grants(Permission::ManageStackInputs))
        );
    }

    #[test]
    fn only_admins_hold_every_permission() {
        for role in Role::ALL {
            assert_eq!(role.grants(Permission::Admin), role == Role::Admin);
            assert!(role.grants(Permission::Read));
            if role != Role::Approver && role != Role::Admin {
                assert!(!role.grants(Permission::Approve), "{role:?}");
            }
        }
    }
}
