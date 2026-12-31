//! Infrastructure multi-cloud (Terraform / OpenTofu). Le cycle est en deux
//! temps pour éliminer tout écart entre ce qui est approuvé et ce qui est
//! appliqué : `infra_plan` calcule et empreinte le plan ; `infra_apply`
//! recalcule le plan, vérifie qu'il est identique au plan approuvé, puis
//! applique ce fichier de plan précis.
//!
//! Les entrées de la stack conservées par socle (variables, identifiants)
//! sont transmises par référence : le plan, son empreinte et son journal
//! n'en contiennent jamais la valeur.

use std::collections::BTreeMap;

use super::{PlanContext, join, op_tail};
use crate::names::{expand, stack_input_ref};
use crate::operation::{EnvValue, ExecStep, Plan, Step, StepAction};
use crate::spec::InputKind;
use crate::{CoreError, Result};

type Env = BTreeMap<String, EnvValue>;

fn tf(name: &str, program: &str, args: Vec<String>, env: &Env, timeout_secs: u64) -> Step {
    Step {
        name: name.into(),
        action: StepAction::Exec(ExecStep {
            program: program.into(),
            args,
            cwd: None,
            env: env.clone(),
            timeout_secs,
            success_codes: Vec::new(),
        }),
    }
}

pub(super) fn plan_infra(
    ctx: &PlanContext<'_>,
    stack_name: &str,
    expected: Option<&str>,
) -> Result<Plan> {
    let env = ctx.request.environment.as_str();
    let stack = ctx.spec.stack(stack_name)?;
    if !stack.environments.iter().any(|e| e == env) {
        return Err(CoreError::invalid(format!(
            "la stack {stack_name} n'est pas déclarée pour l'environnement {env}"
        )));
    }
    let program = stack.tool.program();
    let chdir = format!("-chdir={}", stack.path);
    let planfile = format!(".socle-{}.tfplan", op_tail(ctx.operation_id));

    // Les identifiants servent à chaque appel (backend d'état, fournisseur) ;
    // les variables au seul calcul du plan : un fichier de plan enregistré
    // contient déjà leurs valeurs. Une entrée retirée de la spécification
    // n'est plus transmise.
    let mut credentials = Env::new();
    let mut variables = Env::new();
    for name in ctx.stack_inputs {
        let Some((kind, _)) = stack.input(name) else {
            continue;
        };
        let reference = EnvValue::Secret {
            secret: stack_input_ref(stack_name, env, name),
        };
        match kind {
            InputKind::Credential => credentials.insert(kind.env_name(name), reference),
            InputKind::Variable => variables.insert(kind.env_name(name), reference),
        };
    }
    let mut plan_env = credentials.clone();
    plan_env.extend(variables);

    let mut init = vec![
        chdir.clone(),
        "init".into(),
        "-input=false".into(),
        "-no-color".into(),
    ];
    if let Some(b) = &stack.backend_config {
        init.push(format!("-backend-config={}", expand(b, env, stack_name)));
    }
    let mut plan_args = vec![
        chdir.clone(),
        "plan".into(),
        "-input=false".into(),
        "-no-color".into(),
        "-lock-timeout=300s".into(),
        "-detailed-exitcode".into(),
        format!("-out={planfile}"),
    ];
    for f in &stack.var_files {
        plan_args.push(format!("-var-file={}", expand(f, env, stack_name)));
    }

    let mut plan_step = tf("Plan", program, plan_args, &plan_env, 1_800);
    if let StepAction::Exec(e) = &mut plan_step.action {
        // 0 : aucun changement ; 2 : changements à appliquer.
        e.success_codes = vec![0, 2];
    }
    let mut steps = vec![
        tf("Initialisation", program, init, &credentials, 900),
        plan_step,
        Step {
            name: if expected.is_some() {
                "Contrôle : plan identique au plan approuvé".into()
            } else {
                "Empreinte du plan".into()
            },
            action: StepAction::TfPlanGuard {
                program: program.into(),
                chdir: stack.path.clone(),
                planfile: planfile.clone(),
                expected: expected.map(str::to_string),
            },
        },
    ];
    let summary = if expected.is_some() {
        steps.push(tf(
            "Application",
            program,
            vec![
                chdir,
                "apply".into(),
                "-input=false".into(),
                "-no-color".into(),
                "-lock-timeout=300s".into(),
                planfile.clone(),
            ],
            &credentials,
            3_600,
        ));
        format!("Application de la stack {stack_name} en {env} ({program})")
    } else {
        format!("Plan de la stack {stack_name} en {env} ({program})")
    };
    Ok(Plan {
        summary,
        steps,
        locks: vec![format!("stack:{stack_name}:env:{env}")],
        cleanup: vec![join(&stack.path, &planfile)],
        ..Plan::default()
    })
}
