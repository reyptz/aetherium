/** Lecture des opérations et incidents socle, partagée par les vues. */

export const ACTION_LABELS = {
  deploy: 'Déploiement',
  rollback: 'Retour arrière',
  scale: 'Mise à l’échelle',
  infra_plan: 'Plan d’infrastructure',
  infra_apply: 'Application d’infrastructure',
  backup: 'Sauvegarde',
  restore: 'Restauration',
  restore_drill: 'Exercice de restauration',
  patch: 'Correctifs',
  runbook: 'Runbook',
}

export function opKind(op) {
  const kind = op?.request?.action?.kind
  return ACTION_LABELS[kind] || kind || 'Opération'
}

export function opSubject(op) {
  const action = op?.request?.action || {}
  return action.service || action.stack || action.policy || action.target || action.runbook || op?.id || '—'
}

export function opEnvironment(op) {
  return op?.request?.environment || '—'
}

/** Les refus figurent dans la même liste que les approbations. */
export function approvalCount(op) {
  return (op?.approvals || []).filter((a) => a.decision === 'approved').length
}

export function approvalText(op) {
  return `${approvalCount(op)}/${op?.required_approvals || 0} approbation(s)`
}

export function isStoppable(op) {
  return ['awaiting_approval', 'queued', 'running'].includes(op?.status) && !op?.interruption
}

/** Conséquence annoncée avant d'annuler ou d'interrompre. */
export function stopNotice(op) {
  if (op?.status !== 'running') return 'L’opération n’a pas commencé : elle sera retirée de la file.'
  return op.plan?.rollback?.length
    ? 'L’étape en cours sera arrêtée, puis le retour arrière prévu par le plan sera exécuté.'
    : 'L’étape en cours sera arrêtée. Aucun retour arrière n’est prévu pour cette opération : il faudra vérifier l’état réel.'
}

export const SEVERITIES = [
  { id: 'sev1', label: 'Sev1 — critique' },
  { id: 'sev2', label: 'Sev2 — majeur' },
  { id: 'sev3', label: 'Sev3 — modéré' },
  { id: 'sev4', label: 'Sev4 — mineur' },
]

export function severityTone(severity) {
  if (severity === 'sev1' || severity === 'sev2') return 'bad'
  return severity === 'sev3' ? 'warn' : 'neutral'
}

const TRANSITIONS = {
  open: ['acknowledged', 'mitigated', 'resolved'],
  acknowledged: ['mitigated', 'resolved'],
  mitigated: ['resolved', 'acknowledged'],
  resolved: ['closed', 'open'],
  closed: [],
}

export const TRANSITION_LABELS = {
  open: 'Rouvrir',
  acknowledged: 'Prendre en charge',
  mitigated: 'Marquer atténué',
  resolved: 'Marquer résolu',
  closed: 'Clore',
}

export function nextStatuses(incident) {
  return TRANSITIONS[incident?.status] || []
}

/** La clôture d'un Sev1 ou Sev2 exige une cause racine ou un postmortem. */
export function closingBlocked(incident) {
  return ['sev1', 'sev2'].includes(incident?.severity) && !incident.root_cause && !incident.postmortem_url
}
