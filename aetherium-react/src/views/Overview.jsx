import { useCallback, useEffect, useState } from 'react'
import { api, asArray, fmtRelative } from '../api'
import Icon from '../components/Icon'
import {
  ConfirmDialog,
  EmptyState,
  ErrorBanner,
  Spinner,
  StatusBadge,
  SuccessBanner,
  Surface,
} from '../components/ui'

function lengthOf(value) {
  if (Array.isArray(value)) return value.length
  if (Array.isArray(value?.data)) return value.data.length
  if (Array.isArray(value?.items)) return value.items.length
  return 0
}

function socleSummary(data) {
  const environments = asArray(data?.environments)
  const services = environments.flatMap((env) => asArray(env?.services))
  const driftCount = services.filter((s) => s?.drift).length
  return {
    environments: environments.length,
    services: services.length,
    driftCount,
    awaiting: asArray(data?.awaiting_approval),
    running: asArray(data?.running),
    incidents: asArray(data?.open_incidents),
  }
}

function KpiCard({ label, value, meta, tone, icon, onClick }) {
  const className = `card group relative flex flex-col gap-2.5 p-5 text-left ${
    onClick ? 'cursor-pointer transition-all duration-150 hover:-translate-y-0.5 hover:border-strong hover:bg-surface-2/80' : ''
  }`
  const inner = (
    <>
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] font-semibold uppercase tracking-wider text-ink-3">{label}</span>
        {icon ? (
          <span className="grid size-7 place-items-center rounded-lg border border-hairline bg-surface-2 text-ink-3 transition-colors group-hover:text-accent-ink">
            {icon}
          </span>
        ) : null}
      </div>
      <span className={`tnum text-[2.1rem] font-semibold leading-none tracking-tight ${tone || 'text-ink'}`}>
        {value}
      </span>
      <span className="text-[12.5px] text-ink-2">{meta}</span>
    </>
  )
  if (onClick) {
    return (
      <button type="button" className={className} onClick={onClick}>
        {inner}
      </button>
    )
  }
  return <div className={className}>{inner}</div>
}

function Row({ children, aside }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-4 border-b border-hairline px-5 py-3.5 last:border-b-0">
      <div className="grid min-w-0 flex-1 gap-1">{children}</div>
      {aside ? <div className="flex flex-wrap items-center gap-2">{aside}</div> : null}
    </div>
  )
}

export default function Overview({ token, onNavigate, onNewSocleOp, onInspectOp }) {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [loading, setLoading] = useState(true)
  const [rejectTarget, setRejectTarget] = useState(null)
  const [busyId, setBusyId] = useState('')

  const load = useCallback((showLoading = false) => {
    if (showLoading) {
      setLoading(true)
      setError('')
    }
    api('/v1/overview', { token })
      .then((value) => {
        setData(value)
        setError('')
        setLoading(false)
      })
      .catch((err) => {
        setError(err.message)
        setLoading(false)
      })
  }, [token])

  useEffect(() => {
    queueMicrotask(() => load())
  }, [load])

  async function approveOp(op) {
    setBusyId(op.id)
    setError('')
    setMessage('')
    try {
      await api(`/v1/socle/operations/${op.id}/approve`, { method: 'POST', body: {}, token })
      setMessage(`Opération ${op.id} approuvée.`)
      load()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusyId('')
    }
  }

  async function confirmReject(reason) {
    if (!rejectTarget) return
    setBusyId(rejectTarget.id)
    setError('')
    setMessage('')
    try {
      await api(`/v1/socle/operations/${rejectTarget.id}/reject`, {
        method: 'POST',
        body: { comment: reason },
        token,
      })
      setMessage(`Opération ${rejectTarget.id} rejetée.`)
      setRejectTarget(null)
      load()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusyId('')
    }
  }

  if (loading && !data) return <Spinner label="Chargement du poste de pilotage…" />
  if (!data) return <ErrorBanner error={error} onRetry={() => load(true)} />

  const socle = data.socle || {}
  const coolify = data.coolify || {}
  const socleData = socle.ok ? socle.data : null
  const summary = socleSummary(socleData)
  const apps = asArray(coolify.applications?.data ?? coolify.applications)
  const deployments = asArray(coolify.deployments?.data ?? coolify.deployments)
  const activeDeployments = deployments.filter((d) =>
    ['in_progress', 'queued', 'running', 'building'].includes(String(d.status).toLowerCase()),
  )

  const attentionParts = []
  if (summary.awaiting.length > 0)
    attentionParts.push(`${summary.awaiting.length} approbation${summary.awaiting.length > 1 ? 's' : ''} en attente`)
  if (summary.driftCount > 0)
    attentionParts.push(`${summary.driftCount} dérive${summary.driftCount > 1 ? 's' : ''} détectée${summary.driftCount > 1 ? 's' : ''}`)
  if (summary.incidents.length > 0)
    attentionParts.push(`${summary.incidents.length} incident${summary.incidents.length > 1 ? 's' : ''} ouvert${summary.incidents.length > 1 ? 's' : ''}`)

  const allHealthy = socle.ok && coolify.applications?.ok && attentionParts.length === 0

  const plans = [
    { label: 'Socle Control Plane', ok: socle.ok, okLabel: 'Connecté', koLabel: 'Indisponible' },
    { label: 'Coolify Applications', ok: coolify.applications?.ok, okLabel: 'Connecté', koLabel: 'Erreur' },
    { label: 'Coolify Déploiements', ok: coolify.deployments?.ok, okLabel: 'Connecté', koLabel: 'Erreur' },
  ]

  return (
    <div className="grid animate-fade-up gap-6">
      <header className="flex flex-wrap items-end justify-between gap-6">
        <div className="grid gap-3">
          <div className="flex flex-wrap items-center gap-3">
            <StatusBadge
              status={allHealthy ? 'ok' : summary.incidents.length > 0 ? 'error' : 'warning'}
              label={allHealthy ? 'Système nominal' : 'Attention requise'}
            />
            <span className="text-[13px] text-ink-2">Synchronisé {fmtRelative(data.generated_at)}</span>
          </div>
          <h1 className="text-[clamp(1.5rem,1.15rem+1.5vw,2.05rem)] font-semibold leading-[1.15] tracking-tight text-ink">
            {socleData?.platform || 'Plan de contrôle Aetherium'}
          </h1>
          <p className="max-w-[68ch] text-[14px] text-ink-2">
            {attentionParts.length > 0
              ? attentionParts.join(' · ')
              : 'Toutes les plateformes Socle et Coolify sont opérationnelles.'}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" className="btn" onClick={() => onNavigate('workloads', 'apps')}>
            <Icon name="workloads" className="text-[12px] text-ink-2" />
            Explorer Workloads
          </button>
          <button type="button" className="btn btn-primary" onClick={onNewSocleOp}>
            <Icon name="plus" className="text-[12px]" />
            Nouvelle opération
          </button>
        </div>
      </header>

      <ErrorBanner error={error} onRetry={() => load(true)} />
      <SuccessBanner message={message} onDismiss={() => setMessage('')} />

      <div className="grid grid-cols-[repeat(auto-fit,minmax(220px,1fr))] gap-3.5">
        <KpiCard
          label="Applications Coolify"
          value={apps.length}
          meta={`${activeDeployments.length} déploiement${activeDeployments.length > 1 ? 's' : ''} actif${activeDeployments.length > 1 ? 's' : ''}`}
          onClick={() => onNavigate('workloads', 'apps')}
          icon={<Icon name="apps" className="text-[13px]" />}
        />
        <KpiCard
          label="Services Socle"
          value={summary.services}
          meta={`${summary.environments} env. · ${summary.driftCount > 0 ? `${summary.driftCount} en dérive` : 'aucune dérive'}`}
          onClick={() => onNavigate('workloads', 'socle')}
          icon={<Icon name="socleops" className="text-[13px]" />}
        />
        <KpiCard
          label="Approbations"
          value={summary.awaiting.length}
          tone={summary.awaiting.length > 0 ? 'text-warn-ink' : undefined}
          meta={`${summary.running.length} opération${summary.running.length > 1 ? 's' : ''} en cours`}
          onClick={() => onNavigate('workloads', 'queue')}
          icon={<Icon name="clock" className="text-[13px]" />}
        />
        <KpiCard
          label="Incidents ouverts"
          value={summary.incidents.length}
          tone={summary.incidents.length > 0 ? 'text-bad-ink' : undefined}
          meta={`${lengthOf(coolify.projects?.data ?? coolify.projects)} projet(s) Coolify`}
          onClick={() => onNavigate('socleops')}
          icon={<Icon name="incidents" className="text-[13px]" />}
        />
      </div>

      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
        <Surface
          title="Centre de décision"
          subtitle="Opérations Socle nécessitant votre validation"
          flush
          actions={
            summary.awaiting.length > 0 ? (
              <button type="button" className="btn btn-sm btn-ghost" onClick={() => onNavigate('workloads', 'queue')}>
                Tout voir
              </button>
            ) : null
          }
        >
          {summary.awaiting.length === 0 ? (
            <EmptyState
              title="Aucune approbation en attente"
              hint="Les opérations soumises aux portes de sécurité apparaîtront ici."
            />
          ) : (
            <div>
              {summary.awaiting.map((op) => {
                const action = op.request?.action || {}
                const subject = action.service || action.subject || op.id
                return (
                  <Row
                    key={op.id}
                    aside={
                      <>
                        {onInspectOp ? (
                          <button type="button" className="btn btn-sm btn-ghost" onClick={() => onInspectOp(op.id)}>
                            Détails
                          </button>
                        ) : null}
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          disabled={busyId === op.id}
                          onClick={() => setRejectTarget(op)}
                        >
                          Rejeter
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-success"
                          disabled={busyId === op.id}
                          onClick={() => approveOp(op)}
                        >
                          {busyId === op.id ? '…' : 'Approuver'}
                        </button>
                      </>
                    }
                  >
                    <div className="flex flex-wrap items-center gap-2 text-[13.5px]">
                      <span className="text-ink-2">{action.kind || 'opération'}</span>
                      <span className="text-ink-3" aria-hidden="true">
                        ·
                      </span>
                      <strong className="font-semibold text-ink">{subject}</strong>
                      <span className="tag">{op.request?.environment || '—'}</span>
                    </div>
                    <p className="text-[12.5px] text-ink-2">
                      Par {op.requested_by} · {asArray(op.approvals).length}/{op.required_approvals || 0} approbations
                      {op.request?.reason ? ` · « ${op.request.reason} »` : ''}
                    </p>
                  </Row>
                )
              })}
            </div>
          )}
        </Surface>

        <div className="grid gap-4">
          <Surface
            title="File active Coolify"
            subtitle="Déploiements en cours ou récents"
            flush
            actions={
              <button type="button" className="btn btn-sm btn-ghost" onClick={() => onNavigate('workloads', 'queue')}>
                Ouvrir la file
              </button>
            }
          >
            {deployments.length === 0 ? (
              <EmptyState title="Aucun déploiement récent" />
            ) : (
              <div>
                {deployments.slice(0, 5).map((dep, i) => (
                  <Row key={dep.deployment_uuid || dep.uuid || i} aside={<StatusBadge status={dep.status} />}>
                    <strong className="truncate text-[13.5px] font-semibold text-ink">
                      {dep.application_name || dep.application_id || 'Application'}
                    </strong>
                    <p className="mono truncate text-[12px] text-ink-2">
                      {dep.commit || dep.deployment_uuid || '—'} · {fmtRelative(dep.created_at)}
                    </p>
                  </Row>
                ))}
              </div>
            )}
          </Surface>

          <Surface title="Connectivité des plans" flush>
            {plans.map((plan) => (
              <Row key={plan.label} aside={<StatusBadge status={plan.ok ? 'ok' : 'error'} label={plan.ok ? plan.okLabel : plan.koLabel} />}>
                <span className="text-[13.5px] text-ink">{plan.label}</span>
              </Row>
            ))}
          </Surface>
        </div>
      </div>

      <ConfirmDialog
        open={Boolean(rejectTarget)}
        title={`Rejeter ${rejectTarget?.id || ''} ?`}
        description="Cette action interrompt la chaîne de validation et sera consignée dans le journal d’audit."
        confirmLabel="Rejeter l’opération"
        tone="danger"
        withReason
        reasonLabel="Motif du rejet"
        reasonPlaceholder="Ex: fenêtre de changement non conforme, rollback requis…"
        reasonRequired
        busy={Boolean(busyId)}
        onConfirm={confirmReject}
        onCancel={() => setRejectTarget(null)}
      />
    </div>
  )
}
