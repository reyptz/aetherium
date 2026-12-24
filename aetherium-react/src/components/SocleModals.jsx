import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, asArray, fmtDate, fmtRelative, isActiveStatus } from '../api'
import { ACTION_LABELS, approvalText, isStoppable, opEnvironment, opKind, opSubject } from '../operations'
import { ErrorBanner, Field, NoticeBanner, Spinner, StatusBadge } from './ui'

const LOG_PAGE = 500

function releaseLabel(release) {
  return `${release.version || release.id} · ${release.digest ? release.digest.slice(0, 19) : release.id}`
}

const SERVICE_KINDS = ['deploy', 'rollback', 'scale']
const POLICY_KINDS = ['backup', 'restore', 'restore_drill']

function Kv({ label, children, wide = false }) {
  return (
    <div className={`grid content-start gap-1 bg-surface p-3.5 ${wide ? 'sm:col-span-2' : ''}`}>
      <dt className="text-[11px] font-medium uppercase tracking-wider text-ink-3">{label}</dt>
      <dd className="text-[13.5px] font-semibold text-ink">{children}</dd>
    </div>
  )
}

function GateList({ gates }) {
  return (
    <div className="overflow-hidden rounded-xl border border-hairline">
      {gates.map((gate, i) => (
        <div key={`${gate.gate}-${i}`} className="flex items-start justify-between gap-3 border-b border-hairline bg-surface px-4 py-2.5 last:border-b-0">
          <div className="grid gap-0.5">
            <span className="mono text-[12.5px] text-ink">{gate.gate}</span>
            <span className="text-[12px] text-ink-2">{gate.message}</span>
          </div>
          <StatusBadge status={gate.status} />
        </div>
      ))}
    </div>
  )
}

function PlanSteps({ plan }) {
  const parts = [
    ['Étapes', plan.steps],
    ['Vérifications', plan.verify],
    ['En cas d’échec ou d’interruption', plan.rollback],
    ['Dans tous les cas', plan.finally],
  ].filter(([, steps]) => steps?.length > 0)
  return (
    <div className="grid gap-2">
      <span className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Plan calculé</span>
      <div className="grid gap-3 rounded-xl border border-hairline bg-surface p-4">
        {parts.map(([title, steps]) => (
          <div key={title} className="grid gap-1">
            <span className="text-[12px] font-semibold text-ink">{title}</span>
            <ol className="ml-5 list-decimal text-[12.5px] text-ink-2">
              {steps.map((step, i) => (
                <li key={i}>{step.name}</li>
              ))}
            </ol>
          </div>
        ))}
        <details>
          <summary className="cursor-pointer text-[12px] text-ink-2">Détail technique</summary>
          <pre className="log-pre max-h-[240px]">{JSON.stringify(plan, null, 2)}</pre>
        </details>
      </div>
    </div>
  )
}

const PREVIEW_DECISIONS = {
  proceed: { tone: 'good', label: 'Exécution immédiate' },
  await_approval: { tone: 'warn', label: 'Approbation requise' },
  reject: { tone: 'bad', label: 'Serait refusée' },
}

function Preview({ preview }) {
  const { plan, report } = preview
  const decision = PREVIEW_DECISIONS[report.decision] || { tone: 'neutral', label: report.decision }
  return (
    <div className="grid gap-3 rounded-xl border border-hairline bg-surface-2 p-4">
      <div className="flex items-center justify-between gap-3">
        <span className="text-[13px] font-semibold text-ink">Aperçu : rien n’a été soumis</span>
        <StatusBadge
          tone={decision.tone}
          label={
            report.decision === 'await_approval'
              ? `${report.required_approvals} approbation(s) requise(s)`
              : decision.label
          }
        />
      </div>
      <GateList gates={asArray(report.results)} />
      {plan ? <PlanSteps plan={plan} /> : null}
    </div>
  )
}

export function SocleOperationForm({ environments, initial, token, onClose, onDone }) {
  const initialEnvironment = initial?.environment || environments[0]?.name || ''
  const initialEnv = environments.find((item) => item.name === initialEnvironment)
  const initialServices = asArray(initialEnv?.services)

  const [environment, setEnvironment] = useState(initialEnvironment)
  const [service, setService] = useState(initial?.service || initialServices[0]?.name || '')
  const [kind, setKind] = useState(initial?.kind || 'deploy')
  const [release, setRelease] = useState('')
  const [toRelease, setToRelease] = useState('')
  const [min, setMin] = useState('1')
  const [max, setMax] = useState('3')
  const [stack, setStack] = useState('')
  const [planOperation, setPlanOperation] = useState('')
  const [policy, setPolicy] = useState('')
  const [snapshot, setSnapshot] = useState('')
  const [pointInTime, setPointInTime] = useState('')
  const [inPlace, setInPlace] = useState(false)
  const [target, setTarget] = useState('')
  const [runbookName, setRunbookName] = useState('')
  const [confirmation, setConfirmation] = useState('')
  const [infraPlans, setInfraPlans] = useState(null)
  const [spec, setSpec] = useState(null)
  const [reason, setReason] = useState('')
  const [ticket, setTicket] = useState('')
  const [emergency, setEmergency] = useState(false)
  const [releases, setReleases] = useState(null)
  const [preview, setPreview] = useState(null)
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')

  const env = useMemo(() => environments.find((item) => item.name === environment), [environments, environment])
  const services = useMemo(() => asArray(env?.services), [env])
  const serviceNames = useMemo(() => services.map((item) => item.name), [services])
  const serviceOptions = useMemo(
    () => (service && !serviceNames.includes(service) ? [service, ...serviceNames] : serviceNames),
    [service, serviceNames],
  )

  function resetSelection() {
    setRelease('')
    setToRelease('')
    setPreview(null)
  }

  const specOptions = useMemo(() => {
    if (!spec) return { stacks: [], backups: [], runbooks: [], vms: [] }
    return {
      stacks: Object.keys(spec.stacks || {}).sort(),
      backups: Object.keys(spec.backups || {}).sort(),
      runbooks: Object.keys(spec.runbooks || {}).sort(),
      vms: Object.keys(spec.targets || {}).filter((name) => spec.targets[name].kind === 'vm').sort(),
    }
  }, [spec])

  const needsSpec = !SERVICE_KINDS.includes(kind)

  useEffect(() => {
    if (!needsSpec || spec) return
    let cancelled = false
    api('/v1/socle/spec', { token })
      .then((data) => {
        if (!cancelled) setSpec(data)
      })
      .catch((err) => {
        if (!cancelled) setError(`Spécification illisible : ${err.message}`)
      })
    return () => {
      cancelled = true
    }
  }, [needsSpec, spec, token])

  // Seul un plan réussi de la même stack et du même environnement s'applique.
  useEffect(() => {
    if (kind !== 'infra_apply' || !stack) return
    let cancelled = false
    const query = new URLSearchParams({ kind: 'infra_plan', status: 'succeeded', environment, subject: stack, limit: '10' })
    api(`/v1/socle/operations?${query}`, { token })
      .then((data) => {
        if (cancelled) return
        const plans = asArray(data)
        setInfraPlans(plans)
        setPlanOperation(plans[0]?.id || '')
      })
      .catch(() => {
        if (!cancelled) setInfraPlans([])
      })
    return () => {
      cancelled = true
    }
  }, [kind, stack, environment, token])

  // Une politique de sauvegarde appartient à un seul environnement.
  function onPolicyChange(value) {
    setPolicy(value)
    setPreview(null)
    const owner = spec?.backups?.[value]?.environment
    if (owner) setEnvironment(owner)
  }

  function onEnvironmentChange(value) {
    const next = environments.find((item) => item.name === value)
    setEnvironment(value)
    setService(asArray(next?.services)[0]?.name || '')
    resetSelection()
  }

  useEffect(() => {
    function onKey(e) {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  useEffect(() => {
    if (!service || (kind !== 'deploy' && kind !== 'rollback')) return
    let cancelled = false
    api(`/v1/socle/releases?service=${encodeURIComponent(service)}&limit=20`, { token })
      .then((data) => {
        if (cancelled) return
        const list = asArray(data)
        setReleases(list)
        if (kind === 'deploy') setRelease(list[0]?.id || '')
      })
      .catch(() => {
        if (!cancelled) setReleases([])
      })
    return () => {
      cancelled = true
    }
  }, [service, kind, token])

  function buildBody() {
    let action
    switch (kind) {
      case 'deploy':
        action = { kind, service, release }
        break
      case 'rollback': {
        action = { kind, service }
        if (toRelease.trim()) action.to_release = toRelease.trim()
        break
      }
      case 'scale':
        action = { kind, service, min: Number(min), max: Number(max) }
        break
      case 'infra_plan':
        action = { kind, stack }
        break
      case 'infra_apply':
        action = { kind, stack, plan_operation: planOperation.trim() }
        break
      case 'backup':
      case 'restore_drill':
        action = { kind, policy }
        break
      case 'restore': {
        action = { kind, policy, in_place: inPlace }
        if (snapshot.trim()) action.snapshot = snapshot.trim()
        if (pointInTime.trim()) action.point_in_time = pointInTime.trim()
        break
      }
      case 'patch':
        action = { kind, target }
        break
      case 'runbook':
        action = { kind, runbook: runbookName }
        break
      default:
        action = { kind: 'deploy', service, release }
    }
    return {
      environment,
      action,
      reason,
      change_ticket: ticket.trim() || undefined,
      emergency,
    }
  }

  async function submit(event, mode) {
    event.preventDefault()
    if (!environment || !reason.trim()) {
      setError('Environnement et motif sont requis.')
      return
    }
    if (SERVICE_KINDS.includes(kind) && !service) {
      setError('Sélectionnez un service.')
      return
    }
    if (kind === 'deploy' && !release.trim()) {
      setError('Sélectionnez une release.')
      return
    }
    if ((kind === 'infra_plan' || kind === 'infra_apply') && !stack) {
      setError('Sélectionnez une stack.')
      return
    }
    if (kind === 'infra_apply' && !planOperation.trim()) {
      setError('Référencez l’opération infra_plan à appliquer.')
      return
    }
    if (POLICY_KINDS.includes(kind) && !policy) {
      setError('Sélectionnez une politique.')
      return
    }
    if (kind === 'patch' && !target.trim()) {
      setError('Sélectionnez les serveurs à mettre à jour.')
      return
    }
    if (kind === 'scale' && Number(min) > Number(max)) {
      setError('Le minimum de réplicas dépasse le maximum.')
      return
    }
    if (mode === 'submit' && kind === 'restore' && inPlace && confirmation.trim() !== environment) {
      setError(`Saisissez « ${environment} » pour confirmer l’écrasement des données.`)
      return
    }
    if (kind === 'runbook' && !runbookName) {
      setError('Sélectionnez un runbook.')
      return
    }
    setBusy(mode)
    setError('')
    setPreview(null)
    try {
      const body = buildBody()
      if (mode === 'preview') {
        const data = await api('/v1/socle/operations/preview', { method: 'POST', body, token })
        setPreview(data)
      } else {
        await api('/v1/socle/operations', { method: 'POST', body, token })
        onDone?.()
        onClose()
      }
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy('')
    }
  }

  return (
    <div
      className="fixed inset-0 z-[70] grid animate-fade-in place-items-center p-5 backdrop-blur-sm"
      style={{ background: 'var(--overlay)' }}
      onClick={(event) => event.target === event.currentTarget && onClose()}
    >
      <div
        className="flex max-h-[92dvh] w-[min(760px,100%)] animate-scale-in flex-col overflow-hidden rounded-2xl border border-hairline bg-surface shadow-elevated"
        role="dialog"
        aria-modal="true"
        aria-label="Nouvelle opération Socle"
      >
        <header className="flex items-start justify-between gap-4 border-b border-hairline px-6 py-4">
          <div>
            <h2 className="text-[16px] font-semibold tracking-tight text-ink">Nouvelle opération Socle</h2>
            <p className="mt-1 text-[13px] text-ink-2">Contrôlée par les portes de la politique et tracée dans l’audit</p>
          </div>
          <button type="button" className="btn btn-sm btn-ghost" onClick={onClose}>
            Fermer
          </button>
        </header>

        <form className="flex min-h-0 flex-1 flex-col" onSubmit={(event) => submit(event, 'submit')}>
          <div className="grid gap-5 overflow-y-auto px-6 py-5">
            <ErrorBanner error={error} />
            {preview ? <Preview preview={preview} /> : null}

            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Environnement">
                <select
                  value={environment}
                  disabled={POLICY_KINDS.includes(kind) && Boolean(policy)}
                  onChange={(e) => onEnvironmentChange(e.target.value)}
                >
                  {environments.map((item) => (
                    <option key={item.name} value={item.name}>
                      {item.name} ({item.tier})
                    </option>
                  ))}
                </select>
              </Field>
              {SERVICE_KINDS.includes(kind) ? (
                <Field label="Service">
                  <select
                    value={service}
                    onChange={(e) => {
                      setService(e.target.value)
                      resetSelection()
                    }}
                  >
                    {!service ? <option value="">Sélectionner…</option> : null}
                    {serviceOptions.map((name) => (
                      <option key={name} value={name}>
                        {name}
                      </option>
                    ))}
                  </select>
                </Field>
              ) : null}
              <Field label="Action">
                <select
                  value={kind}
                  onChange={(e) => {
                    setKind(e.target.value)
                    resetSelection()
                  }}
                >
                  {Object.entries(ACTION_LABELS).map(([id, label]) => (
                    <option key={id} value={id}>
                      {label}
                    </option>
                  ))}
                </select>
              </Field>
              {kind === 'deploy' ? (
                <Field label="Release">
                  {releases === null ? (
                    <Spinner label="Chargement…" />
                  ) : releases.length > 0 ? (
                    <select value={release} onChange={(e) => setRelease(e.target.value)}>
                      {releases.map((item) => (
                        <option key={item.id} value={item.id}>
                          {releaseLabel(item)}
                        </option>
                      ))}
                    </select>
                  ) : (
                    <input value={release} onChange={(e) => setRelease(e.target.value)} placeholder="id, version ou digest" />
                  )}
                </Field>
              ) : null}
              {kind === 'rollback' ? (
                <Field label="Release cible (optionnel)">
                  <input value={toRelease} onChange={(e) => setToRelease(e.target.value)} placeholder="id, version ou digest" />
                </Field>
              ) : null}
              {kind === 'scale' ? (
                <>
                  <Field label="Réplicas min">
                    <input type="number" min="1" value={min} onChange={(e) => setMin(e.target.value)} />
                  </Field>
                  <Field label="Réplicas max">
                    <input type="number" min="1" value={max} onChange={(e) => setMax(e.target.value)} />
                  </Field>
                </>
              ) : null}
              {kind === 'infra_plan' || kind === 'infra_apply' ? (
                <Field label="Stack IaC">
                  {specOptions.stacks.length > 0 ? (
                    <select value={stack} onChange={(e) => setStack(e.target.value)}>
                      <option value="">Sélectionner…</option>
                      {specOptions.stacks.map((s) => (
                        <option key={s} value={s}>{s}</option>
                      ))}
                    </select>
                  ) : (
                    <input className="mono" value={stack} onChange={(e) => setStack(e.target.value)} placeholder="nom de la stack" />
                  )}
                </Field>
              ) : null}
              {kind === 'infra_apply' ? (
                <Field label="Opération infra_plan">
                  {infraPlans?.length > 0 ? (
                    <select value={planOperation} onChange={(e) => setPlanOperation(e.target.value)}>
                      {infraPlans.map((op) => (
                        <option key={op.id} value={op.id}>
                          {fmtDate(op.created_at)} · {op.requested_by}
                        </option>
                      ))}
                    </select>
                  ) : (
                    <p className="text-[12.5px] text-ink-2">
                      {stack ? 'Aucun plan réussi : lancez d’abord « Plan d’infrastructure ».' : 'Sélectionnez une stack.'}
                    </p>
                  )}
                </Field>
              ) : null}
              {POLICY_KINDS.includes(kind) ? (
                <Field label="Politique de sauvegarde">
                  {specOptions.backups.length > 0 ? (
                    <select value={policy} onChange={(e) => onPolicyChange(e.target.value)}>
                      <option value="">Sélectionner…</option>
                      {specOptions.backups.map((p) => (
                        <option key={p} value={p}>{p}</option>
                      ))}
                    </select>
                  ) : (
                    <input className="mono" value={policy} onChange={(e) => setPolicy(e.target.value)} placeholder="nom de la politique" />
                  )}
                </Field>
              ) : null}
              {kind === 'restore' ? (
                <>
                  <Field label="Snapshot (optionnel)">
                    <input className="mono" value={snapshot} onChange={(e) => setSnapshot(e.target.value)} placeholder="id du snapshot" />
                  </Field>
                  <Field label="Point dans le temps (ISO, optionnel)">
                    <input className="mono" value={pointInTime} onChange={(e) => setPointInTime(e.target.value)} placeholder="2025-01-01T00:00:00Z" />
                  </Field>
                  <label className="inline-flex items-center gap-2 pb-2 text-[13px] text-ink-2 sm:col-span-2">
                    <input type="checkbox" checked={inPlace} onChange={(e) => setInPlace(e.target.checked)} />
                    Restauration en place : écrase les données actuelles
                  </label>
                  {inPlace ? (
                    <Field label={`Saisissez « ${environment} » pour confirmer`}>
                      <input className="mono" value={confirmation} onChange={(e) => setConfirmation(e.target.value)} autoComplete="off" />
                    </Field>
                  ) : null}
                </>
              ) : null}
              {kind === 'patch' ? (
                <Field label="Serveurs à mettre à jour">
                  <select value={target} onChange={(e) => setTarget(e.target.value)}>
                    <option value="">Sélectionner…</option>
                    {specOptions.vms.map((name) => (
                      <option key={name} value={name}>{name}</option>
                    ))}
                  </select>
                </Field>
              ) : null}
              {kind === 'runbook' ? (
                <Field label="Runbook">
                  {specOptions.runbooks.length > 0 ? (
                    <select value={runbookName} onChange={(e) => setRunbookName(e.target.value)}>
                      <option value="">Sélectionner…</option>
                      {specOptions.runbooks.map((r) => (
                        <option key={r} value={r}>{r}</option>
                      ))}
                    </select>
                  ) : (
                    <input className="mono" value={runbookName} onChange={(e) => setRunbookName(e.target.value)} placeholder="nom du runbook" />
                  )}
                </Field>
              ) : null}
            </div>

            <Field label="Motif du changement">
              <textarea
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                rows={3}
                required
                placeholder="Justification technique ou métier…"
              />
            </Field>

            <div className="grid gap-4 sm:grid-cols-2 sm:items-end">
              <Field label="Ticket de changement (selon la politique)">
                <input className="mono" value={ticket} onChange={(e) => setTicket(e.target.value)} placeholder="CHG-4092" />
              </Field>
              <label className="inline-flex items-center gap-2 pb-2 text-[13px] text-ink-2">
                <input type="checkbox" checked={emergency} onChange={(e) => setEmergency(e.target.checked)} />
                Procédure d’urgence (break-glass)
              </label>
            </div>
          </div>

          <footer className="flex items-center justify-end gap-2.5 border-t border-hairline bg-surface-2 px-6 py-3.5">
            <button type="button" className="btn" disabled={busy === 'preview'} onClick={(event) => submit(event, 'preview')}>
              {busy === 'preview' ? 'Simulation…' : 'Prévisualiser'}
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy === 'submit'}>
              {busy === 'submit' ? 'Soumission…' : 'Soumettre l’opération'}
            </button>
          </footer>
        </form>
      </div>
    </div>
  )
}

/** Suit une opération jusqu'à sa fin, journal compris. */
function useOperation(operationId, token) {
  const [operation, setOperation] = useState(null)
  const [logs, setLogs] = useState([])
  const [error, setError] = useState('')
  const [version, setVersion] = useState(0)

  useEffect(() => {
    let cancelled = false
    let timer
    let after = 0

    async function poll() {
      try {
        const fresh = await api(`/v1/socle/operations/${operationId}`, { token })
        // Le journal après l'état : une opération terminée a tout écrit.
        for (;;) {
          const lines = asArray(
            await api(`/v1/socle/operations/${operationId}/logs?after=${after}&limit=${LOG_PAGE}`, { token }),
          )
          if (cancelled) return
          if (lines.length > 0) {
            after = lines[lines.length - 1].seq
            setLogs((previous) => [...previous, ...lines])
          }
          if (lines.length < LOG_PAGE) break
        }
        setOperation(fresh)
        setError('')
        if (isActiveStatus(fresh.status)) timer = setTimeout(poll, 2500)
      } catch (err) {
        if (cancelled) return
        setError(err.message)
        if (!err.status || err.status >= 500) timer = setTimeout(poll, 5000)
      }
    }

    queueMicrotask(() => {
      if (cancelled) return
      setLogs([])
      poll()
    })
    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [operationId, token, version])

  const reload = useCallback(() => setVersion((v) => v + 1), [])
  return { operation, logs, error, reload }
}

export function OperationDetails({ operationId, token, onClose, onStop }) {
  const { operation, logs, error, reload } = useOperation(operationId, token)

  useEffect(() => {
    function onKey(e) {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  const waiting = operation?.status === 'awaiting_approval'

  return (
    <div
      className="fixed inset-0 z-[55] flex animate-fade-in justify-end backdrop-blur-sm"
      style={{ background: 'var(--overlay)' }}
      onClick={(event) => event.target === event.currentTarget && onClose()}
    >
      <aside
        className="flex h-full w-[min(620px,100%)] animate-slide-in flex-col border-l border-hairline bg-canvas shadow-drawer"
        role="dialog"
        aria-modal="true"
        aria-label={`Opération ${operationId}`}
      >
        <header className="flex items-start justify-between gap-4 border-b border-hairline px-6 py-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2.5">
              <h2 className="mono truncate text-[1.05rem] font-semibold tracking-tight text-ink">{operationId}</h2>
              {operation ? <StatusBadge status={operation.status} /> : null}
            </div>
            <p className="mt-1 text-[12.5px] text-ink-2">
              {operation ? `${opKind(operation)} · ${opSubject(operation)} · ${opEnvironment(operation)}` : 'Chargement…'}
            </p>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            {operation && onStop && isStoppable(operation) ? (
              <button type="button" className="btn btn-sm btn-danger" onClick={() => onStop(operation, reload)}>
                {operation.status === 'running' ? 'Interrompre' : 'Annuler l’opération'}
              </button>
            ) : null}
            <button type="button" className="btn btn-sm btn-ghost" onClick={onClose}>
              Fermer <span className="kbd">ESC</span>
            </button>
          </div>
        </header>

        <div className="grid flex-1 content-start gap-5 overflow-y-auto p-6">
          <ErrorBanner error={error} onRetry={reload} />
          {operation?.interruption ? (
            <NoticeBanner>
              Interruption demandée par {operation.interruption.by} le {fmtDate(operation.interruption.at)}
              {operation.interruption.reason ? ` : ${operation.interruption.reason}` : ''}
            </NoticeBanner>
          ) : null}
          {operation ? (
            <dl className="grid grid-cols-1 gap-px overflow-hidden rounded-xl border border-hairline bg-hairline sm:grid-cols-2">
              <Kv label="Demandé par">{operation.requested_by}</Kv>
              <Kv label="Créée le">
                <span className="tnum">{fmtDate(operation.created_at)}</span>
              </Kv>
              <Kv label="Approbations">
                <span className="tnum">{approvalText(operation)}</span>
              </Kv>
              <Kv label="Ticket">
                <span className="mono text-[12.5px] font-medium">{operation.request?.change_ticket || '—'}</span>
              </Kv>
              {waiting && operation.approval_expires_at ? (
                <Kv label="Expiration de la demande" wide>
                  {fmtDate(operation.approval_expires_at)} ({fmtRelative(operation.approval_expires_at)})
                </Kv>
              ) : null}
              {operation.started_at ? (
                <Kv label="Début">
                  <span className="tnum">{fmtDate(operation.started_at)}</span>
                </Kv>
              ) : null}
              {operation.finished_at ? (
                <Kv label="Fin">
                  <span className="tnum">{fmtDate(operation.finished_at)}</span>
                </Kv>
              ) : null}
              {operation.request?.reason ? (
                <Kv label="Motif" wide>
                  {operation.request.reason}
                </Kv>
              ) : null}
              {operation.plan_hash ? (
                <Kv label="Empreinte du plan" wide>
                  <span className="mono break-all text-[12px]">{operation.plan_hash}</span>
                </Kv>
              ) : null}
              {operation.outcome ? (
                <Kv label="Issue" wide>
                  {operation.outcome.message}
                  {operation.outcome.incident_id ? (
                    <span className="mono mt-1 block text-[12px] font-medium text-ink-2">
                      Incident {operation.outcome.incident_id}
                    </span>
                  ) : null}
                </Kv>
              ) : null}
            </dl>
          ) : error ? null : (
            <Spinner label="Chargement des détails…" />
          )}

          {operation?.gates?.length > 0 ? (
            <div className="grid gap-2">
              <span className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Portes de validation</span>
              <GateList gates={operation.gates} />
            </div>
          ) : null}

          {operation?.approvals?.length > 0 ? (
            <div className="grid gap-2">
              <span className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Décisions</span>
              <div className="overflow-hidden rounded-xl border border-hairline">
                {operation.approvals.map((a) => (
                  <div key={`${a.approver}-${a.at}`} className="flex items-start justify-between gap-3 border-b border-hairline bg-surface px-4 py-2.5 last:border-b-0">
                    <div className="grid gap-0.5 text-[12.5px]">
                      <strong className="font-semibold text-ink">{a.approver}</strong>
                      <span className="text-ink-2">
                        {fmtDate(a.at)}
                        {a.comment ? ` · ${a.comment}` : ''}
                      </span>
                    </div>
                    <StatusBadge
                      tone={a.decision === 'approved' ? 'good' : 'bad'}
                      label={a.decision === 'approved' ? 'Approuvée' : 'Refusée'}
                    />
                  </div>
                ))}
              </div>
            </div>
          ) : null}

          {operation?.plan ? <PlanSteps plan={operation.plan} /> : null}

          <div className="grid gap-2.5">
            <span className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Journal d’exécution</span>
            {logs.length > 0 ? (
              <div className="log-terminal">
                <pre className="log-pre">
                  {logs.map((line) => `[${fmtDate(line.ts)}] ${line.level} ${line.step}: ${line.message}`).join('\n')}
                </pre>
              </div>
            ) : (
              <p className="text-[12.5px] text-ink-2">Aucune ligne enregistrée.</p>
            )}
          </div>
        </div>
      </aside>
    </div>
  )
}
