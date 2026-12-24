import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, asArray, fmtDate, fmtRelative, isActiveStatus } from '../api'
import Icon from '../components/Icon'
import {
  ConfirmDialog,
  EmptyState,
  ErrorBanner,
  SearchInput,
  Spinner,
  StatusBadge,
  SuccessBanner,
  Surface,
} from '../components/ui'
import { OperationDetails, SocleOperationForm } from '../components/SocleModals'
import { approvalText, isStoppable, opEnvironment, opKind, opSubject, stopNotice } from '../operations'

function Count({ value }) {
  return (
    <span className="ml-0.5 rounded-full bg-neutral-soft px-1.5 py-0.5 text-[11px] font-medium tnum text-ink-3">
      {value ?? '—'}
    </span>
  )
}

function QueueRow({ item, busyKey, onInspect, onReject, onApprove, onCancel }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-4 border-b border-hairline px-5 py-3.5 last:border-b-0">
      <div className="grid min-w-0 flex-1 gap-1.5">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="tag">{item.kind}</span>
          <strong className="text-[13.5px] font-semibold text-ink">{item.title}</strong>
          <StatusBadge status={item.status} />
          {item.raw.interruption && item.status === 'running' ? <StatusBadge tone="warn" label="Interruption demandée" /> : null}
        </div>
        <p className="truncate text-[12.5px] text-ink-2">
          <span className="mono">{item.id}</span> · {item.subtitle} · {fmtRelative(item.createdAt)}
          {item.status === 'awaiting_approval' && item.raw.approval_expires_at
            ? ` · expire ${fmtRelative(item.raw.approval_expires_at)}`
            : ''}
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-2">
          <button type="button" className="btn btn-sm btn-ghost" onClick={() => onInspect(item.id)}>
            Inspecter
          </button>
          {item.status === 'awaiting_approval' ? (
            <>
              <button
                type="button"
                className="btn btn-sm btn-danger"
                disabled={busyKey === item.id}
                onClick={() => onReject(item)}
              >
                Rejeter
              </button>
              <button
                type="button"
                className="btn btn-sm btn-success"
                disabled={busyKey === item.id}
                onClick={() => onApprove(item.raw)}
              >
                Approuver
              </button>
            </>
          ) : null}
          {isStoppable(item.raw) ? (
            <button
              type="button"
              className="btn btn-sm btn-danger"
              disabled={busyKey === item.id}
              onClick={() => onCancel(item.raw)}
            >
              {item.status === 'running' ? 'Interrompre' : 'Annuler'}
            </button>
          ) : null}
      </div>
    </div>
  )
}

export default function Workloads({
  token,
  subTab = 'socle',
  onSubTabChange,
  initialOpId,
  openNewSocle,
  onClearInitials,
}) {
  const [environments, setEnvironments] = useState(null)
  const [operations, setOperations] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')

  const [query, setQuery] = useState('')
  const [queueFilter, setQueueFilter] = useState('all')
  const [socleForm, setSocleForm] = useState(null)
  const [inspectOpId, setInspectOpId] = useState(null)
  const [confirmState, setConfirmState] = useState(null)
  const [busyKey, setBusyKey] = useState('')

  const activeOpId = inspectOpId || initialOpId
  const activeSocleForm = socleForm || (openNewSocle ? {} : null)

  const load = useCallback((showLoading = false) => {
    if (showLoading) {
      setLoading(true)
      setError('')
    }
    Promise.allSettled([
      api('/v1/socle/environments', { token }),
      api('/v1/socle/operations?limit=50', { token }),
    ]).then(([envsRes, opsRes]) => {
      const errs = []
      if (envsRes.status === 'fulfilled') setEnvironments(asArray(envsRes.value))
      else errs.push(`environnements : ${envsRes.reason?.message || envsRes.reason}`)

      if (opsRes.status === 'fulfilled') setOperations(asArray(opsRes.value))
      else errs.push(`opérations : ${opsRes.reason?.message || opsRes.reason}`)

      setError(errs.join(' · '))
      setLoading(false)
    })
  }, [token])

  useEffect(() => {
    queueMicrotask(() => load())
  }, [load])

  const filteredEnvs = useMemo(() => {
    const list = environments || []
    const needle = query.trim().toLowerCase()
    if (!needle) return list
    return list.filter(
      (env) =>
        env.name.toLowerCase().includes(needle) ||
        env.tier.toLowerCase().includes(needle) ||
        asArray(env.services).some((s) => s.name.toLowerCase().includes(needle)),
    )
  }, [environments, query])

  const queueItems = useMemo(() => {
    const ops = (operations || []).map((op) => ({
      kind: 'socle',
      id: op.id,
      title: `${opKind(op)} · ${opSubject(op)}`,
      subtitle: `${opEnvironment(op)} · par ${op.requested_by} · ${approvalText(op)}`,
      status: op.status,
      createdAt: op.created_at,
      raw: op,
    }))
    const merged = ops.sort((a, b) => new Date(b.createdAt || 0) - new Date(a.createdAt || 0))
    const needle = query.trim().toLowerCase()

    return merged.filter((item) => {
      if (queueFilter === 'pending' && item.status !== 'awaiting_approval') return false
      if (queueFilter === 'active' && !isActiveStatus(item.status)) return false
      if (!needle) return true
      return [item.id, item.title, item.subtitle, item.status].some((v) => String(v).toLowerCase().includes(needle))
    })
  }, [operations, queueFilter, query])

  const activeQueueCount = useMemo(
    () => (operations || []).filter((o) => isActiveStatus(o.status)).length,
    [operations],
  )

  async function runConfirmed(reason) {
    if (!confirmState) return
    setBusyKey(confirmState.key)
    setError('')
    setMessage('')
    try {
      const body = { [confirmState.reasonField]: reason }
      const result = await api(confirmState.path, { method: 'POST', body, token })
      setMessage(confirmState.success(result))
      setConfirmState(null)
      confirmState.onSuccess?.()
      load()
    } catch (err) {
      setError(err.message)
      setConfirmState(null)
    } finally {
      setBusyKey('')
    }
  }

  async function approveOp(op) {
    setBusyKey(op.id)
    setError('')
    setMessage('')
    try {
      await api(`/v1/socle/operations/${op.id}/approve`, { method: 'POST', body: {}, token })
      setMessage(`Opération ${op.id} approuvée.`)
      load()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusyKey('')
    }
  }

  function requestReject(item) {
    setConfirmState({
      key: item.id,
      title: `Rejeter ${item.id} ?`,
      description: 'La demande sera refusée définitivement et consignée dans l’audit.',
      confirmLabel: 'Rejeter',
      tone: 'danger',
      reasonField: 'comment',
      reasonLabel: 'Motif du rejet',
      reasonRequired: true,
      path: `/v1/socle/operations/${item.id}/reject`,
      success: () => `Opération ${item.id} rejetée.`,
    })
  }

  function requestStop(op, onSuccess) {
    const running = op.status === 'running'
    setConfirmState({
      key: op.id,
      title: running ? `Interrompre ${op.id} ?` : `Annuler ${op.id} ?`,
      description: stopNotice(op),
      confirmLabel: running ? 'Interrompre' : 'Annuler l’opération',
      tone: 'danger',
      reasonField: 'reason',
      reasonLabel: 'Motif (consigné dans l’audit)',
      path: `/v1/socle/operations/${op.id}/cancel`,
      success: (result) =>
        result?.status === 'cancelled'
          ? `Opération ${op.id} annulée.`
          : `Interruption de ${op.id} demandée : l’étape en cours s’arrête.`,
      onSuccess,
    })
  }

  const QUEUE_FILTERS = [
    { id: 'all', label: 'Tout' },
    { id: 'pending', label: 'En attente' },
    { id: 'active', label: 'Non terminées' },
  ]

  return (
    <div className="grid animate-fade-up gap-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          className="segmented max-sm:w-full max-sm:justify-between"
          role="tablist"
          aria-label="Sous-vues Workloads"
        >
          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'socle'}
            className={subTab === 'socle' ? 'segmented-btn is-active' : 'segmented-btn'}
            onClick={() => onSubTabChange('socle')}
          >
            <Icon name="socleops" className="text-[11.5px]" />
            Socle
            <Count value={environments ? environments.length : '—'} />
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'queue'}
            className={subTab === 'queue' ? 'segmented-btn is-active' : 'segmented-btn'}
            onClick={() => onSubTabChange('queue')}
          >
            <Icon name="queue" className="text-[11.5px]" />
            File d’exécution
            <Count value={activeQueueCount} />
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <SearchInput value={query} onChange={setQuery} placeholder="Filtrer…" />
          <button type="button" className="btn btn-primary" onClick={() => setSocleForm({})}>
            Nouvelle opération
          </button>
        </div>
      </div>

      <ErrorBanner error={error} onRetry={() => load(true)} />
      <SuccessBanner message={message} onDismiss={() => setMessage('')} />
      {loading && !environments ? <Spinner label="Chargement des workloads…" /> : null}

      {subTab === 'socle' && !loading ? (
        <div className="grid gap-4">
          {filteredEnvs.length === 0 ? (
            <Surface>
              <EmptyState title="Aucun environnement Socle" />
            </Surface>
          ) : (
            filteredEnvs.map((env) => (
              <section key={env.name} className="card">
                <header className="card-head">
                  <div className="grid gap-1">
                    <div className="flex items-center gap-2.5">
                      <h2 className="text-[15px] font-semibold tracking-tight text-ink">{env.name}</h2>
                      <span className="tag">{env.tier}</span>
                    </div>
                    <p className="text-[12.5px] text-ink-2">
                      Politique : {env.policy}
                      {env.promote_from ? ` · promotion depuis ${env.promote_from}` : ''}
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusBadge
                      status={env.change_window_open ? 'ok' : 'neutral'}
                      label={env.change_window_open ? 'Fenêtre ouverte' : 'Fenêtre fermée'}
                    />
                    {env.freeze ? <StatusBadge status="error" label={`Freeze : ${env.freeze}`} /> : null}
                    {env.maintenance ? <StatusBadge status="warning" label="Maintenance" /> : null}
                  </div>
                </header>

                {asArray(env.services).length === 0 ? (
                  <EmptyState title="Aucun service déclaré" />
                ) : (
                  <div className="overflow-x-auto">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Service</th>
                          <th>Cible</th>
                          <th>Stratégie</th>
                          <th>Version</th>
                          <th>Déployé par</th>
                          <th>État</th>
                          <th />
                        </tr>
                      </thead>
                      <tbody>
                        {asArray(env.services).map((service) => (
                          <tr key={`${env.name}-${service.name}`}>
                            <td>
                              <strong className="font-semibold text-ink">{service.name}</strong>
                              <div className="text-[12px] text-ink-2">{service.team}</div>
                            </td>
                            <td>
                              <div className="text-ink">{service.target}</div>
                              <div className="text-[12px] text-ink-2">{service.provider}</div>
                            </td>
                            <td className="text-ink-2">{service.strategy}</td>
                            <td>
                              <div className="mono text-[12.5px] text-ink">{service.version || '—'}</div>
                              <div className="mono text-[12px] text-ink-2">{service.image_ref || ''}</div>
                            </td>
                            <td>
                              <div className="text-ink">{service.deployed_by || '—'}</div>
                              <div className="tnum text-[12px] text-ink-2">{fmtDate(service.deployed_at)}</div>
                            </td>
                            <td>
                              {service.drift ? (
                                <div className="grid gap-1">
                                  <div><StatusBadge status="warning" label="Dérive" /></div>
                                  <span className="max-w-[260px] text-[12px] text-ink-2">{service.drift}</span>
                                </div>
                              ) : (
                                <StatusBadge
                                  status={service.version ? 'ok' : 'neutral'}
                                  label={service.version ? 'Conforme' : 'Jamais déployé'}
                                />
                              )}
                            </td>
                            <td>
                              <div className="flex justify-end">
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  onClick={() =>
                                    setSocleForm({ environment: env.name, service: service.name, kind: 'deploy' })
                                  }
                                >
                                  Opération
                                </button>
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            ))
          )}
        </div>
      ) : null}

      {subTab === 'queue' && !loading ? (
        <Surface
          title="File d’exécution"
          subtitle="Opérations Socle en attente, en cours et terminées"
          flush
          actions={
            <div className="segmented" role="group" aria-label="Filtrer la file">
              {QUEUE_FILTERS.map((filter) => (
                <button
                  key={filter.id}
                  type="button"
                  aria-pressed={queueFilter === filter.id}
                  className={queueFilter === filter.id ? 'segmented-btn is-active' : 'segmented-btn'}
                  onClick={() => setQueueFilter(filter.id)}
                >
                  {filter.label}
                </button>
              ))}
            </div>
          }
        >
          {queueItems.length === 0 ? (
            <EmptyState
              title="Aucun élément dans la file"
              hint="Les opérations Socle apparaîtront ici."
            />
          ) : (
            <div>
              {queueItems.map((item) => (
                <QueueRow
                  key={`${item.kind}-${item.id}`}
                  item={item}
                  busyKey={busyKey}
                  onInspect={(id) => setInspectOpId(id)}
                  onReject={requestReject}
                  onApprove={approveOp}
                  onCancel={(op) => requestStop(op)}
                />
              ))}
            </div>
          )}
        </Surface>
      ) : null}

      {activeSocleForm ? (
        <SocleOperationForm
          environments={environments || []}
          initial={activeSocleForm}
          token={token}
          onClose={() => {
            setSocleForm(null)
            onClearInitials?.()
          }}
          onDone={load}
        />
      ) : null}

      {activeOpId ? (
        <OperationDetails
          operationId={activeOpId}
          token={token}
          onStop={requestStop}
          onClose={() => {
            setInspectOpId(null)
            onClearInitials?.()
          }}
        />
      ) : null}

      <ConfirmDialog
        open={Boolean(confirmState)}
        title={confirmState?.title || ''}
        description={confirmState?.description}
        confirmLabel={confirmState?.confirmLabel || 'Confirmer'}
        tone={confirmState?.tone || 'primary'}
        withReason
        reasonLabel={confirmState?.reasonLabel}
        reasonRequired={Boolean(confirmState?.reasonRequired)}
        busy={Boolean(busyKey)}
        onConfirm={runConfirmed}
        onCancel={() => setConfirmState(null)}
      />
    </div>
  )
}
