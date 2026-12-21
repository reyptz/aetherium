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
import { CoolifyProjects, CoolifyServers } from '../components/CoolifyResources'
import AppDetail from './AppDetail'

function opKind(op) {
  return op?.request?.action?.kind || op?.kind || 'opération'
}

function opSubject(op) {
  const action = op?.request?.action || {}
  return action.service || action.subject || action.stack || action.policy || action.target || action.runbook || op?.id || '—'
}

function opEnvironment(op) {
  return op?.request?.environment || op?.environment || '—'
}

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
        </div>
        <p className="truncate text-[12.5px] text-ink-2">
          <span className="mono">{item.id}</span> · {item.subtitle} · {fmtRelative(item.createdAt)}
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {item.kind === 'socle' ? (
          <>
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
            {['queued', 'running', 'in_progress', 'awaiting_approval'].includes(item.status) ? (
              <button
                type="button"
                className="btn btn-sm btn-danger"
                disabled={busyKey === item.id}
                onClick={() => onCancel(item)}
              >
                Annuler
              </button>
            ) : null}
          </>
        ) : (
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            onClick={() => onInspect(item.id, 'coolify')}
          >
            Détail
          </button>
        )}
        {item.kind === 'coolify' && isActiveStatus(item.status) ? (
          <button
            type="button"
            className="btn btn-sm btn-danger"
            disabled={busyKey === item.id}
            onClick={() => onCancel(item)}
          >
            Annuler
          </button>
        ) : null}
      </div>
    </div>
  )
}

export default function Workloads({
  token,
  subTab = 'apps',
  onSubTabChange,
  initialApp,
  initialOpId,
  openNewSocle,
  onClearInitials,
}) {
  const [apps, setApps] = useState(null)
  const [deployments, setDeployments] = useState(null)
  const [environments, setEnvironments] = useState(null)
  const [operations, setOperations] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')

  const [query, setQuery] = useState('')
  const [queueFilter, setQueueFilter] = useState('all')
  const [selectedApp, setSelectedApp] = useState(null)
  const [socleForm, setSocleForm] = useState(null)
  const [inspectOpId, setInspectOpId] = useState(null)
  const [inspectDep, setInspectDep] = useState(null)
  const [confirmState, setConfirmState] = useState(null)
  const [busyKey, setBusyKey] = useState('')

  const activeApp = selectedApp || initialApp
  const activeOpId = inspectOpId || initialOpId
  const activeSocleForm = socleForm || (openNewSocle ? {} : null)

  const load = useCallback((showLoading = false) => {
    if (showLoading) {
      setLoading(true)
      setError('')
    }
    Promise.allSettled([
      api('/v1/coolify/applications', { token }),
      api('/v1/coolify/deployments', { token }),
      api('/v1/socle/environments', { token }),
      api('/v1/socle/operations?limit=50', { token }),
    ]).then(([appsRes, depsRes, envsRes, opsRes]) => {
      const errs = []
      if (appsRes.status === 'fulfilled') setApps(asArray(appsRes.value))
      else errs.push(`applications : ${appsRes.reason?.message || appsRes.reason}`)

      if (depsRes.status === 'fulfilled') setDeployments(asArray(depsRes.value))
      else errs.push(`déploiements : ${depsRes.reason?.message || depsRes.reason}`)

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

  const filteredApps = useMemo(() => {
    const list = apps || []
    const needle = query.trim().toLowerCase()
    if (!needle) return list
    return list.filter((app) =>
      [app.name, app.uuid, app.fqdn, app.git_repository, app.git_branch, app.status]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(needle)),
    )
  }, [apps, query])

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
      subtitle: `${opEnvironment(op)} · par ${op.requested_by} · ${asArray(op.approvals).length}/${op.required_approvals || 0} approbations`,
      status: op.status,
      createdAt: op.created_at,
      raw: op,
    }))
    const deps = (deployments || []).map((dep, idx) => ({
      kind: 'coolify',
      id: dep.deployment_uuid || dep.uuid || `dep-${idx}`,
      title: `deploy · ${dep.application_name || dep.application_id || 'Application'}`,
      subtitle: `Coolify · commit ${dep.commit || '—'}${dep.rollback ? ' · rollback' : ''}`,
      status: dep.status,
      createdAt: dep.created_at,
      raw: dep,
    }))

    const merged = [...ops, ...deps].sort((a, b) => new Date(b.createdAt || 0) - new Date(a.createdAt || 0))
    const needle = query.trim().toLowerCase()

    return merged.filter((item) => {
      if (queueFilter === 'pending' && item.status !== 'awaiting_approval') return false
      if (queueFilter === 'active' && !isActiveStatus(item.status)) return false
      if (!needle) return true
      return [item.id, item.title, item.subtitle, item.status].some((v) => String(v).toLowerCase().includes(needle))
    })
  }, [operations, deployments, queueFilter, query])

  const activeQueueCount = useMemo(() => {
    const activeOps = (operations || []).filter((o) => isActiveStatus(o.status)).length
    const activeDeps = (deployments || []).filter((d) => isActiveStatus(d.status)).length
    return activeOps + activeDeps
  }, [operations, deployments])

  async function runConfirmed(reason) {
    if (!confirmState) return
    setBusyKey(confirmState.key)
    setError('')
    setMessage('')
    try {
      const body = confirmState.withReason ? { ...confirmState.body, comment: reason, reason } : confirmState.body
      const res = await api(confirmState.path, { method: 'POST', body: body || {}, token })
      setMessage(res?.message || confirmState.successMessage || 'Action effectuée.')
      setConfirmState(null)
      load()
    } catch (err) {
      setError(err.message)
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
      description: 'L’opération sera annulée et consignée dans l’audit.',
      confirmLabel: 'Rejeter',
      tone: 'danger',
      withReason: true,
      reasonLabel: 'Motif du rejet',
      reasonRequired: true,
      path: `/v1/socle/operations/${item.id}/reject`,
      successMessage: `Opération ${item.id} rejetée.`,
    })
  }

  function requestCancel(item) {
    if (item.kind === 'socle') {
      setConfirmState({
        key: item.id,
        title: `Annuler ${item.id} ?`,
        description: 'L’exécution en cours sera interrompue.',
        confirmLabel: 'Annuler l’opération',
        tone: 'danger',
        path: `/v1/socle/operations/${item.id}/cancel`,
        body: { reason: 'annulation depuis la console' },
        successMessage: `Opération ${item.id} annulée.`,
      })
    } else {
      setConfirmState({
        key: item.id,
        title: `Annuler le déploiement ${item.id} ?`,
        description: 'Coolify interrompra le build ou le déploiement en cours.',
        confirmLabel: 'Annuler le déploiement',
        tone: 'danger',
        path: `/v1/coolify/deployments/${item.id}/cancel`,
        body: {},
        successMessage: `Déploiement ${item.id} annulé.`,
      })
    }
  }

  const QUEUE_FILTERS = [
    { id: 'all', label: 'Tout' },
    { id: 'pending', label: 'En attente' },
    { id: 'active', label: 'En cours' },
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
            aria-selected={subTab === 'apps'}
            className={subTab === 'apps' ? 'segmented-btn is-active' : 'segmented-btn'}
            onClick={() => onSubTabChange('apps')}
          >
            <Icon name="apps" className="text-[11.5px]" />
            Applications
            <Count value={apps ? apps.length : '—'} />
          </button>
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
          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'projects'}
            className={subTab === 'projects' ? 'segmented-btn is-active' : 'segmented-btn'}
            onClick={() => onSubTabChange('projects')}
          >
            <Icon name="projects" className="text-[11.5px]" />
            Projets
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'servers'}
            className={subTab === 'servers' ? 'segmented-btn is-active' : 'segmented-btn'}
            onClick={() => onSubTabChange('servers')}
          >
            <Icon name="servers" className="text-[11.5px]" />
            Serveurs
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <SearchInput value={query} onChange={setQuery} placeholder="Filtrer…" />
          {subTab === 'socle' || subTab === 'queue' ? (
            <button type="button" className="btn btn-primary" onClick={() => setSocleForm({})}>
              Nouvelle opération
            </button>
          ) : null}
        </div>
      </div>

      <ErrorBanner error={error} onRetry={() => load(true)} />
      <SuccessBanner message={message} onDismiss={() => setMessage('')} />
      {loading && !apps && !environments ? <Spinner label="Chargement des workloads…" /> : null}

      {subTab === 'apps' && !loading ? (
        <Surface
          title="Applications Coolify"
          subtitle="Cliquez sur une application pour ouvrir l’inspecteur (variables, logs, rollback)"
          flush
        >
          {filteredApps.length === 0 ? (
            <EmptyState
              title="Aucune application"
              hint={query ? 'Modifiez votre recherche.' : 'Aucune application Coolify détectée.'}
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Application</th>
                    <th>Statut</th>
                    <th>Dépôt &amp; Branche</th>
                    <th>Build</th>
                    <th>Mis à jour</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {filteredApps.map((app) => (
                    <tr key={app.uuid} className="is-clickable" onClick={() => setSelectedApp(app)}>
                      <td>
                        <strong className="font-semibold text-ink">{app.name || app.uuid}</strong>
                        {app.fqdn ? <div className="mono text-[12px] text-ink-2">{app.fqdn}</div> : null}
                      </td>
                      <td>
                        <StatusBadge status={app.status} />
                      </td>
                      <td>
                        <div className="mono text-[12.5px] text-ink">{app.git_repository || '—'}</div>
                        <div className="mono text-[12px] text-ink-2">{app.git_branch || '—'}</div>
                      </td>
                      <td className="text-ink-2">{app.build_pack || '—'}</td>
                      <td className="tnum text-[12.5px] text-ink-2">{fmtRelative(app.updated_at)}</td>
                      <td onClick={(e) => e.stopPropagation()}>
                        <div className="flex justify-end">
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() =>
                              setConfirmState({
                                key: `deploy-${app.uuid}`,
                                title: `Déployer ${app.name || app.uuid} ?`,
                                description: 'Un nouveau build Coolify sera lancé immédiatement.',
                                confirmLabel: 'Déployer',
                                path: '/v1/coolify/deploy',
                                body: { uuid: app.uuid },
                                successMessage: `Déploiement de ${app.name || app.uuid} demandé.`,
                              })
                            }
                          >
                            Déployer
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Surface>
      ) : null}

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
                                <StatusBadge status="warning" label="Dérive" />
                              ) : (
                                <StatusBadge status="ok" label="Conforme" />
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
          title="File d’exécution unifiée"
          subtitle="Opérations Socle et déploiements Coolify"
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
              hint="Les opérations Socle et déploiements Coolify apparaîtront ici."
            />
          ) : (
            <div>
              {queueItems.map((item) => (
                <QueueRow
                  key={`${item.kind}-${item.id}`}
                  item={item}
                  busyKey={busyKey}
                  onInspect={(id, kind) => {
                    if (kind === 'coolify') {
                      api(`/v1/coolify/deployments/${id}`, { token })
                        .then((data) => setInspectDep(data))
                        .catch((err) => setError(err.message))
                    } else {
                      setInspectOpId(id)
                    }
                  }}
                  onReject={requestReject}
                  onApprove={approveOp}
                  onCancel={requestCancel}
                />
              ))}
            </div>
          )}
        </Surface>
      ) : null}

      {subTab === 'projects' ? <CoolifyProjects token={token} query={query} /> : null}
      {subTab === 'servers' ? <CoolifyServers token={token} query={query} /> : null}

      {inspectDep ? (
        <div
          className="fixed inset-0 z-[70] grid animate-fade-in place-items-center p-5 backdrop-blur-sm"
          style={{ background: 'var(--overlay)' }}
          onClick={(e) => e.target === e.currentTarget && setInspectDep(null)}
        >
          <div className="flex w-[min(540px,100%)] animate-scale-in flex-col overflow-hidden rounded-2xl border border-hairline bg-surface shadow-elevated" role="dialog" aria-modal="true" aria-label="Détail déploiement">
            <header className="flex items-start justify-between gap-4 border-b border-hairline px-6 py-4">
              <div>
                <h2 className="text-[15px] font-semibold tracking-tight text-ink">Déploiement Coolify</h2>
                <p className="mono mt-1 text-[12px] text-ink-2">{inspectDep.deployment_uuid || inspectDep.uuid}</p>
              </div>
              <button type="button" className="btn btn-sm btn-ghost" onClick={() => setInspectDep(null)}>Fermer</button>
            </header>
            <div className="grid gap-3 px-6 py-5">
              <div className="flex items-center gap-2">
                <StatusBadge status={inspectDep.status} />
                {inspectDep.force_rebuild ? <span className="tag">force_rebuild</span> : null}
              </div>
              <dl className="grid grid-cols-1 gap-px overflow-hidden rounded-xl border border-hairline bg-hairline sm:grid-cols-2">
                {[
                  ['Application', inspectDep.application_name || inspectDep.application_id],
                  ['Commit', inspectDep.commit],
                  ['PR ID', inspectDep.pull_request_id ?? '—'],
                  ['Créé le', fmtDate(inspectDep.created_at)],
                ].map(([k, v]) => (
                  <div key={k} className="grid content-start gap-1 bg-surface p-3.5">
                    <dt className="text-[11px] font-medium uppercase tracking-wider text-ink-3">{k}</dt>
                    <dd className="mono text-[13px] font-semibold text-ink">{v || '—'}</dd>
                  </div>
                ))}
              </dl>
            </div>
          </div>
        </div>
      ) : null}

      {activeApp ? (
        <AppDetail
          app={activeApp}
          token={token}
          onClose={() => {
            setSelectedApp(null)
            onClearInitials?.()
          }}
          onChanged={load}
        />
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
        withReason={Boolean(confirmState?.withReason)}
        reasonLabel={confirmState?.reasonLabel}
        reasonRequired={Boolean(confirmState?.reasonRequired)}
        busy={Boolean(busyKey)}
        onConfirm={runConfirmed}
        onCancel={() => setConfirmState(null)}
      />
    </div>
  )
}
