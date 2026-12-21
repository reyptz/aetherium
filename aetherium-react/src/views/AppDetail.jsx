import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, asArray, fmtDate } from '../api'
import {
  ConfirmDialog,
  EmptyState,
  ErrorBanner,
  Field,
  SearchInput,
  Spinner,
  StatusBadge,
  SuccessBanner,
} from '../components/ui'

const TABS = [
  { id: 'overview', label: 'Aperçu' },
  { id: 'envs', label: 'Variables' },
  { id: 'logs', label: 'Logs' },
  { id: 'rollback', label: 'Rollback' },
]

function textValue(value) {
  if (value === null || value === undefined || value === '') return '—'
  return String(value)
}

function formatLogs(value) {
  if (!value) return 'Aucun log disponible.'
  if (typeof value === 'string') return value
  if (Array.isArray(value)) return value.map((line) => (typeof line === 'string' ? line : JSON.stringify(line))).join('\n')
  if (typeof value === 'object') {
    if (typeof value.logs === 'string') return value.logs
    if (Array.isArray(value.logs)) return value.logs.map((line) => (typeof line === 'string' ? line : JSON.stringify(line))).join('\n')
    return JSON.stringify(value, null, 2)
  }
  return String(value)
}

function Kv({ label, children, wide = false }) {
  return (
    <div className={`grid content-start gap-1 bg-surface p-3.5 ${wide ? 'sm:col-span-2' : ''}`}>
      <dt className="text-[11px] font-medium uppercase tracking-wider text-ink-3">{label}</dt>
      <dd className="text-[13.5px] font-semibold text-ink">{children}</dd>
    </div>
  )
}

export default function AppDetail({ app, token, onClose, onChanged }) {
  const uuid = app.uuid
  const [detail, setDetail] = useState(app)
  const [tab, setTab] = useState('overview')
  const [envs, setEnvs] = useState(null)
  const [revealedEnv, setRevealedEnv] = useState({})
  const [logs, setLogs] = useState(null)
  const [logFilter, setLogFilter] = useState('')
  const [copiedLogs, setCopiedLogs] = useState(false)
  const [rollback, setRollback] = useState(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [confirmState, setConfirmState] = useState(null)
  const [envForm, setEnvForm] = useState({
    key: '',
    value: '',
    is_preview: false,
    is_literal: false,
    is_runtime: true,
    is_buildtime: false,
  })
  const [rollbackCommit, setRollbackCommit] = useState('')

  const loadDetail = useCallback(() => {
    api(`/v1/coolify/applications/${uuid}`, { token })
      .then((data) => {
        setDetail(data)
        setError('')
        setLoading(false)
      })
      .catch((err) => {
        setError(err.message)
        setLoading(false)
      })
  }, [token, uuid])

  useEffect(() => {
    queueMicrotask(() => loadDetail())
  }, [loadDetail])

  useEffect(() => {
    function onKeyDown(event) {
      if (event.key === 'Escape' && !confirmState) onClose()
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [onClose, confirmState])

  const loadEnvs = useCallback(() => {
    api(`/v1/coolify/applications/${uuid}/envs`, { token })
      .then((data) => {
        setEnvs(asArray(data))
        setError('')
      })
      .catch((err) => setError(err.message))
  }, [token, uuid])

  const loadLogs = useCallback(() => {
    api(`/v1/coolify/applications/${uuid}/logs`, { token })
      .then((data) => {
        setLogs(data)
        setError('')
      })
      .catch((err) => setError(err.message))
  }, [token, uuid])

  const loadRollback = useCallback(() => {
    api(`/v1/coolify/applications/${uuid}/rollback-images`, { token })
      .then((data) => {
        setRollback(data)
        setError('')
      })
      .catch(() => setRollback({ current: null, images: [] }))
  }, [token, uuid])

  useEffect(() => {
    queueMicrotask(() => {
      if (tab === 'envs' && envs === null) loadEnvs()
      if (tab === 'logs' && logs === null) loadLogs()
      if (tab === 'rollback' && rollback === null) loadRollback()
    })
  }, [tab, envs, logs, rollback, loadEnvs, loadLogs, loadRollback])

  async function executeAction({ name, path, body = {}, method = 'POST', onSuccess }) {
    setBusy(name)
    setError('')
    setMessage('')
    try {
      const data = await api(path, { method, body, token })
      setMessage(data?.message || `${name} : action exécutée.`)
      onChanged?.()
      loadDetail()
      onSuccess?.()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy('')
      setConfirmState(null)
    }
  }

  async function submitEnv(event) {
    event.preventDefault()
    if (!envForm.key.trim()) return
    setBusy('env')
    setError('')
    setMessage('')
    try {
      await api(`/v1/coolify/applications/${uuid}/envs`, { method: 'POST', body: envForm, token })
      setMessage(`Variable ${envForm.key} ajoutée.`)
      setEnvForm({ key: '', value: '', is_preview: false, is_literal: false, is_runtime: true, is_buildtime: false })
      loadEnvs()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy('')
    }
  }

  const rawLogText = useMemo(() => formatLogs(logs), [logs])
  const filteredLogText = useMemo(() => {
    const needle = logFilter.trim().toLowerCase()
    if (!needle) return rawLogText
    return rawLogText
      .split('\n')
      .filter((line) => line.toLowerCase().includes(needle))
      .join('\n') || 'Aucune ligne correspondante.'
  }, [rawLogText, logFilter])

  function copyLogs() {
    navigator.clipboard?.writeText(filteredLogText)
    setCopiedLogs(true)
    setTimeout(() => setCopiedLogs(false), 1600)
  }

  const name = detail.name || app.name || uuid
  const fqdn = detail.fqdn || app.fqdn

  const lifecycle = [
    {
      name: 'deploy',
      label: 'Déployer',
      primary: true,
      confirm: {
        title: `Déployer ${name} ?`,
        description: 'Un nouveau build et déploiement sera mis en file dans Coolify.',
        confirmLabel: 'Déployer maintenant',
        action: { name: 'deploy', path: '/v1/coolify/deploy', body: { uuid } },
      },
    },
    {
      name: 'start',
      label: 'Démarrer',
      action: { name: 'start', path: `/v1/coolify/applications/${uuid}/start` },
    },
    {
      name: 'restart',
      label: 'Redémarrer',
      action: { name: 'restart', path: `/v1/coolify/applications/${uuid}/restart` },
    },
    {
      name: 'stop',
      label: 'Arrêter',
      danger: true,
      confirm: {
        title: `Arrêter ${name} ?`,
        description: 'Les conteneurs actifs seront arrêtés immédiatement et le trafic sera interrompu.',
        confirmLabel: 'Arrêter l’application',
        tone: 'danger',
        action: { name: 'stop', path: `/v1/coolify/applications/${uuid}/stop` },
      },
    },
  ]

  return (
    <div
      className="fixed inset-0 z-[70] flex animate-fade-in justify-end backdrop-blur-sm"
      style={{ background: 'var(--overlay)' }}
      onClick={(event) => event.target === event.currentTarget && onClose()}
    >
      <aside
        className="flex h-full w-[min(720px,100%)] animate-slide-in flex-col border-l border-hairline bg-canvas shadow-drawer"
        role="dialog"
        aria-modal="true"
        aria-label={`Inspecteur ${name}`}
      >
        <header className="flex items-start justify-between gap-4 border-b border-hairline px-6 py-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2.5">
              <h2 className="truncate text-[1.1rem] font-semibold tracking-tight text-ink">{name}</h2>
              <StatusBadge status={detail.status || app.status} />
            </div>
            <p className="mono mt-1 text-[12px] text-ink-2">{uuid}</p>
          </div>
          <button type="button" className="btn btn-sm btn-ghost shrink-0" onClick={onClose} aria-label="Fermer l’inspecteur">
            Fermer <span className="kbd">ESC</span>
          </button>
        </header>

        <div className="border-b border-hairline px-6 py-3">
          <div className="segmented" role="tablist" aria-label="Sections de l’inspecteur">
            {TABS.map((item) => (
              <button
                key={item.id}
                type="button"
                role="tab"
                aria-selected={tab === item.id}
                className={tab === item.id ? 'segmented-btn is-active' : 'segmented-btn'}
                onClick={() => setTab(item.id)}
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid flex-1 content-start gap-5 overflow-y-auto p-6">
          <ErrorBanner error={error} />
          <SuccessBanner message={message} onDismiss={() => setMessage('')} />
          {loading ? <Spinner label="Chargement de l’inspecteur…" /> : null}

          {!loading && tab === 'overview' ? (
            <div className="grid gap-5">
              <dl className="grid grid-cols-1 gap-px overflow-hidden rounded-xl border border-hairline bg-hairline sm:grid-cols-2">
                <Kv label="Domaine">
                  {fqdn ? (
                    <a href={fqdn} target="_blank" rel="noreferrer" className="text-accent-ink underline-offset-2 hover:underline">
                      {fqdn}
                    </a>
                  ) : (
                    '—'
                  )}
                </Kv>
                <Kv label="Build pack">{textValue(detail.build_pack)}</Kv>
                <Kv label="Dépôt Git">
                  <span className="mono text-[12.5px] font-medium">{textValue(detail.git_repository)}</span>
                </Kv>
                <Kv label="Branche">
                  <span className="mono text-[12.5px] font-medium">{textValue(detail.git_branch)}</span>
                </Kv>
                <Kv label="Image" wide>
                  <span className="mono text-[12.5px] font-medium">
                    {textValue(detail.docker_registry_image_name)}
                    {detail.docker_registry_image_tag ? `:${detail.docker_registry_image_tag}` : ''}
                  </span>
                </Kv>
                <Kv label="Dernière mise à jour">{fmtDate(detail.updated_at)}</Kv>
              </dl>

              <div className="grid gap-2.5">
                <span className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Cycle de vie</span>
                <div className="flex flex-wrap items-center gap-2">
                  {lifecycle.map((action) => (
                    <button
                      key={action.name}
                      type="button"
                      className={`btn ${action.primary ? 'btn-primary' : ''} ${action.danger ? 'btn-danger' : ''}`.trim()}
                      disabled={busy === action.name}
                      onClick={() => {
                        if (action.confirm) setConfirmState(action.confirm)
                        else executeAction(action.action)
                      }}
                    >
                      {busy === action.name ? 'En cours…' : action.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          ) : null}

          {!loading && tab === 'envs' ? (
            <div className="grid gap-5">
              <form className="card grid gap-4 p-4" onSubmit={submitEnv}>
                <div className="grid gap-3 sm:grid-cols-2">
                  <Field label="Clé">
                    <input
                      className="mono"
                      value={envForm.key}
                      onChange={(e) => setEnvForm({ ...envForm, key: e.target.value })}
                      placeholder="API_KEY"
                      required
                    />
                  </Field>
                  <Field label="Valeur">
                    <input
                      type="password"
                      autoComplete="off"
                      value={envForm.value}
                      onChange={(e) => setEnvForm({ ...envForm, value: e.target.value })}
                      placeholder="••••••••"
                    />
                  </Field>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
                    <label className="inline-flex items-center gap-2 text-[13px] text-ink-2">
                      <input type="checkbox" checked={envForm.is_runtime} onChange={(e) => setEnvForm({ ...envForm, is_runtime: e.target.checked })} />
                      Runtime
                    </label>
                    <label className="inline-flex items-center gap-2 text-[13px] text-ink-2">
                      <input type="checkbox" checked={envForm.is_buildtime} onChange={(e) => setEnvForm({ ...envForm, is_buildtime: e.target.checked })} />
                      Build
                    </label>
                    <label className="inline-flex items-center gap-2 text-[13px] text-ink-2">
                      <input type="checkbox" checked={envForm.is_preview} onChange={(e) => setEnvForm({ ...envForm, is_preview: e.target.checked })} />
                      Preview
                    </label>
                    <label className="inline-flex items-center gap-2 text-[13px] text-ink-2">
                      <input type="checkbox" checked={envForm.is_literal} onChange={(e) => setEnvForm({ ...envForm, is_literal: e.target.checked })} />
                      Littéral
                    </label>
                  </div>
                  <button className="btn btn-primary btn-sm" type="submit" disabled={busy === 'env'}>
                    {busy === 'env' ? 'Ajout…' : 'Ajouter'}
                  </button>
                </div>
              </form>

              {envs === null ? <Spinner label="Chargement des variables…" /> : null}
              {Array.isArray(envs) && envs.length === 0 ? <EmptyState title="Aucune variable configurée" /> : null}
              {Array.isArray(envs) && envs.length > 0 ? (
                <div className="card overflow-x-auto">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Clé</th>
                        <th>Valeur</th>
                        <th>Portée</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody>
                      {envs.map((env, index) => {
                        const envKey = env.uuid || env.id || index
                        const isRevealed = Boolean(revealedEnv[envKey])
                        return (
                          <tr key={envKey}>
                            <td className="mono">{env.key}</td>
                            <td className="mono">
                              {env.is_shown_once ? (
                                <span className="text-ink-2">•••••• (secret)</span>
                              ) : (
                                <button
                                  type="button"
                                  className="btn btn-sm btn-ghost mono"
                                  onClick={() => setRevealedEnv((prev) => ({ ...prev, [envKey]: !prev[envKey] }))}
                                  title="Afficher / masquer"
                                >
                                  {isRevealed ? textValue(env.value) : '••••••••'}
                                </button>
                              )}
                            </td>
                            <td className="text-[12.5px] text-ink-2">
                              {[env.is_runtime && 'runtime', env.is_buildtime && 'build', env.is_preview && 'preview']
                                .filter(Boolean)
                                .join(', ') || '—'}
                            </td>
                            <td>
                              <div className="flex justify-end">
                                <button
                                  type="button"
                                  className="btn btn-sm btn-danger"
                                  disabled={busy === `env-${envKey}`}
                                  onClick={() =>
                                    setConfirmState({
                                      title: `Supprimer ${env.key} ?`,
                                      description: 'La variable sera supprimée de la configuration Coolify.',
                                      confirmLabel: 'Supprimer',
                                      tone: 'danger',
                                      action: {
                                        name: `env-${envKey}`,
                                        path: `/v1/coolify/applications/${uuid}/envs/${env.uuid || env.id}`,
                                        method: 'DELETE',
                                        onSuccess: loadEnvs,
                                      },
                                    })
                                  }
                                >
                                  Supprimer
                                </button>
                              </div>
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              ) : null}
            </div>
          ) : null}

          {!loading && tab === 'logs' ? (
            logs === null ? (
              <Spinner label="Chargement des logs…" />
            ) : (
              <div className="log-terminal">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-hairline px-4 py-3">
                  <SearchInput value={logFilter} onChange={setLogFilter} placeholder="Filtrer les logs…" label="Filtrer les logs" />
                  <div className="flex items-center gap-2">
                    <button type="button" className="btn btn-sm btn-ghost" onClick={loadLogs}>
                      Actualiser
                    </button>
                    <button type="button" className="btn btn-sm" onClick={copyLogs}>
                      {copiedLogs ? 'Copié' : 'Copier'}
                    </button>
                  </div>
                </div>
                <pre className="log-pre">{filteredLogText}</pre>
              </div>
            )
          ) : null}

          {!loading && tab === 'rollback' ? (
            rollback === null ? (
              <Spinner label="Chargement des images…" />
            ) : (
              <div className="grid gap-5">
                <dl className="grid grid-cols-1 gap-px overflow-hidden rounded-xl border border-hairline bg-hairline sm:grid-cols-2">
                  <Kv label="Version active">
                    <span className="mono text-[12.5px] font-medium">{rollback.current || '—'}</span>
                  </Kv>
                  <Kv label="Cible sélectionnée">
                    <span className="mono text-[12.5px] font-medium">{rollbackCommit || 'Aucune'}</span>
                  </Kv>
                </dl>

                {asArray(rollback.images).length === 0 ? (
                  <EmptyState title="Aucune image de rollback" hint="Les images construites précédemment apparaîtront ici." />
                ) : (
                  <>
                    <div className="card overflow-x-auto">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Tag</th>
                            <th>Source</th>
                            <th>Créée le</th>
                            <th />
                          </tr>
                        </thead>
                        <tbody>
                          {asArray(rollback.images).map((image, index) => (
                            <tr
                              key={`${image.tag}-${index}`}
                              className={`is-clickable ${rollbackCommit === image.tag ? 'bg-accent-soft' : ''}`.trim()}
                              onClick={() => setRollbackCommit(image.tag)}
                            >
                              <td className="mono">
                                {image.tag}
                                {image.is_current ? <span className="chip chip-good ml-2">actuelle</span> : null}
                              </td>
                              <td className="text-ink-2">{image.source}</td>
                              <td className="tnum">{fmtDate(image.created_at)}</td>
                              <td>
                                <div className="flex justify-end">
                                  <button
                                    type="button"
                                    className="btn btn-sm btn-ghost"
                                    onClick={() => setRollbackCommit(image.tag)}
                                  >
                                    {rollbackCommit === image.tag ? 'Sélectionnée' : 'Choisir'}
                                  </button>
                                </div>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <input
                        className="control mono h-9 flex-1"
                        value={rollbackCommit}
                        onChange={(e) => setRollbackCommit(e.target.value)}
                        placeholder="Tag ou hash de commit cible"
                        aria-label="Tag ou hash de commit cible"
                      />
                      <button
                        type="button"
                        className="btn btn-danger"
                        disabled={!rollbackCommit || busy === 'rollback'}
                        onClick={() =>
                          setConfirmState({
                            title: `Rollback vers ${rollbackCommit} ?`,
                            description: `L’application ${name} sera redéployée avec l’image ${rollbackCommit}.`,
                            confirmLabel: 'Exécuter le rollback',
                            tone: 'danger',
                            action: {
                              name: 'rollback',
                              path: `/v1/coolify/applications/${uuid}/rollback`,
                              body: { commit: rollbackCommit },
                              onSuccess: () => {
                                setRollback(null)
                                setRollbackCommit('')
                                loadRollback()
                              },
                            },
                          })
                        }
                      >
                        {busy === 'rollback' ? 'Rollback…' : 'Exécuter le rollback'}
                      </button>
                    </div>
                  </>
                )}
              </div>
            )
          ) : null}
        </div>
      </aside>

      <ConfirmDialog
        open={Boolean(confirmState)}
        title={confirmState?.title || ''}
        description={confirmState?.description}
        confirmLabel={confirmState?.confirmLabel || 'Confirmer'}
        tone={confirmState?.tone || 'primary'}
        busy={Boolean(busy)}
        onConfirm={() => confirmState && executeAction(confirmState.action)}
        onCancel={() => setConfirmState(null)}
      />
    </div>
  )
}
