import { useCallback, useEffect, useState } from 'react'
import { api, asArray, fmtDate, fmtRelative, isNotConfigured } from '../api'
import Icon from '../components/Icon'
import {
  EmptyState,
  ErrorBanner,
  Field,
  NoticeBanner,
  Spinner,
  StatusBadge,
  Surface,
} from '../components/ui'

function missingNotice(name, variable) {
  return `${name} n’est pas configuré. Définissez ${variable} sur aetherium-api pour l’afficher ici.`
}

const TABS = [
  { id: 'platform', label: 'Services & Santé' },
  { id: 'prometheus', label: 'Prometheus' },
  { id: 'alertmanager', label: 'Alertmanager' },
  { id: 'grafana', label: 'Grafana' },
  { id: 'sentry', label: 'Sentry' },
]

function PlatformTab({ token }) {
  const [health, setHealth] = useState(null)
  const [services, setServices] = useState(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)

  const load = useCallback(() => {
    setLoading(true)
    Promise.allSettled([
      api('/health', { token }),
      api('/v1/services', { token }),
    ]).then(([h, s]) => {
      const errs = []
      if (h.status === 'fulfilled') setHealth(h.value)
      else errs.push(`health : ${h.reason?.message || h.reason}`)
      if (s.status === 'fulfilled') setServices(s.value)
      else errs.push(`services : ${s.reason?.message || s.reason}`)
      setError(errs.join(' · '))
      setLoading(false)
    })
  }, [token])

  useEffect(() => {
    queueMicrotask(load)
  }, [load])

  const upstreams = health?.upstreams || {}
  const registry = services?.services || {}

  return (
    <div className="grid gap-5">
      <ErrorBanner error={error} onRetry={load} />
      {loading && !health ? <Spinner label="Chargement de l’état passerelle…" /> : null}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="card p-5">
          <div className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Passerelle API</div>
          <div className="mt-2"><StatusBadge status={health?.status === 'ok' ? 'ok' : 'warning'} label={health?.status || '—'} /></div>
          <div className="mono mt-1.5 text-[12px] text-ink-2">v{health?.version || '—'}</div>
        </div>
        <div className="card p-5">
          <div className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Upstreams actifs</div>
          <div className="mt-1.5 text-[26px] font-semibold tnum text-ink">
            {Object.values(upstreams).filter(Boolean).length}/{Object.keys(upstreams).length || 0}
          </div>
          <div className="mt-1 text-[12px] text-ink-2">configurés sur aetherium-api</div>
        </div>
        <div className="card p-5">
          <div className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Base de données</div>
          <div className="mt-2">
            <StatusBadge
              status={upstreams.mongodb ? 'ok' : 'error'}
              label={upstreams.mongodb ? 'MongoDB configuré' : 'MongoDB non configuré'}
            />
          </div>
          <div className="mt-1.5 text-[12px] text-ink-2">socle et Shinra</div>
        </div>
        <div className="card p-5">
          <div className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Plateforme</div>
          <div className="mt-1.5 text-[13px] text-ink-2">{services?.platform?.gitops || 'Socle GitOps'}</div>
          <div className="mt-1 text-[12px] text-ink-3">{services?.platform?.security || 'Socle + Shinra'}</div>
        </div>
      </div>

      <Surface title="Registre des services (/v1/services)" subtitle="Points d’entrée exposés par aetherium-api" flush>
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>Service</th>
                <th>Point d’entrée</th>
                <th>État</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(registry).map(([name, info]) => (
                <tr key={name}>
                  <td><strong className="font-semibold capitalize text-ink">{name}</strong></td>
                  <td className="mono text-[12.5px] text-ink-2">{info?.entrypoint || '—'}</td>
                  <td>
                    <StatusBadge
                      status={info?.configured ? 'ok' : 'neutral'}
                      label={info?.configured ? 'Configuré' : 'Non configuré'}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Surface>
    </div>
  )
}

function PrometheusTab({ token }) {
  const [promql, setPromql] = useState('up')
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [missing, setMissing] = useState(false)
  const [busy, setBusy] = useState(false)

  const run = useCallback(async (queryStr) => {
    setBusy(true)
    setError('')
    try {
      const res = await api(`/v1/observability/prometheus/api/v1/query?query=${encodeURIComponent(queryStr)}`, { token })
      setResult(res)
      setMissing(false)
    } catch (err) {
      if (isNotConfigured(err)) setMissing(true)
      else setError(err.message)
      setResult(null)
    } finally {
      setBusy(false)
    }
  }, [token])

  useEffect(() => {
    queueMicrotask(() => run('up'))
  }, [run])

  const series = asArray(result?.data?.result)

  return (
    <div className="grid gap-5">
      <Surface title="Requête PromQL" subtitle="Proxifié via /api/v1/observability/prometheus">
        <form
          className="flex flex-wrap items-end gap-3"
          onSubmit={(e) => {
            e.preventDefault()
            run(promql)
          }}
        >
          <div className="min-w-[240px] flex-1">
            <Field label="Expression PromQL">
              <input className="mono" value={promql} onChange={(e) => setPromql(e.target.value)} required />
            </Field>
          </div>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? 'Exécution…' : 'Exécuter'}
          </button>
        </form>
      </Surface>

      <ErrorBanner error={error} onRetry={() => run(promql)} />
      <NoticeBanner>{missing ? missingNotice('Prometheus', 'AETHERIUM_PROMETHEUS_URL') : null}</NoticeBanner>

      <Surface title="Résultats" subtitle={result?.data?.resultType ? `Type : ${result.data.resultType} · ${series.length} série(s)` : 'Réponse Prometheus'} flush>
        {series.length === 0 ? (
          <EmptyState title="Aucune série retournée" hint="Vérifiez votre expression PromQL ou la configuration PROMETHEUS_URL." />
        ) : (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Labels</th>
                  <th>Valeur</th>
                </tr>
              </thead>
              <tbody>
                {series.map((item, i) => (
                  <tr key={i}>
                    <td className="mono text-[12px] text-ink-2">
                      {JSON.stringify(item.metric || {})}
                    </td>
                    <td className="mono tnum text-[13px] font-semibold text-ink">
                      {Array.isArray(item.value) ? item.value[1] : JSON.stringify(item.values ?? item.value)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Surface>
    </div>
  )
}

function AlertmanagerTab({ token }) {
  const [alerts, setAlerts] = useState(null)
  const [silences, setSilences] = useState(null)
  const [error, setError] = useState('')
  const [missing, setMissing] = useState(false)
  const [loading, setLoading] = useState(true)

  const load = useCallback(() => {
    setLoading(true)
    Promise.allSettled([
      api('/v1/observability/alertmanager/api/v2/alerts', { token }),
      api('/v1/observability/alertmanager/api/v2/silences', { token }),
    ]).then(([a, s]) => {
      const errs = []
      setMissing(isNotConfigured(a.reason) || isNotConfigured(s.reason))
      if (a.status === 'fulfilled') setAlerts(asArray(a.value))
      else if (isNotConfigured(a.reason)) setAlerts([])
      else errs.push(`alertes : ${a.reason?.message || a.reason}`)
      if (s.status === 'fulfilled') setSilences(asArray(s.value))
      else if (isNotConfigured(s.reason)) setSilences([])
      else errs.push(`silences : ${s.reason?.message || s.reason}`)
      setError(errs.join(' · '))
      setLoading(false)
    })
  }, [token])

  useEffect(() => {
    queueMicrotask(load)
  }, [load])

  return (
    <div className="grid gap-5">
      <ErrorBanner error={error} onRetry={load} />
      <NoticeBanner>{missing ? missingNotice('Alertmanager', 'AETHERIUM_ALERTMANAGER_URL') : null}</NoticeBanner>
      {loading && !alerts ? <Spinner label="Chargement Alertmanager…" /> : null}

      <Surface title="Alertes actives" subtitle={`${(alerts || []).length} alerte(s)`} flush>
        {(alerts || []).length === 0 ? (
          <EmptyState title="Aucune alerte active" />
        ) : (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Alerte</th>
                  <th>Sévérité</th>
                  <th>Service</th>
                  <th>État</th>
                  <th>Résumé</th>
                  <th>Depuis</th>
                </tr>
              </thead>
              <tbody>
                {(alerts || []).map((a, i) => (
                  <tr key={a.fingerprint || i}>
                    <td><strong className="font-semibold text-ink">{a.labels?.alertname || 'Alerte'}</strong></td>
                    <td><StatusBadge status={a.labels?.severity === 'critical' ? 'error' : 'warning'} label={a.labels?.severity || 'info'} /></td>
                    <td className="mono text-[12px] text-ink-2">{a.labels?.service || '—'}</td>
                    <td><StatusBadge status={a.status?.state || 'active'} /></td>
                    <td className="text-[12.5px] text-ink-2">{a.annotations?.summary || a.annotations?.description || '—'}</td>
                    <td className="tnum text-[12px] text-ink-3">{fmtRelative(a.startsAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Surface>

      <Surface title="Silences" subtitle={`${(silences || []).length} silence(s)`} flush>
        {(silences || []).length === 0 ? (
          <EmptyState title="Aucun silence configuré" />
        ) : (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Commentaire</th>
                  <th>État</th>
                  <th>Auteur</th>
                  <th>Fin</th>
                </tr>
              </thead>
              <tbody>
                {(silences || []).map((s) => (
                  <tr key={s.id}>
                    <td className="mono text-[12px] text-ink-3">{s.id}</td>
                    <td className="text-[13px] text-ink">{s.comment || '—'}</td>
                    <td><StatusBadge status={s.status?.state === 'active' ? 'warning' : 'neutral'} label={s.status?.state || '—'} /></td>
                    <td className="text-[12.5px] text-ink-2">{s.createdBy || '—'}</td>
                    <td className="tnum text-[12px] text-ink-2">{fmtDate(s.endsAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Surface>
    </div>
  )
}

function GrafanaTab({ token }) {
  const [search, setSearch] = useState('')
  const [dashboards, setDashboards] = useState(null)
  const [error, setError] = useState('')
  const [missing, setMissing] = useState(false)
  const [loading, setLoading] = useState(true)

  const load = useCallback((q = '') => {
    setLoading(true)
    const qs = q.trim() ? `?query=${encodeURIComponent(q.trim())}` : ''
    api(`/v1/observability/grafana/api/search${qs}`, { token })
      .then((data) => {
        setDashboards(asArray(data))
        setError('')
        setMissing(false)
      })
      .catch((err) => {
        if (isNotConfigured(err)) {
          setDashboards([])
          setMissing(true)
        } else setError(err.message)
      })
      .finally(() => setLoading(false))
  }, [token])

  useEffect(() => {
    queueMicrotask(() => load(''))
  }, [load])

  return (
    <div className="grid gap-5">
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          load(search)
        }}
      >
        <input
          className="control h-9 max-w-sm flex-1"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Rechercher un dashboard Grafana…"
        />
        <button type="submit" className="btn btn-primary">Rechercher</button>
      </form>

      <ErrorBanner error={error} onRetry={() => load(search)} />
      <NoticeBanner>{missing ? missingNotice('Grafana', 'AETHERIUM_GRAFANA_URL') : null}</NoticeBanner>

      <Surface title="Tableaux de bord Grafana" subtitle="Proxifié via /api/v1/observability/grafana" flush>
        {loading ? <Spinner label="Chargement des dashboards…" /> : null}
        {!loading && (dashboards || []).length === 0 ? <EmptyState title="Aucun tableau de bord trouvé" /> : null}
        {!loading && (dashboards || []).length > 0 ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Titre</th>
                  <th>Dossier</th>
                  <th>UID</th>
                  <th>URL</th>
                </tr>
              </thead>
              <tbody>
                {(dashboards || []).map((d) => (
                  <tr key={d.uid || d.id}>
                    <td><strong className="font-semibold text-ink">{d.title}</strong></td>
                    <td className="text-[12.5px] text-ink-2">{d.folderTitle || 'General'}</td>
                    <td className="mono text-[12px] text-ink-3">{d.uid || '—'}</td>
                    <td className="mono text-[12px] text-ink-2">{d.url || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </Surface>
    </div>
  )
}

function safeText(value, fallback = '—') {
  if (value === null || value === undefined || value === '') return fallback
  if (typeof value === 'object') {
    return String(value.id ?? value.name ?? value.slug ?? value.state ?? value.status ?? JSON.stringify(value))
  }
  return String(value)
}

function SentryTab({ token }) {
  const [orgs, setOrgs] = useState(null)
  const [projects, setProjects] = useState(null)
  const [issues, setIssues] = useState(null)
  const [selectedOrg, setSelectedOrg] = useState('')
  const [error, setError] = useState('')
  const [missing, setMissing] = useState(false)
  const [loading, setLoading] = useState(true)

  const loadIssues = useCallback((slug) => {
    const orgSlug = safeText(slug, '')
    if (!orgSlug) return
    api(`/v1/sentry/0/organizations/${encodeURIComponent(orgSlug)}/issues/`, { token })
      .then((data) => setIssues(asArray(data)))
      .catch(() => setIssues([]))
  }, [token])

  const load = useCallback(() => {
    setLoading(true)
    Promise.allSettled([
      api('/v1/sentry/0/organizations/', { token }),
      api('/v1/sentry/0/projects/', { token }),
    ]).then(([o, p]) => {
      const errs = []
      setMissing(isNotConfigured(o.reason) || isNotConfigured(p.reason))
      if (o.status === 'fulfilled') {
        const list = asArray(o.value)
        setOrgs(list)
        const firstSlug = safeText(list[0]?.slug, '')
        if (firstSlug) {
          setSelectedOrg(firstSlug)
          loadIssues(firstSlug)
        }
      } else if (isNotConfigured(o.reason)) {
        setOrgs([])
      } else {
        errs.push(`organisations : ${o.reason?.message || o.reason}`)
      }
      if (p.status === 'fulfilled') setProjects(asArray(p.value))
      else if (isNotConfigured(p.reason)) setProjects([])
      else errs.push(`projets : ${p.reason?.message || p.reason}`)
      setError(errs.join(' · '))
      setLoading(false)
    })
  }, [token, loadIssues])

  useEffect(() => {
    queueMicrotask(load)
  }, [load])

  return (
    <div className="grid gap-5">
      <ErrorBanner error={error} onRetry={load} />
      <NoticeBanner>{missing ? missingNotice('Sentry', 'AETHERIUM_SENTRY_URL') : null}</NoticeBanner>
      {loading && !orgs ? <Spinner label="Chargement Sentry…" /> : null}

      <div className="grid gap-5 lg:grid-cols-2">
        <Surface title="Organisations" flush>
          {(orgs || []).length === 0 ? (
            <EmptyState title="Aucune organisation" hint="Vérifiez AETHERIUM_SENTRY_URL et AETHERIUM_SENTRY_TOKEN." />
          ) : (
            <div className="divide-y divide-hairline">
              {(orgs || []).map((org, idx) => {
                const slug = safeText(org?.slug, '')
                const key = slug || safeText(org?.id, '') || `org-${idx}`
                const orgStatus = typeof org?.status === 'object' ? org.status?.id || 'active' : org?.status || 'active'
                return (
                  <button
                    key={key}
                    type="button"
                    className={`flex w-full items-center justify-between px-5 py-3.5 text-left transition-colors hover:bg-surface-2 ${selectedOrg === slug ? 'bg-surface-2' : ''}`}
                    onClick={() => {
                      if (!slug) return
                      setSelectedOrg(slug)
                      loadIssues(slug)
                    }}
                  >
                    <div>
                      <div className="font-semibold text-ink">{safeText(org?.name || slug, 'Organisation')}</div>
                      <div className="mono text-[12px] text-ink-3">{slug || '—'}</div>
                    </div>
                    <StatusBadge status={orgStatus} />
                  </button>
                )
              })}
            </div>
          )}
        </Surface>

        <Surface title="Projets Sentry" flush>
          {(projects || []).length === 0 ? (
            <EmptyState title="Aucun projet" />
          ) : (
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Projet</th>
                    <th>Plateforme</th>
                  </tr>
                </thead>
                <tbody>
                  {(projects || []).map((proj, idx) => (
                    <tr key={safeText(proj?.slug || proj?.id, `proj-${idx}`)}>
                      <td><strong className="font-semibold text-ink">{safeText(proj?.name || proj?.slug)}</strong></td>
                      <td className="mono text-[12px] text-ink-2">{safeText(proj?.platform)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Surface>
      </div>

      <Surface title={`Issues${selectedOrg ? ` · ${selectedOrg}` : ''}`} subtitle="Erreurs remontées via /api/v1/sentry" flush>
        {(issues || []).length === 0 ? (
          <EmptyState title="Aucune issue ouverte" />
        ) : (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Titre</th>
                  <th>Niveau</th>
                  <th>Occurrences</th>
                  <th>Statut</th>
                  <th>Dernière vue</th>
                </tr>
              </thead>
              <tbody>
                {(issues || []).map((issue, idx) => {
                  const id = safeText(issue?.id || issue?.shortId, `issue-${idx}`)
                  const level = safeText(issue?.level, 'info')
                  return (
                    <tr key={id}>
                      <td className="mono text-[12px] text-ink-3">{id}</td>
                      <td>
                        <div className="font-semibold text-ink">{safeText(issue?.title)}</div>
                        {issue?.culprit ? <div className="mono text-[12px] text-ink-3">{safeText(issue.culprit)}</div> : null}
                      </td>
                      <td><StatusBadge status={level === 'error' || level === 'fatal' ? 'error' : 'warning'} label={level} /></td>
                      <td className="tnum text-[13px] text-ink">{safeText(issue?.count)}</td>
                      <td><StatusBadge status={issue?.status} /></td>
                      <td className="tnum text-[12px] text-ink-2">{fmtRelative(issue?.lastSeen)}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </Surface>
    </div>
  )
}

export default function Observability({ token }) {
  const [tab, setTab] = useState('platform')

  return (
    <div className="grid animate-fade-up gap-5">
      <div>
        <h1 className="text-[20px] font-semibold tracking-tight text-ink">Observabilité &amp; Passerelle</h1>
        <p className="mt-0.5 text-[13px] text-ink-2">Santé API, registre des services, Prometheus, Alertmanager, Grafana et Sentry</p>
      </div>
      <div className="segmented max-sm:w-full max-sm:justify-between" role="tablist" aria-label="Sections Observabilité">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            className={tab === t.id ? 'segmented-btn is-active' : 'segmented-btn'}
            onClick={() => setTab(t.id)}
          >
            <Icon name={t.id} className="text-[11.5px]" />
            {t.label}
          </button>
        ))}
      </div>
      {tab === 'platform' ? <PlatformTab token={token} /> : null}
      {tab === 'prometheus' ? <PrometheusTab token={token} /> : null}
      {tab === 'alertmanager' ? <AlertmanagerTab token={token} /> : null}
      {tab === 'grafana' ? <GrafanaTab token={token} /> : null}
      {tab === 'sentry' ? <SentryTab token={token} /> : null}
    </div>
  )
}
