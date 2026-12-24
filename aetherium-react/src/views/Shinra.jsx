import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { api, asArray, fmtDate, fmtRelative } from '../api'
import Icon from '../components/Icon'
import {
  ConfirmDialog,
  EmptyState,
  ErrorBanner,
  Field,
  SearchInput,
  Spinner,
  StatusBadge,
  SuccessBanner,
  Surface,
} from '../components/ui'
import { ShinraContainers, ShinraRag } from '../components/ShinraExtras'

const TABS = [
  { id: 'dashboard', label: 'Tableau de bord' },
  { id: 'feed', label: 'Flux eBPF' },
  { id: 'nodes', label: 'Nœuds eBPF' },
  { id: 'artifacts', label: 'Artefacts' },
  { id: 'rag', label: 'RAG & Analyse' },
  { id: 'containers', label: 'Conteneurs' },
]

const EVENT_TYPES = ['detection', 'extraction', 'alert', 'neutralization']
const TYPE_LABELS = {
  detection: 'Détection',
  extraction: 'Extraction',
  alert: 'Alerte',
  neutralization: 'Neutralisation',
}

function StatCard({ label, value, hint, tone = 'neutral' }) {
  return (
    <div className="card p-5">
      <div className="text-[11px] font-medium uppercase tracking-wider text-ink-3">{label}</div>
      <div className={`mt-1.5 text-[28px] font-semibold leading-none tracking-tight tnum ${tone === 'bad' ? 'text-bad-ink' : tone === 'warn' ? 'text-warn-ink' : 'text-ink'}`}>
        {value ?? '—'}
      </div>
      {hint ? <div className="mt-1.5 text-[12.5px] text-ink-2">{hint}</div> : null}
    </div>
  )
}

function ShinraDashboard({ token }) {
  const [stats, setStats] = useState(null)
  const [honeypots, setHoneypots] = useState(null)
  const [events, setEvents] = useState(null)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [hpForm, setHpForm] = useState(null)
  const [toRemove, setToRemove] = useState(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(() => {
    Promise.allSettled([
      api('/v1/shinra/stats', { token }),
      api('/v1/shinra/honeypots', { token }),
      api('/v1/shinra/events/ebpf?limit=8', { token }),
    ]).then(([s, h, e]) => {
      const errs = []
      if (s.status === 'fulfilled') setStats(s.value)
      else errs.push(`stats : ${s.reason?.message || s.reason}`)
      if (h.status === 'fulfilled') setHoneypots(asArray(h.value))
      else errs.push(`honeypots : ${h.reason?.message || h.reason}`)
      if (e.status === 'fulfilled') setEvents(asArray(e.value))
      else errs.push(`événements : ${e.reason?.message || e.reason}`)
      setError(errs.join(' · '))
    })
  }, [token])

  useEffect(() => {
    queueMicrotask(load)
    const timer = setInterval(load, 15000)
    return () => clearInterval(timer)
  }, [load])

  async function createHoneypot(e) {
    e.preventDefault()
    setBusy(true)
    setError('')
    setMessage('')
    try {
      const created = await api('/v1/shinra/honeypots', {
        method: 'POST',
        body: { type: hpForm.type, endpoint: hpForm.endpoint, container_id: hpForm.container_id?.trim() || undefined },
        token,
      })
      // L'API dit si un conteneur a démarré ou si le leurre est seulement déclaré.
      setMessage(`${created.message} (n° ${created.id})`)
      setHpForm(null)
      load()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function removeHoneypot(hp) {
    setBusy(true)
    setError('')
    setMessage('')
    try {
      const removed = await api(`/v1/shinra/honeypots/${hp.id}`, { method: 'DELETE', token })
      setMessage(`${removed.message} (n° ${hp.id})`)
      load()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
      setToRemove(null)
    }
  }

  const recent = useMemo(() => (events || []).slice(0, 8), [events])

  return (
    <div className="grid gap-5">
      <ErrorBanner error={error} onRetry={load} />
      <SuccessBanner message={message} onDismiss={() => setMessage('')} />
      {hpForm ? (
        <Surface title="Déployer un honeypot" subtitle="Démarre un conteneur si l’API y est autorisée ; sinon, déclare un leurre géré ailleurs">
          <form className="grid gap-4" onSubmit={createHoneypot}>
            <div className="grid gap-4 sm:grid-cols-3">
              <Field label="Type">
                <select value={hpForm.type} onChange={(e) => setHpForm({ ...hpForm, type: e.target.value })}>
                  <option value="ssh">ssh</option>
                  <option value="smb">smb</option>
                  <option value="http">http</option>
                  <option value="rdp">rdp</option>
                </select>
              </Field>
              <Field label="Endpoint">
                <input className="mono" value={hpForm.endpoint} onChange={(e) => setHpForm({ ...hpForm, endpoint: e.target.value })} placeholder="0.0.0.0:2222" required />
              </Field>
              <Field label="Conteneur existant (optionnel)">
                <input className="mono" value={hpForm.container_id} onChange={(e) => setHpForm({ ...hpForm, container_id: e.target.value })} />
              </Field>
            </div>
            <div className="flex justify-end gap-2">
              <button type="button" className="btn btn-ghost" onClick={() => setHpForm(null)}>Annuler</button>
              <button type="submit" className="btn btn-primary" disabled={busy}>Déployer</button>
            </div>
          </form>
        </Surface>
      ) : null}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Honeypots actifs" value={stats?.active_honeypots ?? (honeypots || []).filter((h) => h.status === 'active' || h.status === 'running').length} hint={`${(honeypots || []).length} déclarés`} />
        <StatCard label="Événements eBPF" value={stats?.total_events} tone="warn" />
        <StatCard label="Artefacts récupérés" value={stats?.total_artifacts} hint="clés, credentials, secrets" />
        <StatCard
          label="Dernière activité"
          value={stats?.last_event_at ? fmtRelative(stats.last_event_at) : '—'}
          hint={stats && !stats.last_event_at ? 'aucun événement reçu' : 'dernier événement reçu'}
        />
      </div>

      <div className="grid gap-5 lg:grid-cols-2">
        <Surface title="Activité récente" subtitle="Derniers événements eBPF capturés" flush>
          {recent.length === 0 ? (
            <EmptyState title="Aucun événement" hint="Les événements apparaîtront ici en temps réel." />
          ) : (
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Heure</th>
                    <th>Processus</th>
                    <th>Syscall</th>
                    <th>Cible</th>
                    <th>Honeypot</th>
                  </tr>
                </thead>
                <tbody>
                  {recent.map((ev) => (
                    <tr key={ev.id}>
                      <td className="tnum text-[12.5px] text-ink-2">{fmtRelative(ev.timestamp)}</td>
                      <td className="mono text-[12.5px]">{ev.comm || '—'}</td>
                      <td className="mono text-[12.5px] text-ink">{ev.syscall || '—'}</td>
                      <td className="mono max-w-[220px] truncate text-[12.5px] text-ink-2">{ev.target || '—'}</td>
                      <td className="mono text-[12px] text-ink-3">{ev.honeypot_id || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Surface>

        <Surface
          title="Honeypots"
          subtitle="État des leurres déployés"
          flush
          actions={
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={() => setHpForm({ type: 'ssh', endpoint: '0.0.0.0:2222', container_id: '' })}
            >
              Déployer
            </button>
          }
        >
          {!honeypots ? <Spinner label="Chargement…" /> : null}
          {Array.isArray(honeypots) && honeypots.length === 0 ? <EmptyState title="Aucun honeypot" /> : null}
          {Array.isArray(honeypots) && honeypots.length > 0 ? (
            <div>
              {honeypots.map((hp) => (
                <div key={hp.id} className="flex flex-wrap items-center justify-between gap-3 border-b border-hairline px-5 py-3.5 last:border-b-0">
                  <div className="grid min-w-0 gap-1">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <strong className="text-[13.5px] font-semibold text-ink">{hp.type || hp.id}</strong>
                      <span className="tag">{hp.id}</span>
                    </div>
                    <p className="mono truncate text-[12px] text-ink-2">{hp.endpoint || hp.container_id || '—'}</p>
                  </div>
                  <div className="flex items-center gap-2">
                    <StatusBadge status={hp.status} />
                    <button type="button" className="btn btn-sm btn-danger" disabled={busy} onClick={() => setToRemove(hp)}>
                      Supprimer
                    </button>
                  </div>
                </div>
              ))}
            </div>
          ) : null}
        </Surface>
      </div>

      <ConfirmDialog
        open={Boolean(toRemove)}
        title={`Supprimer le leurre ${toRemove?.type || ''} n° ${toRemove?.id || ''} ?`}
        description="Son conteneur est supprimé s’il a été créé par Shinra. Les événements déjà reçus sont conservés."
        confirmLabel="Supprimer"
        tone="danger"
        busy={busy}
        onConfirm={() => removeHoneypot(toRemove)}
        onCancel={() => setToRemove(null)}
      />
    </div>
  )
}

function ShinraFeed({ token }) {
  const [events, setEvents] = useState([])
  const [paused, setPaused] = useState(false)
  const [filter, setFilter] = useState('all')
  const [query, setQuery] = useState('')
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [evForm, setEvForm] = useState(null)
  const [busy, setBusy] = useState(false)
  const pausedRef = useRef(false)
  useEffect(() => {
    pausedRef.current = paused
  }, [paused])

  const load = useCallback(async () => {
    if (pausedRef.current) return
    try {
      const data = await api('/v1/shinra/events/ebpf?limit=50', { token })
      setEvents(asArray(data).slice(0, 50))
      setError('')
    } catch (err) {
      setError(err.message)
    }
  }, [token])

  useEffect(() => {
    queueMicrotask(load)
    const timer = setInterval(load, 4000)
    return () => clearInterval(timer)
  }, [load])

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return events.filter((ev) => {
      if (filter !== 'all') {
        const type = ev.event_type || ev.type || ev.syscall_type || ''
        if (filter === 'syscall' && !ev.syscall) return false
        if (!String(type).toLowerCase().includes(filter) && !String(ev.syscall_type || '').toLowerCase().includes(filter)) {
          if (filter !== 'syscall') return false
        }
      }
      if (!needle) return true
      return [ev.comm, ev.syscall, ev.target, ev.honeypot_id, ev.pid, ev.uid]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(needle))
    })
  }, [events, filter, query])

  async function ingestEvent(e) {
    e.preventDefault()
    setBusy(true)
    setError('')
    setMessage('')
    try {
      await api('/v1/shinra/events', {
        method: 'POST',
        body: {
          pid: Number(evForm.pid),
          uid: Number(evForm.uid),
          comm: evForm.comm,
          syscall: evForm.syscall,
          target: evForm.target,
          syscall_type: Number(evForm.syscall_type),
          honeypot_id: evForm.honeypot_id ? Number(evForm.honeypot_id) : undefined,
        },
        token,
      })
      setMessage('Événement eBPF enregistré.')
      setEvForm(null)
      load()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="segmented" role="group" aria-label="Type d’événement">
          <button type="button" className={filter === 'all' ? 'segmented-btn is-active' : 'segmented-btn'} onClick={() => setFilter('all')}>
            Tous
          </button>
          {EVENT_TYPES.map((t) => (
            <button key={t} type="button" className={filter === t ? 'segmented-btn is-active' : 'segmented-btn'} onClick={() => setFilter(t)}>
              {TYPE_LABELS[t]}
            </button>
          ))}
          <button type="button" className={filter === 'syscall' ? 'segmented-btn is-active' : 'segmented-btn'} onClick={() => setFilter('syscall')}>
            Syscalls
          </button>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <SearchInput value={query} onChange={setQuery} placeholder="Processus, cible, honeypot…" />
          <button type="button" className="btn btn-primary" onClick={() => setEvForm({ pid: '', uid: '', comm: '', syscall: '', target: '', syscall_type: '0', honeypot_id: '' })}>
            Saisir un événement
          </button>
          <button type="button" className="btn" onClick={() => setPaused((p) => !p)}>
            {paused ? 'Reprendre' : 'Pause'}
          </button>
          <button type="button" className="btn btn-ghost" onClick={() => setEvents([])}>
            Effacer
          </button>
        </div>
      </div>

      <ErrorBanner error={error} onRetry={load} />
      <SuccessBanner message={message} onDismiss={() => setMessage('')} />

      {evForm ? (
        <Surface title="Enregistrer un événement (/events)" subtitle="Il rejoint le journal comme un événement de l’agent">
          <form className="grid gap-4" onSubmit={ingestEvent}>
            <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-4">
              <Field label="PID"><input className="mono" type="number" value={evForm.pid} onChange={(e) => setEvForm({ ...evForm, pid: e.target.value })} required /></Field>
              <Field label="UID"><input className="mono" type="number" value={evForm.uid} onChange={(e) => setEvForm({ ...evForm, uid: e.target.value })} required /></Field>
              <Field label="Processus (comm)"><input className="mono" value={evForm.comm} onChange={(e) => setEvForm({ ...evForm, comm: e.target.value })} required /></Field>
              <Field label="Syscall"><input className="mono" value={evForm.syscall} onChange={(e) => setEvForm({ ...evForm, syscall: e.target.value })} required /></Field>
              <Field label="Type syscall"><input className="mono" type="number" value={evForm.syscall_type} onChange={(e) => setEvForm({ ...evForm, syscall_type: e.target.value })} required /></Field>
              <Field label="Honeypot ID (opt.)"><input className="mono" type="number" value={evForm.honeypot_id} onChange={(e) => setEvForm({ ...evForm, honeypot_id: e.target.value })} /></Field>
              <div className="sm:col-span-2"><Field label="Cible"><input className="mono" value={evForm.target} onChange={(e) => setEvForm({ ...evForm, target: e.target.value })} required /></Field></div>
            </div>
            <div className="flex justify-end gap-2">
              <button type="button" className="btn btn-ghost" onClick={() => setEvForm(null)}>Annuler</button>
              <button type="submit" className="btn btn-primary" disabled={busy}>Enregistrer</button>
            </div>
          </form>
        </Surface>
      ) : null}

      <Surface title="Flux temps réel" subtitle={`${filtered.length} événement(s) — actualisation toutes les 4 s`} flush>
        {filtered.length === 0 ? (
          <EmptyState title="Aucun événement" hint={paused ? 'Flux en pause.' : 'En attente de trafic sur les honeypots.'} />
        ) : (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Heure</th>
                  <th>Type</th>
                  <th>Processus</th>
                  <th>PID/UID</th>
                  <th>Syscall</th>
                  <th>Cible</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((ev) => (
                  <tr key={ev.id}>
                    <td className="tnum text-[12.5px] text-ink-2">{fmtDate(ev.timestamp)}</td>
                    <td>
                      <StatusBadge status={ev.event_type || ev.type || 'neutral'} label={TYPE_LABELS[ev.event_type || ev.type] || ev.syscall_type || 'événement'} />
                    </td>
                    <td className="mono text-[12.5px]">{ev.comm || '—'}</td>
                    <td className="mono tnum text-[12px] text-ink-3">{ev.pid ?? '—'}/{ev.uid ?? '—'}</td>
                    <td className="mono text-[12.5px] text-ink">{ev.syscall || '—'}</td>
                    <td className="mono max-w-[280px] truncate text-[12.5px] text-ink-2" title={ev.target}>{ev.target || '—'}</td>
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

function ShinraNodes({ token }) {
  const [honeypots, setHoneypots] = useState(null)
  const [events, setEvents] = useState(null)
  const [error, setError] = useState('')

  const load = useCallback(() => {
    Promise.allSettled([
      api('/v1/shinra/honeypots', { token }),
      api('/v1/shinra/events/ebpf?limit=200', { token }),
    ]).then(([h, e]) => {
      const errs = []
      if (h.status === 'fulfilled') setHoneypots(asArray(h.value))
      else errs.push(`honeypots : ${h.reason?.message || h.reason}`)
      if (e.status === 'fulfilled') setEvents(asArray(e.value))
      else errs.push(`événements : ${e.reason?.message || e.reason}`)
      setError(errs.join(' · '))
    })
  }, [token])

  useEffect(() => {
    queueMicrotask(load)
    const timer = setInterval(load, 10000)
    return () => clearInterval(timer)
  }, [load])

  const nodes = useMemo(() => {
    const list = honeypots || []
    if (list.length === 0) return []
    const byHoneypot = {}
    ;(events || []).forEach((ev) => {
      const key = ev.honeypot_id || 'global'
      byHoneypot[key] = byHoneypot[key] || { total: 0, syscalls: new Set(), last: null }
      byHoneypot[key].total += 1
      if (ev.syscall) byHoneypot[key].syscalls.add(ev.syscall)
      if (!byHoneypot[key].last || new Date(ev.timestamp) > new Date(byHoneypot[key].last)) {
        byHoneypot[key].last = ev.timestamp
      }
    })
    return list.map((hp) => ({
      ...hp,
      metrics: byHoneypot[hp.id] || { total: 0, syscalls: new Set(), last: null },
    }))
  }, [honeypots, events])

  return (
    <div className="grid gap-5">
      <ErrorBanner error={error} onRetry={load} />
      {!honeypots && !events ? <Spinner label="Chargement des nœuds…" /> : null}
      {Array.isArray(nodes) && nodes.length === 0 ? <EmptyState title="Aucun nœud eBPF" hint="Déployez un honeypot pour activer la surveillance." /> : null}
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {nodes.map((node) => (
          <section key={node.id} className="card">
            <header className="card-head">
              <div className="grid gap-1">
                <div className="flex items-center gap-2.5">
                  <h2 className="text-[14px] font-semibold tracking-tight text-ink">{node.type || node.id}</h2>
                  <StatusBadge status={node.status} />
                </div>
                <p className="mono text-[11.5px] text-ink-2">{node.endpoint || node.container_id || node.id}</p>
              </div>
            </header>
            <div className="grid grid-cols-3 gap-px bg-hairline">
              <div className="bg-surface p-3 text-center">
                <div className="text-[18px] font-semibold tnum text-ink">{node.metrics.total}</div>
                <div className="text-[11px] uppercase tracking-wider text-ink-3">Événements</div>
              </div>
              <div className="bg-surface p-3 text-center">
                <div className="text-[18px] font-semibold tnum text-ink">{node.metrics.syscalls.size}</div>
                <div className="text-[11px] uppercase tracking-wider text-ink-3">Syscalls</div>
              </div>
              <div className="bg-surface p-3 text-center">
                <div className="text-[13px] font-medium text-ink">{node.metrics.last ? fmtRelative(node.metrics.last) : '—'}</div>
                <div className="text-[11px] uppercase tracking-wider text-ink-3">Dernier</div>
              </div>
            </div>
            <div className="card-body">
              {node.metrics.syscalls.size > 0 ? (
                <div className="flex flex-wrap gap-1.5">
                  {[...node.metrics.syscalls].slice(0, 8).map((sc) => (
                    <span key={sc} className="tag mono">{sc}</span>
                  ))}
                </div>
              ) : (
                <p className="text-[12.5px] text-ink-3">Aucun syscall observé sur la fenêtre courante.</p>
              )}
            </div>
          </section>
        ))}
      </div>
    </div>
  )
}

function ShinraArtifacts({ token }) {
  const [artifacts, setArtifacts] = useState(null)
  const [typeFilter, setTypeFilter] = useState('all')
  const [query, setQuery] = useState('')
  const [detail, setDetail] = useState(null)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [artForm, setArtForm] = useState(null)
  const [busy, setBusy] = useState(false)
  const [loading, setLoading] = useState(true)

  const load = useCallback((showLoading = false) => {
    if (showLoading) setLoading(true)
    api('/v1/shinra/artifacts', { token })
      .then((data) => {
        setArtifacts(asArray(data))
        setError('')
      })
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false))
  }, [token])

  useEffect(() => {
    queueMicrotask(() => load())
    const timer = setInterval(() => load(), 15000)
    return () => clearInterval(timer)
  }, [load])

  const types = useMemo(() => {
    const set = new Set()
    ;(artifacts || []).forEach((a) => a.artifact_type && set.add(a.artifact_type))
    return [...set].sort()
  }, [artifacts])

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return (artifacts || []).filter((a) => {
      if (typeFilter !== 'all' && a.artifact_type !== typeFilter) return false
      if (!needle) return true
      return [a.artifact_type, a.value, a.event_id, a.id, a.confidence]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(needle))
    })
  }, [artifacts, typeFilter, query])

  const byType = useMemo(() => {
    const counts = {}
    ;(artifacts || []).forEach((a) => {
      const t = a.artifact_type || 'inconnu'
      counts[t] = (counts[t] || 0) + 1
    })
    return counts
  }, [artifacts])

  async function createArtifact(e) {
    e.preventDefault()
    setBusy(true)
    setError('')
    setMessage('')
    try {
      await api('/v1/shinra/artifacts', {
        method: 'POST',
        body: {
          event_id: Number(artForm.event_id),
          artifact_type: artForm.artifact_type,
          value: artForm.value,
          confidence: Number(artForm.confidence || 0.8),
        },
        token,
      })
      setMessage('Artefact enregistré.')
      setArtForm(null)
      load()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid gap-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="segmented" role="group" aria-label="Type d’artefact">
          <button type="button" className={typeFilter === 'all' ? 'segmented-btn is-active' : 'segmented-btn'} onClick={() => setTypeFilter('all')}>
            Tous <span className="tnum text-ink-3">({(artifacts || []).length})</span>
          </button>
          {types.map((t) => (
            <button key={t} type="button" className={typeFilter === t ? 'segmented-btn is-active' : 'segmented-btn'} onClick={() => setTypeFilter(t)}>
              {t} <span className="tnum text-ink-3">({byType[t]})</span>
            </button>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <SearchInput value={query} onChange={setQuery} placeholder="Valeur, événement, type…" />
          <button type="button" className="btn btn-primary" onClick={() => setArtForm({ event_id: '', artifact_type: 'command', value: '', confidence: '0.85' })}>
            Ajouter artefact
          </button>
        </div>
      </div>

      <ErrorBanner error={error} onRetry={() => load(true)} />
      <SuccessBanner message={message} onDismiss={() => setMessage('')} />
      {artForm ? (
        <Surface title="Extraire / Ajouter un artefact (/artifacts)">
          <form className="grid gap-4" onSubmit={createArtifact}>
            <div className="grid gap-3 sm:grid-cols-3">
              <Field label="Event ID"><input className="mono" type="number" value={artForm.event_id} onChange={(e) => setArtForm({ ...artForm, event_id: e.target.value })} required /></Field>
              <Field label="Type"><input value={artForm.artifact_type} onChange={(e) => setArtForm({ ...artForm, artifact_type: e.target.value })} required /></Field>
              <Field label="Confiance (0–1)"><input className="mono" type="number" step="0.01" min="0" max="1" value={artForm.confidence} onChange={(e) => setArtForm({ ...artForm, confidence: e.target.value })} /></Field>
            </div>
            <Field label="Valeur"><input className="mono" value={artForm.value} onChange={(e) => setArtForm({ ...artForm, value: e.target.value })} required /></Field>
            <div className="flex justify-end gap-2">
              <button type="button" className="btn btn-ghost" onClick={() => setArtForm(null)}>Annuler</button>
              <button type="submit" className="btn btn-primary" disabled={busy}>Enregistrer</button>
            </div>
          </form>
        </Surface>
      ) : null}
      {loading ? <Spinner label="Chargement des artefacts…" /> : null}

      <Surface
        title="Inventaire des artefacts"
        subtitle="Secrets et credentials extraits par les honeypots Shinra"
        flush
      >
        {!loading && filtered.length === 0 ? (
          <EmptyState title="Aucun artefact" hint="Les artefacts extraits apparaîtront ici." />
        ) : null}
        {!loading && filtered.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Valeur</th>
                  <th>Confiance</th>
                  <th>Événement</th>
                  <th>Extrait le</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {filtered.map((a) => (
                  <tr key={a.id} className="is-clickable" onClick={() => setDetail(a)}>
                    <td><span className="tag">{a.artifact_type || 'inconnu'}</span></td>
                    <td className="mono max-w-[320px] truncate text-[12.5px] text-ink" title={a.value}>{a.value || '—'}</td>
                    <td className="tnum text-[12.5px] text-ink-2">{a.confidence != null ? `${Math.round(Number(a.confidence) * 100)}%` : '—'}</td>
                    <td className="mono text-[12px] text-ink-3">{a.event_id || '—'}</td>
                    <td className="tnum text-[12.5px] text-ink-2">{fmtDate(a.extracted_at)}</td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <div className="flex justify-end">
                        <button type="button" className="btn btn-sm btn-ghost" onClick={() => setDetail(a)}>
                          Détail
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </Surface>

      {detail ? (
        <div
          className="fixed inset-0 z-[70] grid animate-fade-in place-items-center p-5 backdrop-blur-sm"
          style={{ background: 'var(--overlay)' }}
          onClick={(e) => e.target === e.currentTarget && setDetail(null)}
        >
          <div className="flex w-[min(560px,100%)] animate-scale-in flex-col overflow-hidden rounded-2xl border border-hairline bg-surface shadow-elevated" role="dialog" aria-modal="true" aria-label="Détail artefact">
            <header className="flex items-start justify-between gap-4 border-b border-hairline px-6 py-4">
              <div>
                <h2 className="text-[15px] font-semibold tracking-tight text-ink">Artefact {detail.artifact_type || ''}</h2>
                <p className="mono mt-1 text-[12px] text-ink-2">{detail.id}</p>
              </div>
              <button type="button" className="btn btn-sm btn-ghost" onClick={() => setDetail(null)}>Fermer</button>
            </header>
            <div className="grid gap-4 px-6 py-5">
              <dl className="grid grid-cols-1 gap-px overflow-hidden rounded-xl border border-hairline bg-hairline sm:grid-cols-2">
                {[
                  ['Type', detail.artifact_type],
                  ['Confiance', detail.confidence != null ? `${Math.round(Number(detail.confidence) * 100)}%` : '—'],
                  ['Événement', detail.event_id],
                  ['Extrait le', fmtDate(detail.extracted_at)],
                ].map(([k, v]) => (
                  <div key={k} className="grid content-start gap-1 bg-surface p-3.5">
                    <dt className="text-[11px] font-medium uppercase tracking-wider text-ink-3">{k}</dt>
                    <dd className="mono text-[13px] font-semibold text-ink">{v || '—'}</dd>
                  </div>
                ))}
                <div className="grid content-start gap-1 bg-surface p-3.5 sm:col-span-2">
                  <dt className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Valeur</dt>
                  <dd className="mono break-all text-[13px] font-semibold text-ink">{detail.value || '—'}</dd>
                </div>
              </dl>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  )
}

export default function Shinra({ token }) {
  const [tab, setTab] = useState('dashboard')
  const [health, setHealth] = useState(null)

  useEffect(() => {
    api('/v1/shinra/health', { token })
      .then((d) => setHealth(d))
      .catch(() => setHealth(null))
  }, [token])

  return (
    <div className="grid animate-fade-up gap-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-[20px] font-semibold tracking-tight text-ink">Shinra — Défense active</h1>
            {health ? <StatusBadge status={health.status === 'operational' ? 'ok' : 'warning'} label={health.status} /> : null}
          </div>
          <p className="mt-0.5 text-[13px] text-ink-2">Honeypots, télémétrie eBPF, artefacts, analyse RAG et conteneurs</p>
        </div>
        <div className="segmented" role="tablist" aria-label="Sections Shinra">
          {TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={tab === t.id}
              className={tab === t.id ? 'segmented-btn is-active' : 'segmented-btn'}
              onClick={() => setTab(t.id)}
            >
              <Icon name={t.id === 'dashboard' ? 'overview' : t.id} className="text-[11.5px]" />
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {tab === 'dashboard' ? <ShinraDashboard token={token} /> : null}
      {tab === 'feed' ? <ShinraFeed token={token} /> : null}
      {tab === 'nodes' ? <ShinraNodes token={token} /> : null}
      {tab === 'artifacts' ? <ShinraArtifacts token={token} /> : null}
      {tab === 'rag' ? <ShinraRag token={token} /> : null}
      {tab === 'containers' ? <ShinraContainers token={token} /> : null}
    </div>
  )
}
