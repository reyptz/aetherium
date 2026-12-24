import { useCallback, useEffect, useState } from 'react'
import { api, asArray } from '../api'
import {
  ConfirmDialog,
  EmptyState,
  ErrorBanner,
  Field,
  Spinner,
  StatusBadge,
  SuccessBanner,
  Surface,
} from './ui'

export function ShinraRag({ token }) {
  const [stats, setStats] = useState(null)
  const [queryText, setQueryText] = useState('')
  const [queryResults, setQueryResults] = useState(null)
  const [correlateVal, setCorrelateVal] = useState('')
  const [correlateType, setCorrelateType] = useState('')
  const [correlations, setCorrelations] = useState(null)
  const [analyzeVal, setAnalyzeVal] = useState('')
  const [analyzeType, setAnalyzeType] = useState('command')
  const [analysis, setAnalysis] = useState(null)
  const [addForm, setAddForm] = useState({ artifact_type: 'command', value: '', metadata: '' })
  const [deleteId, setDeleteId] = useState('')
  const [confirmClear, setConfirmClear] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)

  const loadStats = useCallback(() => {
    api('/v1/shinra/rag/stats', { token })
      .then((d) => setStats(d))
      .catch((err) => setError(err.message))
  }, [token])

  useEffect(() => {
    queueMicrotask(loadStats)
  }, [loadStats])

  async function runQuery(e) {
    e.preventDefault()
    if (!queryText.trim()) return
    setBusy(true)
    setError('')
    try {
      const res = await api('/v1/shinra/rag/query', {
        method: 'POST',
        body: { query: queryText.trim(), top_k: 8 },
        token,
      })
      setQueryResults(asArray(res?.results ?? res))
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function runCorrelate(e) {
    e.preventDefault()
    if (!correlateVal.trim()) return
    setBusy(true)
    setError('')
    try {
      const res = await api('/v1/shinra/rag/correlate', {
        method: 'POST',
        body: { artifact_value: correlateVal.trim(), artifact_type: correlateType.trim() || undefined },
        token,
      })
      setCorrelations(asArray(res?.correlations ?? res))
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function runAnalyze(e) {
    e.preventDefault()
    if (!analyzeVal.trim()) return
    setBusy(true)
    setError('')
    try {
      const res = await api('/v1/shinra/rag/analyze', {
        method: 'POST',
        body: { artifact_value: analyzeVal.trim(), artifact_type: analyzeType },
        token,
      })
      setAnalysis(res)
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function addVector(e) {
    e.preventDefault()
    if (!addForm.value.trim()) return
    setBusy(true)
    setError('')
    setMessage('')
    try {
      let metadata = undefined
      if (addForm.metadata.trim()) {
        try { metadata = JSON.parse(addForm.metadata) } catch { metadata = { note: addForm.metadata.trim() } }
      }
      const res = await api('/v1/shinra/rag/artifacts', {
        method: 'POST',
        body: { artifact_type: addForm.artifact_type, value: addForm.value.trim(), metadata },
        token,
      })
      setMessage(`Vecteur ajouté (${res?.id || 'ok'}).`)
      setAddForm({ artifact_type: 'command', value: '', metadata: '' })
      loadStats()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function deleteVector(e) {
    e.preventDefault()
    if (!deleteId.trim()) return
    setBusy(true)
    setError('')
    setMessage('')
    try {
      await api(`/v1/shinra/rag/artifacts/${encodeURIComponent(deleteId.trim())}`, { method: 'DELETE', token })
      setMessage(`Vecteur ${deleteId.trim()} supprimé.`)
      setDeleteId('')
      loadStats()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function clearAll() {
    setBusy(true)
    setError('')
    setMessage('')
    try {
      const res = await api('/v1/shinra/rag/artifacts', { method: 'DELETE', token })
      setMessage(`Index RAG purgé (${res?.deleted ?? 0} vecteur(s) supprimé(s)).`)
      setConfirmClear(false)
      setQueryResults(null)
      setCorrelations(null)
      loadStats()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid gap-5">
      <ErrorBanner error={error} onRetry={loadStats} />
      <SuccessBanner message={message} onDismiss={() => setMessage('')} />

      <div className="grid gap-4 sm:grid-cols-3">
        <div className="card p-5">
          <div className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Vecteurs indexés</div>
          <div className="mt-1.5 text-[26px] font-semibold tnum text-ink">
            {stats?.total_vectors ?? '—'}
          </div>
        </div>
        <div className="card p-5">
          <div className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Modèle</div>
          <div className="mono mt-1.5 text-[16px] font-semibold text-ink">{stats?.model || '—'}</div>
        </div>
        <div className="card flex items-center justify-between p-5">
          <div>
            <div className="text-[11px] font-medium uppercase tracking-wider text-ink-3">État index</div>
            <div className="mt-1.5"><StatusBadge status={stats ? 'ok' : 'neutral'} label={stats ? 'Disponible' : 'Inconnu'} /></div>
          </div>
          <button type="button" className="btn btn-sm btn-danger" onClick={() => setConfirmClear(true)}>
            Purger
          </button>
        </div>
      </div>

      <div className="grid gap-5 lg:grid-cols-2">
        <Surface title="Recherche vectorielle (/rag/query)" subtitle="Similarité sur les artefacts indexés">
          <form className="grid gap-3" onSubmit={runQuery}>
            <Field label="Requête">
              <input value={queryText} onChange={(e) => setQueryText(e.target.value)} placeholder="curl payload, credential, IP…" required />
            </Field>
            <div className="flex justify-end">
              <button type="submit" className="btn btn-primary" disabled={busy}>Rechercher</button>
            </div>
          </form>
          {queryResults ? (
            <div className="mt-4 grid gap-2">
              {queryResults.length === 0 ? (
                <p className="text-[13px] text-ink-3">Aucun résultat similaire.</p>
              ) : (
                queryResults.map((r, i) => (
                  <div key={r.id || i} className="rounded-lg border border-hairline bg-surface-2 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="tag">{r.artifact_type || 'artefact'}</span>
                      {r.score != null ? <span className="mono text-[12px] text-ink-2">score {(Number(r.score) * 100).toFixed(0)}%</span> : null}
                    </div>
                    <div className="mono mt-1.5 break-all text-[12.5px] text-ink">{r.value || JSON.stringify(r)}</div>
                  </div>
                ))
              )}
            </div>
          ) : null}
        </Surface>

        <Surface title="Corrélation d’artefacts (/rag/correlate)" subtitle="Identifier les campagnes liées">
          <form className="grid gap-3" onSubmit={runCorrelate}>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Valeur de l’artefact">
                <input value={correlateVal} onChange={(e) => setCorrelateVal(e.target.value)} placeholder="198.51.100.7" required />
              </Field>
              <Field label="Type (optionnel)">
                <input value={correlateType} onChange={(e) => setCorrelateType(e.target.value)} placeholder="ip, command, hash…" />
              </Field>
            </div>
            <div className="flex justify-end">
              <button type="submit" className="btn btn-primary" disabled={busy}>Corréler</button>
            </div>
          </form>
          {correlations ? (
            <div className="mt-4 grid gap-2">
              {correlations.length === 0 ? (
                <p className="text-[13px] text-ink-3">Aucune corrélation trouvée.</p>
              ) : (
                correlations.map((c, i) => (
                  <div key={c.id || i} className="rounded-lg border border-hairline bg-surface-2 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="tag">{c.artifact_type || 'artefact'}</span>
                      {c.similarity != null ? <span className="mono text-[12px] text-ink-2">{Math.round(Number(c.similarity) * 100)}%</span> : null}
                    </div>
                    <div className="mono mt-1.5 break-all text-[12.5px] text-ink">{c.value || JSON.stringify(c)}</div>
                  </div>
                ))
              )}
            </div>
          ) : null}
        </Surface>

        <Surface title="Analyse de motif (/rag/analyze)" subtitle="Évaluation de risque et recommandations">
          <form className="grid gap-3" onSubmit={runAnalyze}>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Type">
                <select value={analyzeType} onChange={(e) => setAnalyzeType(e.target.value)}>
                  <option value="command">command</option>
                  <option value="credential">credential</option>
                  <option value="url">url</option>
                  <option value="ip">ip</option>
                  <option value="hash">hash</option>
                </select>
              </Field>
              <Field label="Valeur">
                <input value={analyzeVal} onChange={(e) => setAnalyzeVal(e.target.value)} placeholder="curl http://… | sh" required />
              </Field>
            </div>
            <div className="flex justify-end">
              <button type="submit" className="btn btn-primary" disabled={busy}>Analyser</button>
            </div>
          </form>
          {analysis ? (
            <div className="log-terminal mt-4">
              <pre className="log-pre max-h-[200px] whitespace-pre-wrap">{JSON.stringify(analysis, null, 2)}</pre>
            </div>
          ) : null}
        </Surface>

        <Surface title="Gestion de l’index (/rag/artifacts)" subtitle="Indexer ou supprimer un vecteur">
          <form className="grid gap-3" onSubmit={addVector}>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Type">
                <input value={addForm.artifact_type} onChange={(e) => setAddForm({ ...addForm, artifact_type: e.target.value })} required />
              </Field>
              <Field label="Métadonnées (JSON optionnel)">
                <input className="mono" value={addForm.metadata} onChange={(e) => setAddForm({ ...addForm, metadata: e.target.value })} placeholder='{"source":"hp-1"}' />
              </Field>
            </div>
            <Field label="Valeur à indexer">
              <input className="mono" value={addForm.value} onChange={(e) => setAddForm({ ...addForm, value: e.target.value })} required />
            </Field>
            <div className="flex justify-end">
              <button type="submit" className="btn btn-primary" disabled={busy}>Indexer</button>
            </div>
          </form>
          <form className="mt-4 flex flex-wrap items-end gap-2 border-t border-hairline pt-4" onSubmit={deleteVector}>
            <div className="min-w-0 flex-1">
              <Field label="Supprimer par ID">
                <input className="mono" value={deleteId} onChange={(e) => setDeleteId(e.target.value)} placeholder="art-…" />
              </Field>
            </div>
            <button type="submit" className="btn btn-danger" disabled={busy || !deleteId.trim()}>
              Supprimer
            </button>
          </form>
        </Surface>
      </div>

      <ConfirmDialog
        open={confirmClear}
        title="Purger tout l’index RAG ?"
        description="Tous les vecteurs d’artefacts seront définitivement supprimés de la base."
        confirmLabel="Purger l’index"
        tone="danger"
        busy={busy}
        onConfirm={clearAll}
        onCancel={() => setConfirmClear(false)}
      />
    </div>
  )
}

function fmtBytes(value) {
  if (value == null) return '—'
  const units = ['o', 'Kio', 'Mio', 'Gio', 'Tio']
  let size = Number(value)
  let unit = 0
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024
    unit += 1
  }
  return `${size.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`
}

export function ShinraContainers({ token }) {
  const [containers, setContainers] = useState(null)
  const [selected, setSelected] = useState(null)
  const [confirmCleanup, setConfirmCleanup] = useState(false)
  const [stats, setStats] = useState(null)
  const [logs, setLogs] = useState('')
  const [maxAge, setMaxAge] = useState('24')
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)

  const load = useCallback((showLoading = false) => {
    if (showLoading) setLoading(true)
    api('/v1/shinra/containers', { token })
      .then((data) => {
        setContainers(asArray(data))
        setError('')
      })
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false))
  }, [token])

  useEffect(() => {
    queueMicrotask(() => load())
  }, [load])

  async function inspect(cnt) {
    setSelected(cnt)
    setStats(null)
    setLogs('')
    setError('')
    const id = cnt.id
    const [s, l] = await Promise.allSettled([
      api(`/v1/shinra/containers/${encodeURIComponent(id)}/stats`, { token }),
      api(`/v1/shinra/containers/${encodeURIComponent(id)}/logs?tail=100`, { token }),
    ])
    if (s.status === 'fulfilled') setStats(s.value)
    if (l.status === 'fulfilled') setLogs(l.value?.logs || '')
    const errors = []
    if (s.status === 'rejected') errors.push(`mesures : ${s.reason.message}`)
    if (l.status === 'rejected') errors.push(`journal : ${l.reason.message}`)
    setError(errors.join(' · '))
  }

  async function cleanup() {
    setBusy(true)
    setError('')
    setMessage('')
    try {
      const res = await api(`/v1/shinra/containers/cleanup?max_age_hours=${encodeURIComponent(maxAge || '24')}`, {
        method: 'POST',
        body: {},
        token,
      })
      setMessage(`Nettoyage terminé — ${res.removed} conteneur(s) supprimé(s), ${res.kept} conservé(s).`)
      load()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
      setConfirmCleanup(false)
    }
  }

  return (
    <div className="grid gap-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-[13px] text-ink-2">Conteneurs de leurres gérés par le runtime Docker/Podman</p>
        <div className="flex items-center gap-2">
          <input
            className="control h-9 w-24 mono"
            type="number"
            min="1"
            value={maxAge}
            onChange={(e) => setMaxAge(e.target.value)}
            aria-label="Âge maximum en heures"
          />
          <span className="text-[12.5px] text-ink-2">h</span>
          <button type="button" className="btn btn-danger" disabled={busy} onClick={() => setConfirmCleanup(true)}>
            Nettoyer les anciens
          </button>
        </div>
      </div>

      <ErrorBanner error={error} onRetry={() => load(true)} />
      <SuccessBanner message={message} onDismiss={() => setMessage('')} />

      <Surface title="Conteneurs honeypot" subtitle={`${(containers || []).length} conteneur(s)`} flush>
        {loading ? <Spinner label="Chargement des conteneurs…" /> : null}
        {!loading && (containers || []).length === 0 ? (
          <EmptyState title="Aucun conteneur honeypot" hint="Provisionnez un honeypot SSH, SMB ou HTTP pour le voir apparaître." />
        ) : null}
        {!loading && (containers || []).length > 0 ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Nom</th>
                  <th>Image</th>
                  <th>Statut</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {(containers || []).map((c, i) => {
                  const id = c.id || c.container_id || `cnt-${i}`
                  return (
                    <tr key={id} className="is-clickable" onClick={() => inspect(c)}>
                      <td className="mono text-[12px] text-ink-3">{String(id).slice(0, 14)}</td>
                      <td><strong className="font-semibold text-ink">{c.name || id}</strong></td>
                      <td className="mono text-[12px] text-ink-2">{c.image || '—'}</td>
                      <td><StatusBadge status={c.status} /></td>
                      <td>
                        <div className="flex justify-end">
                          <button type="button" className="btn btn-sm btn-ghost" onClick={() => inspect(c)}>
                            Stats &amp; Logs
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
      </Surface>

      {selected ? (
        <Surface
          title={`Conteneur : ${selected.name || selected.id}`}
          subtitle={selected.id}
          actions={<button type="button" className="btn btn-sm btn-ghost" onClick={() => setSelected(null)}>Fermer</button>}
        >
          <div className="grid gap-4">
            {stats ? (
              <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-hairline bg-hairline sm:grid-cols-4">
                {[
                  ['Processeur', stats.cpu_percent != null ? `${stats.cpu_percent.toFixed(1)} %` : '—'],
                  ['Mémoire', `${fmtBytes(stats.memory_bytes)} / ${fmtBytes(stats.memory_limit_bytes)}`],
                  ['Réseau reçu / émis', `${fmtBytes(stats.network_rx_bytes)} / ${fmtBytes(stats.network_tx_bytes)}`],
                  ['Processus', stats.processes ?? '—'],
                ].map(([label, value]) => (
                  <div key={label} className="bg-surface p-3">
                    <dt className="text-[11px] uppercase tracking-wider text-ink-3">{label}</dt>
                    <dd className="tnum text-[13px] font-medium text-ink">{value}</dd>
                  </div>
                ))}
              </dl>
            ) : null}
            <div>
              <div className="mb-1.5 text-[11px] font-medium uppercase tracking-wider text-ink-3">Logs (tail 100)</div>
              <div className="log-terminal">
                <pre className="log-pre max-h-[240px] whitespace-pre-wrap">{logs || 'Aucun log disponible.'}</pre>
              </div>
            </div>
          </div>
        </Surface>
      ) : null}

      <ConfirmDialog
        open={confirmCleanup}
        title={`Supprimer les leurres de plus de ${maxAge || 24} h ?`}
        description="Les conteneurs créés par Shinra depuis plus longtemps sont arrêtés et supprimés. Les autres conteneurs de l’hôte ne sont pas touchés."
        confirmLabel="Supprimer"
        tone="danger"
        busy={busy}
        onConfirm={cleanup}
        onCancel={() => setConfirmCleanup(false)}
      />
    </div>
  )
}
