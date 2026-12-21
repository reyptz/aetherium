import { useCallback, useEffect, useMemo, useState } from 'react'
import { API_BASE, api, asArray, fmtDate, statusTone } from '../api'
import Icon from '../components/Icon'
import { EmptyState, ErrorBanner, SearchInput, Spinner, StatusBadge, Surface } from '../components/ui'

function renderDetailChips(details) {
  if (!details || typeof details !== 'object')
    return details ? <span className="mono text-[12.5px] text-ink-2">{String(details)}</span> : <span className="text-ink-3">—</span>
  const entries = Object.entries(details).filter(([, v]) => v !== undefined && v !== null && v !== '')
  if (entries.length === 0) return <span className="text-ink-3">—</span>
  return (
    <div className="flex flex-wrap gap-1.5">
      {entries.map(([key, val]) => (
        <span
          key={key}
          className="mono inline-flex max-w-[320px] items-center gap-1 truncate rounded-md border border-hairline bg-surface-2 px-1.5 py-0.5 text-[11px] text-ink-3"
        >
          <span>{key}:</span>
          <strong className="font-medium text-ink-2">{typeof val === 'object' ? JSON.stringify(val) : String(val)}</strong>
        </span>
      ))}
    </div>
  )
}

const OUTCOME_FILTERS = [
  { id: 'all', label: 'Tous les événements' },
  { id: 'good', label: 'Succès' },
  { id: 'bad', label: 'Rejets & Erreurs' },
]

export default function Audit({ token }) {
  const [events, setEvents] = useState(null)
  const [query, setQuery] = useState('')
  const [outcomeFilter, setOutcomeFilter] = useState('all')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [verifyResult, setVerifyResult] = useState(null)
  const [verifyError, setVerifyError] = useState('')
  const [verifying, setVerifying] = useState(false)
  const [exporting, setExporting] = useState(false)

  const load = useCallback((showLoading = false) => {
    if (showLoading) {
      setLoading(true)
      setError('')
    }
    api('/v1/socle/audit?limit=100', { token })
      .then((data) => {
        setEvents(asArray(data))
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

  async function verifyChain() {
    setVerifying(true)
    setVerifyResult(null)
    setVerifyError('')
    try {
      const data = await api('/v1/socle/audit/verify', { token })
      setVerifyResult(data)
    } catch (err) {
      setVerifyError(err.message)
    } finally {
      setVerifying(false)
    }
  }

  async function exportJsonl() {
    setExporting(true)
    setError('')
    try {
      let text
      if (token === 'demo-token') {
        const list = await api('/v1/socle/audit?limit=100', { token })
        text = asArray(list).map((row) => JSON.stringify(row)).join('\n') + '\n'
      } else {
        const response = await fetch(`${API_BASE}/v1/socle/audit/export`, {
          headers: { Authorization: `Bearer ${token}` },
        })
        if (!response.ok) {
          let detail = response.statusText || `HTTP ${response.status}`
          try {
            const payload = await response.json()
            detail = payload?.error?.message || payload?.message || detail
          } catch {
            // réponse non JSON
          }
          throw new Error(detail)
        }
        text = await response.text()
      }
      const blob = new Blob([text], { type: 'application/x-ndjson' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `aetherium-audit-${new Date().toISOString().slice(0, 10)}.jsonl`
      a.click()
      URL.revokeObjectURL(url)
    } catch (err) {
      setError(err.message)
    } finally {
      setExporting(false)
    }
  }

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return (events || []).filter((event) => {
      if (outcomeFilter === 'good' && statusTone(event.outcome) !== 'good') return false
      if (outcomeFilter === 'bad' && statusTone(event.outcome) !== 'bad') return false
      if (!needle) return true
      return [event.seq, event.actor, event.action, event.resource, event.outcome, event.details]
        .filter(Boolean)
        .some((value) => String(typeof value === 'object' ? JSON.stringify(value) : value).toLowerCase().includes(needle))
    })
  }, [events, query, outcomeFilter])

  return (
    <div className="grid animate-fade-up gap-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="segmented" role="group" aria-label="Filtrer par résultat">
          {OUTCOME_FILTERS.map((filter) => (
            <button
              key={filter.id}
              type="button"
              aria-pressed={outcomeFilter === filter.id}
              className={outcomeFilter === filter.id ? 'segmented-btn is-active' : 'segmented-btn'}
              onClick={() => setOutcomeFilter(filter.id)}
            >
              {filter.label}
            </button>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <SearchInput value={query} onChange={setQuery} placeholder="Acteur, action, ressource…" label="Rechercher dans l’audit" />
          <button type="button" className="btn btn-sm" disabled={verifying} onClick={verifyChain}>
            <Icon name="socleops" className="text-[11px]" />
            {verifying ? 'Vérification…' : 'Vérifier la chaîne'}
          </button>
          <button type="button" className="btn btn-sm btn-ghost" disabled={exporting} onClick={exportJsonl}>
            <Icon name="download" className="text-[11px]" />
            {exporting ? 'Export…' : 'Exporter JSONL'}
          </button>
        </div>
      </div>

      {verifyResult ? (
        <div
          className={`flex items-center gap-2.5 rounded-xl border px-4 py-3 text-[13px] ${
            verifyResult.valid === false || verifyResult.ok === false
              ? 'border-bad/25 bg-bad-soft text-bad-ink'
              : 'border-good/25 bg-good-soft text-good-ink'
          }`}
          role="status"
        >
          <strong className="font-semibold">
            {verifyResult.valid === false || verifyResult.ok === false ? 'Chaîne compromise' : 'Chaîne intègre'}
          </strong>
          <span className="text-ink-2">
            {verifyResult.checked != null ? `${verifyResult.checked} événement(s) vérifié(s)` : ''}
            {verifyResult.first_bad_seq != null ? ` · première anomalie au seq ${verifyResult.first_bad_seq}` : ''}
            {verifyResult.message ? ` · ${verifyResult.message}` : ''}
          </span>
        </div>
      ) : null}
      {verifyError ? <ErrorBanner error={verifyError} /> : null}

      <Surface
        title="Journal de traçabilité"
        subtitle="Chaîne d’audit infalsifiable des opérations Socle et Coolify"
        flush
      >
        <ErrorBanner error={error} onRetry={() => load(true)} />
        {loading ? <Spinner label="Chargement de la chaîne d’audit…" /> : null}
        {!loading && Array.isArray(events) && events.length === 0 ? <EmptyState title="Aucun événement enregistré" /> : null}
        {!loading && filtered.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Séquence</th>
                  <th>Horodatage</th>
                  <th>Acteur</th>
                  <th>Action</th>
                  <th>Ressource</th>
                  <th>Résultat</th>
                  <th>Contexte</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((event) => (
                  <tr key={event.seq}>
                    <td className="mono tnum text-[12.5px] text-ink-3">#{event.seq}</td>
                    <td className="tnum text-[12.5px] text-ink-2">{fmtDate(event.ts)}</td>
                    <td>
                      <strong className="font-semibold text-ink">{event.actor}</strong>
                    </td>
                    <td className="mono text-[12.5px]">{event.action}</td>
                    <td className="mono text-[12.5px]">{event.resource}</td>
                    <td>
                      <StatusBadge status={event.outcome} />
                    </td>
                    <td>{renderDetailChips(event.details)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
        {!loading && events && filtered.length === 0 && events.length > 0 ? (
          <EmptyState title="Aucun résultat" hint="Ajustez vos filtres ou votre recherche." />
        ) : null}
      </Surface>
    </div>
  )
}
