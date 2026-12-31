import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, apiText, asArray, downloadText, fmtDate, fmtRelative, statusLabel } from '../api'
import { SEVERITIES, TRANSITION_LABELS, closingBlocked, nextStatuses, severityTone } from '../operations'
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

const TABS = [
  { id: 'releases', label: 'Releases' },
  { id: 'incidents', label: 'Incidents' },
  { id: 'backups', label: 'Sauvegardes' },
  { id: 'maintenance', label: 'Maintenance' },
  { id: 'compliance', label: 'Conformité' },
  { id: 'tokens', label: 'Jetons API' },
  { id: 'inputs', label: 'Variables' },
  { id: 'governance', label: 'Gouvernance' },
]

// Gravités d'Alertmanager et leur traduction par socle.
const ALERT_SEVERITIES = [
  { id: 'page', label: 'page (Sev1)' },
  { id: 'critical', label: 'critical (Sev2)' },
  { id: 'warning', label: 'warning (Sev3)' },
]

function useSocle(token, path) {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)

  const load = useCallback(
    (showLoading = false) => {
      if (showLoading) setLoading(true)
      api(path, { token })
        .then((d) => {
          setData(d)
          setError('')
        })
        .catch((err) => setError(err.message))
        .finally(() => setLoading(false))
    },
    [token, path],
  )

  useEffect(() => {
    queueMicrotask(() => load())
  }, [load])

  return { data, error, loading, load }
}

function fmtDuration(secs) {
  if (secs == null) return '—'
  const s = Number(secs)
  if (s < 3600) return `${Math.round(s / 60)} min`
  if (s < 86400) return `${(s / 3600).toFixed(1)} h`
  return `${(s / 86400).toFixed(1)} j`
}

// ---------------------------------------------------------------------------
// Releases
// ---------------------------------------------------------------------------

function ReleasesTab({ token, environments }) {
  const { data, error, loading, load } = useSocle(token, '/v1/socle/releases?limit=100')
  const [query, setQuery] = useState('')
  const [form, setForm] = useState(null)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [formError, setFormError] = useState('')

  const releases = useMemo(() => {
    const list = asArray(data)
    const needle = query.trim().toLowerCase()
    if (!needle) return list
    return list.filter((r) =>
      [r.service, r.version, r.id, r.digest, r.git_sha].filter(Boolean).some((v) => String(v).toLowerCase().includes(needle)),
    )
  }, [data, query])

  async function submitRelease(e) {
    e.preventDefault()
    setBusy(true)
    setFormError('')
    try {
      const body = { service: form.service, version: form.version, digest: form.digest }
      if (form.image?.trim()) body.image = form.image.trim()
      if (form.git_sha?.trim()) body.git_sha = form.git_sha.trim()
      await api('/v1/socle/releases', { method: 'POST', body, token })
      setMessage(`Release ${form.version} enregistrée pour ${form.service}.`)
      setForm(null)
      load()
    } catch (err) {
      setFormError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const allServices = useMemo(() => {
    const set = new Set()
    ;(environments || []).forEach((env) => asArray(env.services).forEach((s) => set.add(s.name)))
    return [...set].sort()
  }, [environments])

  return (
    <div className="grid gap-4">
      <ErrorBanner error={error} onRetry={() => load(true)} />
      <SuccessBanner message={message} onDismiss={() => setMessage('')} />
      <div className="flex flex-wrap items-center justify-between gap-3">
        <SearchInput value={query} onChange={setQuery} placeholder="Service, version, digest…" />
        <button type="button" className="btn btn-primary" onClick={() => { setForm({ service: allServices[0] || '', version: '', digest: '', image: '', git_sha: '' }); setFormError('') }}>
          Enregistrer une release
        </button>
      </div>

      {form ? (
        <Surface title="Nouvelle release" subtitle="Enregistrée par la CI — digest sha256 obligatoire">
          <form className="grid gap-4" onSubmit={submitRelease}>
            <ErrorBanner error={formError} />
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Service">
                {allServices.length > 0 ? (
                  <select value={form.service} onChange={(e) => setForm({ ...form, service: e.target.value })}>
                    {allServices.map((s) => <option key={s} value={s}>{s}</option>)}
                  </select>
                ) : (
                  <input value={form.service} onChange={(e) => setForm({ ...form, service: e.target.value })} required />
                )}
              </Field>
              <Field label="Version">
                <input className="mono" value={form.version} onChange={(e) => setForm({ ...form, version: e.target.value })} placeholder="1.4.2" required />
              </Field>
              <Field label="Digest (sha256:…)">
                <input className="mono" value={form.digest} onChange={(e) => setForm({ ...form, digest: e.target.value })} placeholder="sha256:…" required />
              </Field>
              <Field label="Image (optionnel)">
                <input className="mono" value={form.image} onChange={(e) => setForm({ ...form, image: e.target.value })} placeholder="registry.example/app" />
              </Field>
              <Field label="Git SHA (optionnel)">
                <input className="mono" value={form.git_sha} onChange={(e) => setForm({ ...form, git_sha: e.target.value })} placeholder="abcdef1" />
              </Field>
            </div>
            <div className="flex justify-end gap-2">
              <button type="button" className="btn btn-ghost" onClick={() => setForm(null)}>Annuler</button>
              <button type="submit" className="btn btn-primary" disabled={busy}>{busy ? 'Enregistrement…' : 'Enregistrer'}</button>
            </div>
          </form>
        </Surface>
      ) : null}

      <Surface title="Releases immuables" subtitle="Build once, deploy many — référencées par digest" flush>
        {loading ? <Spinner label="Chargement…" /> : null}
        {!loading && releases.length === 0 ? <EmptyState title="Aucune release" /> : null}
        {!loading && releases.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Service</th>
                  <th>Version</th>
                  <th>Digest</th>
                  <th>Image</th>
                  <th>Git SHA</th>
                  <th>Enregistrée par</th>
                  <th>Date</th>
                </tr>
              </thead>
              <tbody>
                {releases.map((r) => (
                  <tr key={r.id}>
                    <td><strong className="font-semibold text-ink">{r.service}</strong></td>
                    <td className="mono text-[12.5px]">{r.version}</td>
                    <td className="mono max-w-[200px] truncate text-[12px] text-ink-2" title={r.digest}>{r.digest ? r.digest.slice(0, 25) : '—'}…</td>
                    <td className="mono max-w-[220px] truncate text-[12px] text-ink-2" title={r.image}>{r.image || '—'}</td>
                    <td className="mono text-[12px] text-ink-3">{r.git_sha ? r.git_sha.slice(0, 10) : '—'}</td>
                    <td className="text-[12.5px] text-ink-2">{r.created_by}</td>
                    <td className="tnum text-[12.5px] text-ink-2">{fmtDate(r.created_at)}</td>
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

// ---------------------------------------------------------------------------
// Incidents
// ---------------------------------------------------------------------------

function IncidentsTab({ token, environments }) {
  const [activeOnly, setActiveOnly] = useState(false)
  const path = `/v1/socle/incidents?limit=100${activeOnly ? '&active=true' : ''}`
  const { data, error, loading, load } = useSocle(token, path, [activeOnly])
  const [query, setQuery] = useState('')
  const [form, setForm] = useState(null)
  const [detail, setDetail] = useState(null)
  const [note, setNote] = useState('')
  const [postmortem, setPostmortem] = useState('')
  const [editPatch, setEditPatch] = useState(null)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [err2, setErr2] = useState('')

  const incidents = useMemo(() => {
    const list = asArray(data)
    const needle = query.trim().toLowerCase()
    if (!needle) return list
    return list.filter((i) =>
      [i.id, i.title, i.severity, i.status, i.environment, i.commander, i.summary]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(needle)),
    )
  }, [data, query])

  async function submitIncident(e) {
    e.preventDefault()
    setBusy(true)
    setErr2('')
    try {
      const body = {
        title: form.title,
        severity: form.severity,
        environment: form.environment || undefined,
        services: form.services ? form.services.split(',').map((s) => s.trim()).filter(Boolean) : [],
        summary: form.summary || '',
      }
      await api('/v1/socle/incidents', { method: 'POST', body, token })
      setMessage(`Incident « ${form.title} » ouvert.`)
      setForm(null)
      load()
    } catch (err) {
      setErr2(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function transition(incident, status) {
    setBusy(true)
    setErr2('')
    try {
      await api(`/v1/socle/incidents/${incident.id}/transition`, { method: 'POST', body: { status, note: note || undefined }, token })
      setMessage(`Incident ${incident.id} : ${statusLabel(status).toLowerCase()}.`)
      setNote('')
      load()
      if (detail?.id === incident.id) {
        const fresh = await api(`/v1/socle/incidents/${incident.id}`, { token }).catch(() => null)
        if (fresh) setDetail(fresh)
      }
    } catch (err) {
      setErr2(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function addNote(incident) {
    if (!note.trim()) return
    setBusy(true)
    setErr2('')
    try {
      await api(`/v1/socle/incidents/${incident.id}/notes`, { method: 'POST', body: { note: note.trim() }, token })
      setNote('')
      setMessage('Note ajoutée.')
      const fresh = await api(`/v1/socle/incidents/${incident.id}`, { token }).catch(() => null)
      if (fresh) setDetail(fresh)
    } catch (err) {
      setErr2(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function loadPostmortem(incident) {
    setBusy(true)
    setErr2('')
    try {
      setPostmortem(await apiText(`/v1/socle/incidents/${incident.id}/postmortem`, { token }))
    } catch (err) {
      setErr2(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function savePatch(e) {
    e.preventDefault()
    if (!detail || !editPatch) return
    setBusy(true)
    setErr2('')
    try {
      const fresh = await api(`/v1/socle/incidents/${detail.id}`, {
        method: 'PATCH',
        body: editPatch,
        token,
      })
      setDetail(fresh)
      setEditPatch(null)
      setMessage(`Incident ${detail.id} mis à jour.`)
      load()
    } catch (err) {
      setErr2(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <SearchInput value={query} onChange={setQuery} placeholder="Titre, sévérité, environnement…" />
          <label className="inline-flex items-center gap-2 text-[13px] text-ink-2">
            <input type="checkbox" checked={activeOnly} onChange={(e) => setActiveOnly(e.target.checked)} />
            Actifs uniquement
          </label>
        </div>
        <button type="button" className="btn btn-primary" onClick={() => { setForm({ title: '', severity: 'sev3', environment: '', services: '', summary: '' }); setErr2('') }}>
          Ouvrir un incident
        </button>
      </div>
      <ErrorBanner error={error || err2} onRetry={() => { setErr2(''); load(true) }} />
      <SuccessBanner message={message} onDismiss={() => setMessage('')} />

      {form ? (
        <Surface title="Nouvel incident" subtitle="Déclaration manuelle — les alertes Alertmanager alimentent aussi ce registre">
          <form className="grid gap-4" onSubmit={submitIncident}>
            <ErrorBanner error={err2} />
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Titre">
                <input value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} required />
              </Field>
              <Field label="Sévérité">
                <select value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
                  {SEVERITIES.map((s) => <option key={s.id} value={s.id}>{s.label}</option>)}
                </select>
              </Field>
              <Field label="Environnement (optionnel)">
                <select value={form.environment} onChange={(e) => setForm({ ...form, environment: e.target.value })}>
                  <option value="">—</option>
                  {(environments || []).map((env) => <option key={env.name} value={env.name}>{env.name}</option>)}
                </select>
              </Field>
              <Field label="Services (séparés par des virgules)">
                <input value={form.services} onChange={(e) => setForm({ ...form, services: e.target.value })} placeholder="api, worker" />
              </Field>
            </div>
            <Field label="Résumé">
              <textarea rows={3} value={form.summary} onChange={(e) => setForm({ ...form, summary: e.target.value })} />
            </Field>
            <div className="flex justify-end gap-2">
              <button type="button" className="btn btn-ghost" onClick={() => setForm(null)}>Annuler</button>
              <button type="submit" className="btn btn-primary" disabled={busy}>{busy ? 'Ouverture…' : 'Ouvrir'}</button>
            </div>
          </form>
        </Surface>
      ) : null}

      <Surface title="Registre des incidents" subtitle={`${incidents.length} incident(s)`} flush>
        {loading ? <Spinner label="Chargement…" /> : null}
        {!loading && incidents.length === 0 ? <EmptyState title="Aucun incident" /> : null}
        {!loading && incidents.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Titre</th>
                  <th>Sévérité</th>
                  <th>Statut</th>
                  <th>Environnement</th>
                  <th>Commandant</th>
                  <th>Créé</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {incidents.map((inc) => (
                  <tr key={inc.id} className="is-clickable" onClick={() => { setDetail(inc); setNote(''); setPostmortem(''); setEditPatch(null) }}>
                    <td className="mono text-[12px] text-ink-3">{inc.id}</td>
                    <td><strong className="font-semibold text-ink">{inc.title}</strong></td>
                    <td><StatusBadge tone={severityTone(inc.severity)} label={inc.severity.toUpperCase()} /></td>
                    <td><StatusBadge status={inc.status} /></td>
                    <td className="text-[12.5px] text-ink-2">{inc.environment || '—'}</td>
                    <td className="text-[12.5px] text-ink-2">{inc.commander || '—'}</td>
                    <td className="tnum text-[12.5px] text-ink-2">{fmtRelative(inc.created_at)}</td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <button type="button" className="btn btn-sm btn-ghost" onClick={() => { setDetail(inc); setNote(''); setPostmortem(''); setEditPatch(null) }}>Ouvrir</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </Surface>

      {detail ? (
        <div className="fixed inset-0 z-[70] grid animate-fade-in place-items-center p-5 backdrop-blur-sm" style={{ background: 'var(--overlay)' }} onClick={(e) => e.target === e.currentTarget && setDetail(null)}>
          <div className="flex max-h-[90dvh] w-[min(680px,100%)] animate-scale-in flex-col overflow-hidden rounded-2xl border border-hairline bg-surface shadow-elevated" role="dialog" aria-modal="true" aria-label={`Incident ${detail.id}`}>
            <header className="flex items-start justify-between gap-4 border-b border-hairline px-6 py-4">
              <div className="min-w-0">
                <div className="flex items-center gap-2.5">
                  <h2 className="text-[15px] font-semibold tracking-tight text-ink">{detail.title}</h2>
                  <StatusBadge status={detail.status} />
                  <StatusBadge tone={severityTone(detail.severity)} label={detail.severity.toUpperCase()} />
                </div>
                <p className="mono mt-1 text-[12px] text-ink-2">{detail.id} · {detail.environment || 'toutes zones'} · ouvert par {detail.created_by} le {fmtDate(detail.created_at)}</p>
              </div>
              <button type="button" className="btn btn-sm btn-ghost" onClick={() => setDetail(null)}>Fermer</button>
            </header>
            <div className="grid flex-1 content-start gap-4 overflow-y-auto px-6 py-5">
              {detail.summary ? <p className="text-[13.5px] text-ink">{detail.summary}</p> : null}
              {detail.root_cause ? <p className="text-[13px] text-ink-2"><strong>Cause racine :</strong> {detail.root_cause}</p> : null}
              {detail.postmortem_url ? <a className="text-[13px] text-accent-ink underline" href={detail.postmortem_url} target="_blank" rel="noreferrer">Postmortem ↗</a> : null}

              <div className="grid gap-2">
                <span className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Transitions</span>
                <div className="flex flex-wrap gap-2">
                  {nextStatuses(detail).map((st) => (
                    <button
                      key={st}
                      type="button"
                      className="btn btn-sm"
                      disabled={busy || (st === 'closed' && closingBlocked(detail))}
                      onClick={() => transition(detail, st)}
                    >
                      {TRANSITION_LABELS[st]}
                    </button>
                  ))}
                  {nextStatuses(detail).length === 0 ? <span className="text-[12.5px] text-ink-2">Incident clos.</span> : null}
                </div>
                {detail.status === 'resolved' && closingBlocked(detail) ? (
                  <p className="text-[12.5px] text-ink-2">
                    Pour clore un incident {detail.severity.toUpperCase()}, renseignez sa cause racine ou le lien du postmortem.
                  </p>
                ) : null}
                <Field label="Note de transition / ajout">
                  <textarea rows={2} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Contexte de la transition…" />
                </Field>
                <div className="flex flex-wrap justify-between gap-2">
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={busy}
                      onClick={() =>
                        setEditPatch({
                          commander: detail.commander || '',
                          summary: detail.summary || '',
                          root_cause: detail.root_cause || '',
                          postmortem_url: detail.postmortem_url || '',
                        })
                      }
                    >
                      Modifier les détails
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      disabled={busy}
                      onClick={() => loadPostmortem(detail)}
                    >
                      Générer postmortem (MD)
                    </button>
                  </div>
                  <button type="button" className="btn btn-sm" disabled={busy || !note.trim()} onClick={() => addNote(detail)}>Ajouter une note</button>
                </div>
              </div>

              {editPatch ? (
                <form className="grid gap-3 rounded-xl border border-hairline bg-surface-2 p-4" onSubmit={savePatch}>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field label="Commandant">
                      <input value={editPatch.commander} onChange={(e) => setEditPatch({ ...editPatch, commander: e.target.value })} />
                    </Field>
                    <Field label="URL Postmortem">
                      <input value={editPatch.postmortem_url} onChange={(e) => setEditPatch({ ...editPatch, postmortem_url: e.target.value })} placeholder="https://…" />
                    </Field>
                  </div>
                  <Field label="Résumé">
                    <textarea rows={2} value={editPatch.summary} onChange={(e) => setEditPatch({ ...editPatch, summary: e.target.value })} />
                  </Field>
                  <Field label="Cause racine">
                    <textarea rows={2} value={editPatch.root_cause} onChange={(e) => setEditPatch({ ...editPatch, root_cause: e.target.value })} />
                  </Field>
                  <div className="flex justify-end gap-2">
                    <button type="button" className="btn btn-sm btn-ghost" onClick={() => setEditPatch(null)}>Annuler</button>
                    <button type="submit" className="btn btn-sm btn-primary" disabled={busy}>Enregistrer</button>
                  </div>
                </form>
              ) : null}

              {postmortem ? (
                <div className="grid gap-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Postmortem Markdown</span>
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      onClick={() => downloadText(`postmortem-${detail.id}.md`, postmortem, 'text/markdown')}
                    >
                      Télécharger .md
                    </button>
                  </div>
                  <div className="log-terminal">
                    <pre className="log-pre max-h-[220px] whitespace-pre-wrap">{postmortem}</pre>
                  </div>
                </div>
              ) : null}

              <div className="grid gap-2">
                <span className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Chronologie</span>
                <div className="log-terminal">
                  <pre className="log-pre max-h-[220px]">
                    {asArray(detail.timeline).length === 0
                      ? 'Aucune entrée.'
                      : asArray(detail.timeline)
                          .map((t) => `[${fmtDate(t.at)}] ${t.author} (${t.kind}) : ${t.message}`)
                          .join('\n')}
                  </pre>
                </div>
              </div>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  )
}

// ---------------------------------------------------------------------------
// Backups
// ---------------------------------------------------------------------------

function BackupsTab({ token }) {
  const { data, error, loading, load } = useSocle(token, '/v1/socle/backups')
  const backups = asArray(data)

  return (
    <div className="grid gap-4">
      <ErrorBanner error={error} onRetry={() => load(true)} />
      {loading ? <Spinner label="Chargement…" /> : null}
      {!loading && backups.length === 0 ? (
        <Surface><EmptyState title="Aucune politique de sauvegarde" hint="Déclarez des politiques dans la spec Socle." /></Surface>
      ) : null}
      <div className="grid gap-4 md:grid-cols-2">
        {backups.map((b) => (
          <section key={`${b.environment}-${b.policy}`} className="card">
            <header className="card-head">
              <div className="grid gap-1">
                <div className="flex items-center gap-2.5">
                  <h2 className="text-[14px] font-semibold tracking-tight text-ink">{b.policy}</h2>
                  <span className="tag">{b.environment}</span>
                </div>
                <p className="text-[12px] text-ink-2">Source : {b.source} · RPO {fmtDuration(b.rpo_secs)} · RTO {fmtDuration(b.rto_secs)}</p>
              </div>
              <StatusBadge status={b.compliant ? 'ok' : 'error'} label={b.compliant ? 'Conforme' : 'Non conforme'} />
            </header>
            <div className="grid grid-cols-2 gap-px bg-hairline sm:grid-cols-4">
              {[
                ['Dernier succès', b.last_success ? fmtRelative(b.last_success) : 'jamais'],
                ['Âge', b.age_secs != null ? fmtDuration(b.age_secs) : '—'],
                ['RPO', b.rpo_compliant ? 'tenu' : 'dépassé'],
                ['Prochain', b.next_due ? fmtRelative(b.next_due) : '—'],
              ].map(([k, v]) => (
                <div key={k} className="bg-surface p-3">
                  <div className="text-[13px] font-medium text-ink">{v}</div>
                  <div className="text-[11px] uppercase tracking-wider text-ink-3">{k}</div>
                </div>
              ))}
            </div>
            {b.drill ? (
              <div className="card-body pt-3">
                <p className="text-[12.5px] text-ink-2">
                  Exercice : {b.drill.last_success ? `dernier le ${fmtDate(b.drill.last_success)}` : 'jamais'}
                  {b.drill.last_duration_secs != null ? ` en ${fmtDuration(b.drill.last_duration_secs)}` : ''}
                  {b.drill.within_rto === false ? ' — hors RTO' : b.drill.within_rto === true ? ' — dans le RTO' : ''}
                  {b.drill.overdue ? ' — en retard' : ''}
                </p>
              </div>
            ) : null}
          </section>
        ))}
      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// Maintenance
// ---------------------------------------------------------------------------

function MaintenanceTab({ token, environments }) {
  const [showAll, setShowAll] = useState(false)
  const path = `/v1/socle/maintenance${showAll ? '?active=false' : '?active=true'}`
  const { data, error, loading, load } = useSocle(token, path, [showAll])
  const [form, setForm] = useState(null)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [formError, setFormError] = useState('')
  const windows = asArray(data)

  async function submit(e) {
    e.preventDefault()
    setBusy(true)
    setFormError('')
    try {
      await api('/v1/socle/maintenance', {
        method: 'POST',
        body: { environment: form.environment, duration: form.duration, reason: form.reason },
        token,
      })
      setMessage('Fenêtre de maintenance ouverte.')
      setForm(null)
      load()
    } catch (err) {
      setFormError(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function endWindow(w) {
    setBusy(true)
    setFormError('')
    try {
      await api(`/v1/socle/maintenance/${w.id}/end`, { method: 'POST', body: {}, token })
      setMessage('Fenêtre clôturée.')
      load()
    } catch (err) {
      setFormError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <label className="inline-flex items-center gap-2 text-[13px] text-ink-2">
          <input type="checkbox" checked={showAll} onChange={(e) => setShowAll(e.target.checked)} />
          Historique complet
        </label>
        <button type="button" className="btn btn-primary" onClick={() => { setForm({ environment: environments?.[0]?.name || '', duration: '2h', reason: '' }); setFormError('') }}>
          Ouvrir une fenêtre
        </button>
      </div>
      <ErrorBanner error={error || formError} onRetry={() => { setFormError(''); load(true) }} />
      <SuccessBanner message={message} onDismiss={() => setMessage('')} />

      {form ? (
        <Surface title="Nouvelle fenêtre de maintenance" subtitle="Bloque les déploiements et met les alertes en silence">
          <form className="grid gap-4" onSubmit={submit}>
            <div className="grid gap-4 sm:grid-cols-3">
              <Field label="Environnement">
                <select value={form.environment} onChange={(e) => setForm({ ...form, environment: e.target.value })}>
                  {(environments || []).map((env) => <option key={env.name} value={env.name}>{env.name}</option>)}
                </select>
              </Field>
              <Field label="Durée (ex. 2h, 90m, 1d)">
                <input className="mono" value={form.duration} onChange={(e) => setForm({ ...form, duration: e.target.value })} required />
              </Field>
              <Field label="Motif">
                <input value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} required />
              </Field>
            </div>
            <div className="flex justify-end gap-2">
              <button type="button" className="btn btn-ghost" onClick={() => setForm(null)}>Annuler</button>
              <button type="submit" className="btn btn-primary" disabled={busy}>{busy ? 'Ouverture…' : 'Ouvrir'}</button>
            </div>
          </form>
        </Surface>
      ) : null}

      <Surface title={showAll ? 'Historique des fenêtres' : 'Fenêtres actives'} flush>
        {loading ? <Spinner label="Chargement…" /> : null}
        {!loading && windows.length === 0 ? <EmptyState title="Aucune fenêtre" /> : null}
        {!loading && windows.length > 0 ? (
          <div>
            {windows.map((w) => (
              <div key={w.id} className="flex flex-wrap items-center justify-between gap-4 border-b border-hairline px-5 py-3.5 last:border-b-0">
                <div className="grid min-w-0 gap-1">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <strong className="text-[13.5px] font-semibold text-ink">{w.environment}</strong>
                    <StatusBadge status={w.status === 'active' ? 'warning' : 'neutral'} label={w.status === 'active' ? 'Active' : 'Terminée'} />
                  </div>
                  <p className="text-[12.5px] text-ink-2">
                    {w.reason} · {fmtDate(w.starts_at)} → {fmtDate(w.ends_at)} · par {w.created_by}
                    {w.ended_by ? ` · clôturée par ${w.ended_by}` : ''}
                  </p>
                </div>
                {w.status === 'active' ? (
                  <button type="button" className="btn btn-sm btn-danger" disabled={busy} onClick={() => endWindow(w)}>
                    Terminer
                  </button>
                ) : null}
              </div>
            ))}
          </div>
        ) : null}
      </Surface>
    </div>
  )
}

// ---------------------------------------------------------------------------
// Conformité
// ---------------------------------------------------------------------------

function ComplianceTab({ token }) {
  const [days, setDays] = useState(90)
  const { data, error, loading, load } = useSocle(token, `/v1/socle/compliance?days=${days}`, [days])
  const [exportError, setExportError] = useState('')
  const report = data && typeof data === 'object' && !Array.isArray(data) ? data : null

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-[13px] text-ink-2">
          <span>Période :</span>
          {[30, 90, 180, 365].map((d) => (
            <button key={d} type="button" className={days === d ? 'segmented-btn is-active' : 'segmented-btn'} onClick={() => setDays(d)}>
              {d} j
            </button>
          ))}
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            className="btn btn-ghost"
            onClick={async () => {
              try {
                const text = await apiText(`/v1/socle/compliance?days=${days}&format=md`, { token })
                downloadText(`socle-compliance-${days}d.md`, text, 'text/markdown')
                setExportError('')
              } catch (err) {
                setExportError(err.message)
              }
            }}
          >
            Exporter Markdown
          </button>
          <button type="button" className="btn" onClick={() => load(true)}>Regénérer</button>
        </div>
      </div>
      <ErrorBanner error={error || exportError} onRetry={() => load(true)} />
      {loading ? <Spinner label="Calcul du rapport…" /> : null}

      {report ? (
        <>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <div className="card p-5">
              <div className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Changements</div>
              <div className="mt-1.5 text-[26px] font-semibold tnum text-ink">{report.changes_total ?? '—'}</div>
              <div className="mt-1 text-[12px] text-ink-2">{report.production_changes ?? 0} en production · {report.production_changes_approved ?? 0} approuvés</div>
            </div>
            <div className="card p-5">
              <div className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Rejets de gates</div>
              <div className="mt-1.5 text-[26px] font-semibold tnum text-ink">{report.gate_rejections ?? '—'}</div>
              <div className="mt-1 text-[12px] text-ink-2">{report.emergency_changes?.length ?? 0} changements d'urgence</div>
            </div>
            <div className="card p-5">
              <div className="text-[11px] font-medium uppercase tracking-wider text-ink-3">MTTA</div>
              <div className="mt-1.5 text-[26px] font-semibold tnum text-ink">{report.mean_time_to_acknowledge_min != null ? `${Math.round(report.mean_time_to_acknowledge_min)} min` : '—'}</div>
              <div className="mt-1 text-[12px] text-ink-2">MTTR : {report.mean_time_to_resolve_min != null ? `${Math.round(report.mean_time_to_resolve_min)} min` : '—'}</div>
            </div>
            <div className="card p-5">
              <div className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Postmortems en attente</div>
              <div className="mt-1.5 text-[26px] font-semibold tnum text-ink">{report.postmortems_pending?.length ?? '—'}</div>
              <div className="mt-1 text-[12px] text-ink-2">{Object.keys(report.incidents_by_severity || {}).length} niveaux de sévérité</div>
            </div>
          </div>

          <div className="grid gap-5 lg:grid-cols-2">
            <Surface title="Contrôles" subtitle={`Spec ${String(report.spec_hash || '').slice(0, 12)}…`} flush>
              <div>
                {asArray(report.controls).map((c, i) => (
                  <div key={i} className="flex items-start justify-between gap-4 border-b border-hairline px-5 py-3 last:border-b-0">
                    <div className="grid gap-0.5">
                      <strong className="text-[13px] font-semibold text-ink">{c.title || c.reference}</strong>
                      <span className="mono text-[11.5px] text-ink-3">{c.reference}</span>
                      {c.evidence ? <span className="text-[12px] text-ink-2">{c.evidence}</span> : null}
                    </div>
                    <StatusBadge status={c.status} />
                  </div>
                ))}
                {asArray(report.controls).length === 0 ? <EmptyState title="Aucun contrôle" /> : null}
              </div>
            </Surface>

            <Surface title="Répartition" subtitle="Changements et incidents sur la période" flush>
              <div className="grid gap-4 p-5">
                <div>
                  <div className="mb-2 text-[11px] font-medium uppercase tracking-wider text-ink-3">Par type d'opération</div>
                  <div className="flex flex-wrap gap-1.5">
                    {Object.entries(report.changes_by_kind || {}).map(([k, v]) => (
                      <span key={k} className="tag">{k} <span className="tnum text-ink-3">{v}</span></span>
                    ))}
                    {Object.keys(report.changes_by_kind || {}).length === 0 ? <span className="text-[12.5px] text-ink-3">—</span> : null}
                  </div>
                </div>
                <div>
                  <div className="mb-2 text-[11px] font-medium uppercase tracking-wider text-ink-3">Incidents par sévérité</div>
                  <div className="flex flex-wrap gap-1.5">
                    {Object.entries(report.incidents_by_severity || {}).map(([k, v]) => (
                      <span key={k} className="tag">{k} <span className="tnum text-ink-3">{v}</span></span>
                    ))}
                    {Object.keys(report.incidents_by_severity || {}).length === 0 ? <span className="text-[12.5px] text-ink-3">—</span> : null}
                  </div>
                </div>
                {report.postmortems_pending?.length > 0 ? (
                  <div>
                    <div className="mb-2 text-[11px] font-medium uppercase tracking-wider text-ink-3">Postmortems attendus</div>
                    <div className="flex flex-wrap gap-1.5">
                      {report.postmortems_pending.map((id) => <span key={id} className="tag mono">{id}</span>)}
                    </div>
                  </div>
                ) : null}
              </div>
            </Surface>
          </div>
        </>
      ) : null}
    </div>
  )
}

// ---------------------------------------------------------------------------
// Jetons API
// ---------------------------------------------------------------------------

function TokensTab({ token }) {
  const { data, error, loading, load } = useSocle(token, '/v1/socle/tokens')
  const [form, setForm] = useState(null)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [formError, setFormError] = useState('')
  const [createdSecret, setCreatedSecret] = useState(null)
  const [confirmRevoke, setConfirmRevoke] = useState(null)
  const tokens = asArray(data)

  async function submit(e) {
    e.preventDefault()
    setBusy(true)
    setFormError('')
    try {
      const body = {
        name: form.name,
        subject: form.subject,
        teams: form.teams ? form.teams.split(',').map((t) => t.trim()).filter(Boolean) : [],
        ttl: form.ttl || undefined,
      }
      const res = await api('/v1/socle/tokens', { method: 'POST', body, token })
      setCreatedSecret(res)
      setMessage('Jeton créé — copiez le secret maintenant, il ne sera plus affiché.')
      setForm(null)
      load()
    } catch (err) {
      setFormError(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function revoke() {
    if (!confirmRevoke) return
    setBusy(true)
    try {
      await api(`/v1/socle/tokens/${confirmRevoke.id}`, { method: 'DELETE', token })
      setMessage(`Jeton « ${confirmRevoke.name} » révoqué.`)
      setConfirmRevoke(null)
      load()
    } catch (err) {
      setFormError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-[13px] text-ink-2">Jetons d'accès à l'API Socle (CI, runners, intégrations)</p>
        <button type="button" className="btn btn-primary" onClick={() => { setForm({ name: '', subject: '', teams: '', ttl: '' }); setFormError(''); setCreatedSecret(null) }}>
          Créer un jeton
        </button>
      </div>
      <ErrorBanner error={error || formError} onRetry={() => { setFormError(''); load(true) }} />
      <SuccessBanner message={message} onDismiss={() => setMessage('')} />

      {createdSecret ? (
        <Surface title="Secret du jeton — affiché une seule fois">
          <div className="log-terminal">
            <pre className="log-pre break-all">{createdSecret.secret}</pre>
          </div>
          <p className="mt-2 text-[12px] text-ink-3">Jeton : <span className="mono">{createdSecret.token?.id || createdSecret.token || ''}</span></p>
        </Surface>
      ) : null}

      {form ? (
        <Surface title="Nouveau jeton API">
          <form className="grid gap-4" onSubmit={submit}>
            <ErrorBanner error={formError} />
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Nom">
                <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required />
              </Field>
              <Field label="Sujet (identité)">
                <input value={form.subject} onChange={(e) => setForm({ ...form, subject: e.target.value })} placeholder="ci-pipeline" required />
              </Field>
              <Field label="Équipes (séparées par des virgules)">
                <input value={form.teams} onChange={(e) => setForm({ ...form, teams: e.target.value })} placeholder="platform, sre" />
              </Field>
              <Field label="Durée de vie (ex. 90d, 12h — vide = sans expiration)">
                <input className="mono" value={form.ttl} onChange={(e) => setForm({ ...form, ttl: e.target.value })} />
              </Field>
            </div>
            <div className="flex justify-end gap-2">
              <button type="button" className="btn btn-ghost" onClick={() => setForm(null)}>Annuler</button>
              <button type="submit" className="btn btn-primary" disabled={busy}>{busy ? 'Création…' : 'Créer'}</button>
            </div>
          </form>
        </Surface>
      ) : null}

      <Surface title="Jetons existants" flush>
        {loading ? <Spinner label="Chargement…" /> : null}
        {!loading && tokens.length === 0 ? <EmptyState title="Aucun jeton" /> : null}
        {!loading && tokens.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Nom</th>
                  <th>Sujet</th>
                  <th>Équipes</th>
                  <th>Créé par</th>
                  <th>Expire</th>
                  <th>Dernier usage</th>
                  <th>État</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {tokens.map((t) => (
                  <tr key={t.id}>
                    <td><strong className="font-semibold text-ink">{t.name}</strong></td>
                    <td className="mono text-[12.5px]">{t.subject}</td>
                    <td className="text-[12.5px] text-ink-2">{[...asArray(t.teams)].join(', ') || '—'}</td>
                    <td className="text-[12.5px] text-ink-2">{t.created_by}</td>
                    <td className="tnum text-[12.5px] text-ink-2">{fmtDate(t.expires_at)}</td>
                    <td className="tnum text-[12.5px] text-ink-2">{t.last_used_at ? fmtRelative(t.last_used_at) : 'jamais'}</td>
                    <td><StatusBadge status={t.revoked ? 'error' : 'ok'} label={t.revoked ? 'Révoqué' : 'Actif'} /></td>
                    <td>
                      {!t.revoked ? (
                        <div className="flex justify-end">
                          <button type="button" className="btn btn-sm btn-danger" onClick={() => setConfirmRevoke(t)}>Révoquer</button>
                        </div>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </Surface>

      <ConfirmDialog
        open={Boolean(confirmRevoke)}
        title={`Révoquer le jeton « ${confirmRevoke?.name} » ?`}
        description="Le jeton perdra immédiatement tout accès à l'API Socle."
        confirmLabel="Révoquer"
        tone="danger"
        busy={busy}
        onConfirm={revoke}
        onCancel={() => setConfirmRevoke(null)}
      />
    </div>
  )
}

// ---------------------------------------------------------------------------
// Variables des stacks : saisies ici, chiffrées par socle (AES-256-GCM) et
// jamais relues. La console n'en connaît que l'état.
// ---------------------------------------------------------------------------

const MAX_INPUT_BYTES = 32 * 1024

function inputBadge(input) {
  switch (input.state) {
    case 'stored':
      return { label: 'Enregistrée', tone: 'good' }
    case 'unreadable':
      return { label: 'À ressaisir', tone: 'bad' }
    case 'environment':
      return { label: 'Fournie par le serveur', tone: 'neutral' }
    default:
      return input.required ? { label: 'À renseigner', tone: 'warn' } : { label: 'Non renseignée', tone: 'neutral' }
  }
}

// Le serveur reste juge : sans whoami lisible, la saisie est proposée et un
// refus s'affiche tel quel.
function canManageInputs(who, environment) {
  if (!who) return true
  if (who.is_admin) return true
  return asArray(who.bindings).some((b) => {
    const scope = asArray(b.environments)
    return b.role === 'admin' && (scope.length === 0 || scope.includes('*') || scope.includes(environment))
  })
}

function hasStackInputs(stack) {
  return Object.keys(stack?.variables || {}).length + Object.keys(stack?.credentials || {}).length > 0
}

function Notice({ children }) {
  return (
    <div className="rounded-xl border border-warn/25 bg-warn-soft px-4 py-3 text-[13px] text-warn-ink" role="status">
      {children}
    </div>
  )
}

function InputsTab({ token }) {
  const [catalog, setCatalog] = useState(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [selection, setSelection] = useState({ stack: '', environment: '' })

  const loadCatalog = useCallback(() => {
    setLoading(true)
    Promise.all([api('/v1/socle/spec', { token }), api('/v1/socle/whoami', { token }).catch(() => null)])
      .then(([spec, who]) => {
        const stacks = Object.entries(spec?.stacks || {})
          .filter(([, s]) => hasStackInputs(s))
          .map(([name, s]) => ({ name, provider: s.provider, environments: asArray(s.environments) }))
        setCatalog({ stacks, who })
        setSelection((current) => {
          const stack = stacks.find((s) => s.name === current.stack) || stacks[0]
          if (!stack) return { stack: '', environment: '' }
          const environment = stack.environments.includes(current.environment) ? current.environment : stack.environments[0] || ''
          return { stack: stack.name, environment }
        })
        setError('')
      })
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false))
  }, [token])

  useEffect(() => {
    queueMicrotask(() => loadCatalog())
  }, [loadCatalog])

  const stacks = catalog?.stacks || []
  const current = stacks.find((s) => s.name === selection.stack)

  return (
    <div className="grid gap-4">
      <p className="text-[13px] text-ink-2">
        Variables Terraform et identifiants des fournisseurs : chiffrés par socle, transmis aux seules commandes Terraform de la stack, jamais réaffichés
      </p>
      <ErrorBanner error={error} onRetry={loadCatalog} />
      {loading && !catalog ? <Spinner label="Chargement…" /> : null}
      {catalog && stacks.length === 0 ? (
        <Surface>
          <EmptyState
            title="Aucune entrée déclarée"
            hint="Déclarez les variables et identifiants d’une stack dans socle.yaml (stacks.<nom>.variables et credentials), puis rechargez la spécification."
          />
        </Surface>
      ) : null}
      {current ? (
        <>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Field label="Stack">
              <select
                value={selection.stack}
                onChange={(e) => {
                  const next = stacks.find((s) => s.name === e.target.value)
                  if (next) setSelection({ stack: next.name, environment: next.environments[0] || '' })
                }}
              >
                {stacks.map((s) => (
                  <option key={s.name} value={s.name}>
                    {s.name} ({s.provider})
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Environnement">
              <select value={selection.environment} onChange={(e) => setSelection({ ...selection, environment: e.target.value })}>
                {current.environments.map((env) => (
                  <option key={env} value={env}>
                    {env}
                  </option>
                ))}
              </select>
            </Field>
          </div>
          <StackInputs
            key={`${selection.stack}/${selection.environment}`}
            token={token}
            stack={selection.stack}
            environment={selection.environment}
            canManage={canManageInputs(catalog.who, selection.environment)}
          />
        </>
      ) : null}
    </div>
  )
}

function StackInputs({ token, stack, environment, canManage }) {
  const base = `/v1/socle/stacks/${encodeURIComponent(stack)}/environments/${encodeURIComponent(environment)}/inputs`
  const { data, error, loading, load } = useSocle(token, base)
  const [editing, setEditing] = useState(null)
  const [value, setValue] = useState('')
  const [visible, setVisible] = useState(false)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [formError, setFormError] = useState('')
  const [confirmDelete, setConfirmDelete] = useState(null)

  const inputs = asArray(data?.inputs)
  const orphans = asArray(data?.orphans)
  const vault = data?.vault
  const writable = canManage && Boolean(vault?.configured)
  const blocking = inputs.filter((i) => i.required && (i.state === 'missing' || i.state === 'unreadable'))
  const tooLong = new TextEncoder().encode(value).length > MAX_INPUT_BYTES

  function open(input) {
    setEditing(input)
    setValue('')
    setVisible(false)
    setFormError('')
  }

  // La valeur saisie ne survit pas au formulaire.
  function close() {
    setEditing(null)
    setValue('')
    setVisible(false)
  }

  async function save(e) {
    e.preventDefault()
    if (!editing) return
    setBusy(true)
    setFormError('')
    try {
      const saved = await api(`${base}/${encodeURIComponent(editing.name)}`, { method: 'PUT', body: { value }, token })
      setMessage(`${editing.name} chiffrée et enregistrée (version ${saved?.version ?? '?'}). Elle ne sera plus affichée.`)
      close()
      load()
    } catch (err) {
      setFormError(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function remove() {
    if (!confirmDelete) return
    const name = confirmDelete.name
    setBusy(true)
    try {
      await api(`${base}/${encodeURIComponent(name)}`, { method: 'DELETE', token })
      setMessage(`Valeur de ${name} supprimée.`)
      if (editing?.name === name) close()
      load()
    } catch (err) {
      setFormError(err.message)
    } finally {
      setConfirmDelete(null)
      setBusy(false)
    }
  }

  // Lu dans le navigateur, envoyé seulement à l'enregistrement.
  async function loadFile(e) {
    const file = e.target.files?.[0]
    e.target.value = ''
    if (!file) return
    if (file.size > MAX_INPUT_BYTES) {
      setFormError(`Fichier trop volumineux (${MAX_INPUT_BYTES / 1024} Kio au plus).`)
      return
    }
    try {
      setValue((await file.text()).replace(/\r?\n$/, ''))
      setFormError('')
    } catch {
      setFormError('Lecture du fichier impossible.')
    }
  }

  const stored = (input) => input.state === 'stored' || input.state === 'unreadable'

  return (
    <div className="grid gap-4">
      <ErrorBanner error={error || formError} onRetry={() => { setFormError(''); load(true) }} />
      <SuccessBanner message={message} onDismiss={() => setMessage('')} />
      {vault && !vault.configured ? (
        <Notice>
          Coffre non configuré : aucune valeur ne peut être enregistrée. Définissez <span className="mono">AETHERIUM_SOCLE_SECRETS_KEY</span>{' '}
          (<span className="mono">SOCLE_SECRETS_KEY</span> pour un socle autonome), puis redémarrez l’API.
        </Notice>
      ) : null}
      {data && !canManage ? <Notice>Lecture seule : la saisie est réservée aux administrateurs de l’environnement {environment}.</Notice> : null}
      {blocking.length > 0 ? (
        <Notice>
          Plans de {stack} en {environment} bloqués tant que ces entrées requises manquent : {blocking.map((i) => i.name).join(', ')}.
        </Notice>
      ) : null}

      {editing ? (
        <Surface title={`${stored(editing) ? 'Remplacer' : 'Saisir'} ${editing.name}`} subtitle={`Transmise à Terraform comme ${editing.env}`}>
          <form className="grid gap-4" onSubmit={save} autoComplete="off">
            <Field
              label="Valeur"
              hint={
                editing.multiline
                  ? 'Collez le contenu complet ou chargez le fichier : il est chiffré à l’enregistrement et ne sera plus affiché.'
                  : 'Une seule ligne, chiffrée à l’enregistrement et plus jamais affichée.'
              }
            >
              {editing.multiline ? (
                <textarea
                  className="mono"
                  rows={8}
                  aria-label={`Valeur de ${editing.name}`}
                  value={value}
                  onChange={(e) => setValue(e.target.value)}
                  spellCheck={false}
                  autoComplete="off"
                  required
                />
              ) : (
                <div className="flex gap-2">
                  <input
                    className="mono"
                    type={visible ? 'text' : 'password'}
                    aria-label={`Valeur de ${editing.name}`}
                    value={value}
                    onChange={(e) => setValue(e.target.value)}
                    autoComplete="new-password"
                    spellCheck={false}
                    required
                  />
                  <button type="button" className="btn btn-ghost" aria-pressed={visible} onClick={() => setVisible((v) => !v)}>
                    {visible ? 'Masquer' : 'Afficher'}
                  </button>
                </div>
              )}
            </Field>
            {tooLong ? <p className="text-[12px] text-bad-ink">Valeur trop longue ({MAX_INPUT_BYTES / 1024} Kio au plus).</p> : null}
            <div className="flex flex-wrap items-center justify-between gap-2">
              {editing.multiline ? (
                <label className="btn btn-sm cursor-pointer">
                  Charger un fichier
                  <input type="file" className="sr-only" accept=".json,application/json,text/plain" onChange={loadFile} />
                </label>
              ) : (
                <span />
              )}
              <div className="flex gap-2">
                <button type="button" className="btn btn-ghost" onClick={close}>
                  Annuler
                </button>
                <button type="submit" className="btn btn-primary" disabled={busy || !value || tooLong}>
                  {busy ? 'Chiffrement…' : 'Chiffrer et enregistrer'}
                </button>
              </div>
            </div>
          </form>
        </Surface>
      ) : null}

      <Surface
        title={`Entrées de ${stack} en ${environment}`}
        subtitle={vault?.configured ? `Chiffrées en AES-256-GCM, clé ${vault.kid}` : undefined}
        flush
      >
        {loading && !data ? <Spinner label="Chargement…" /> : null}
        {data ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Entrée</th>
                  <th>Transmise comme</th>
                  <th>État</th>
                  <th>Dernière saisie</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {inputs.map((input) => {
                  const badge = inputBadge(input)
                  return (
                    <tr key={input.name}>
                      <td>
                        <div className="flex flex-wrap items-center gap-2">
                          <strong className="mono text-[12.5px] font-semibold text-ink">{input.name}</strong>
                          {input.required ? <span className="chip chip-neutral">requise</span> : null}
                        </div>
                        {input.description ? <p className="mt-0.5 text-[12px] text-ink-3">{input.description}</p> : null}
                      </td>
                      <td className="mono text-[12px] text-ink-2">{input.env}</td>
                      <td>
                        <StatusBadge status={input.state} label={badge.label} tone={badge.tone} />
                      </td>
                      <td className="tnum text-[12.5px] text-ink-2">
                        {input.updated_at ? `${fmtRelative(input.updated_at)} · ${input.updated_by} · v${input.version}` : '—'}
                      </td>
                      <td>
                        <div className="flex justify-end gap-2">
                          <button type="button" className="btn btn-sm" disabled={!writable} onClick={() => open(input)}>
                            {stored(input) ? 'Remplacer' : 'Saisir'}
                          </button>
                          {input.version ? (
                            <button type="button" className="btn btn-sm btn-danger" disabled={!canManage} onClick={() => setConfirmDelete(input)}>
                              Supprimer
                            </button>
                          ) : null}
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

      {orphans.length > 0 ? (
        <Surface title="Valeurs orphelines" subtitle="Entrées retirées de socle.yaml : plus jamais transmises, à supprimer" flush>
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Entrée</th>
                  <th>Dernière saisie</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {orphans.map((o) => (
                  <tr key={o.name}>
                    <td className="mono text-[12.5px]">{o.name}</td>
                    <td className="tnum text-[12.5px] text-ink-2">
                      {fmtRelative(o.updated_at)} · {o.updated_by}
                    </td>
                    <td>
                      <div className="flex justify-end">
                        <button type="button" className="btn btn-sm btn-danger" disabled={!canManage} onClick={() => setConfirmDelete(o)}>
                          Supprimer
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Surface>
      ) : null}

      <ConfirmDialog
        open={Boolean(confirmDelete)}
        title={`Supprimer la valeur de ${confirmDelete?.name} ?`}
        description={
          confirmDelete?.required
            ? 'Entrée requise : les plans de cette stack seront bloqués jusqu’à une nouvelle saisie, sauf si le serveur la fournit dans son environnement. La valeur chiffrée est effacée définitivement.'
            : 'La stack reprendra la valeur de l’environnement du serveur, s’il en fournit une. La valeur chiffrée est effacée définitivement.'
        }
        confirmLabel="Supprimer"
        tone="danger"
        busy={busy}
        onConfirm={remove}
        onCancel={() => setConfirmDelete(null)}
      />
    </div>
  )
}

// ---------------------------------------------------------------------------
// Gouvernance (whoami, verrous, spec, reload, webhook Alertmanager)
// ---------------------------------------------------------------------------

function GovernanceTab({ token }) {
  const [whoami, setWhoami] = useState(null)
  const [locks, setLocks] = useState(null)
  const [spec, setSpec] = useState(null)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const [webhookForm, setWebhookForm] = useState({
    alertname: 'SocleWebhookTest',
    severity: 'warning',
    environment: '',
    service: '',
    summary: 'Test de webhook Alertmanager depuis la console',
  })

  const load = useCallback(() => {
    Promise.allSettled([
      api('/v1/socle/whoami', { token }),
      api('/v1/socle/locks', { token }),
      api('/v1/socle/spec', { token }),
    ]).then(([w, l, s]) => {
      const errs = []
      if (w.status === 'fulfilled') setWhoami(w.value)
      else errs.push(`whoami : ${w.reason?.message || w.reason}`)
      if (l.status === 'fulfilled') setLocks(asArray(l.value))
      else errs.push(`verrous : ${l.reason?.message || l.reason}`)
      if (s.status === 'fulfilled') setSpec(s.value)
      else errs.push(`spec : ${s.reason?.message || s.reason}`)
      setError(errs.join(' · '))
    })
  }, [token])

  useEffect(() => {
    queueMicrotask(load)
  }, [load])

  async function reloadSpec() {
    setBusy(true)
    setError('')
    setMessage('')
    try {
      const res = await api('/v1/socle/spec/reload', { method: 'POST', body: {}, token })
      setMessage(`Spécification rechargée (hash ${res?.hash || 'ok'}).`)
      load()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function sendAlertWebhook(e) {
    e.preventDefault()
    setBusy(true)
    setError('')
    setMessage('')
    try {
      const res = await api('/v1/socle/webhooks/alertmanager', {
        method: 'POST',
        body: {
          status: 'firing',
          alerts: [
            {
              status: 'firing',
              labels: {
                alertname: webhookForm.alertname,
                severity: webhookForm.severity,
                environment: webhookForm.environment,
                service: webhookForm.service,
              },
              annotations: { summary: webhookForm.summary },
            },
          ],
        },
        token,
      })
      const count = asArray(res?.incidents).length
      setMessage(`Webhook traité — ${count} incident(s) créé(s)/mis à jour.`)
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid gap-5">
      <ErrorBanner error={error} onRetry={load} />
      <SuccessBanner message={message} onDismiss={() => setMessage('')} />

      <div className="grid gap-5 lg:grid-cols-2">
        <Surface title="Identité Socle (/whoami)" subtitle="Principal courant, rôles et équipes">
          {!whoami ? (
            <Spinner label="Chargement…" />
          ) : (
            <dl className="grid grid-cols-1 gap-px overflow-hidden rounded-xl border border-hairline bg-hairline sm:grid-cols-2">
              <div className="bg-surface p-3.5">
                <dt className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Sujet</dt>
                <dd className="mono mt-1 text-[13px] font-semibold text-ink">{whoami.subject || whoami.username || '—'}</dd>
              </div>
              <div className="bg-surface p-3.5">
                <dt className="text-[11px] font-medium uppercase tracking-wider text-ink-3">OIDC</dt>
                <dd className="mt-1"><StatusBadge status={whoami.oidc ? 'ok' : 'neutral'} label={whoami.oidc ? 'Activé' : 'Désactivé'} /></dd>
              </div>
              <div className="bg-surface p-3.5">
                <dt className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Équipes</dt>
                <dd className="mt-1 flex flex-wrap gap-1">{asArray(whoami.teams).map((t) => <span key={t} className="tag">{t}</span>)}{asArray(whoami.teams).length === 0 ? '—' : null}</dd>
              </div>
              <div className="bg-surface p-3.5">
                <dt className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Rôles</dt>
                <dd className="mt-1 flex flex-wrap gap-1">{asArray(whoami.roles).map((r) => <span key={r} className="tag">{r}</span>)}{asArray(whoami.roles).length === 0 ? '—' : null}</dd>
              </div>
            </dl>
          )}
        </Surface>

        <Surface title="Verrous actifs (/locks)" subtitle="Opérations détenant un verrou exclusif" flush>
          {!locks ? <Spinner label="Chargement…" /> : null}
          {Array.isArray(locks) && locks.length === 0 ? <EmptyState title="Aucun verrou actif" /> : null}
          {Array.isArray(locks) && locks.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Ressource</th>
                    <th>Opération</th>
                    <th>Acquis</th>
                    <th>Expire</th>
                  </tr>
                </thead>
                <tbody>
                  {locks.map((l) => (
                    <tr key={l.scope}>
                      <td className="mono text-[12.5px] text-ink">{l.scope}</td>
                      <td className="mono text-[12px] text-ink-2">{l.operation_id || l.holder}</td>
                      <td className="tnum text-[12px] text-ink-2">{fmtRelative(l.acquired_at)}</td>
                      <td className="tnum text-[12px] text-ink-2">{fmtRelative(l.expires_at_ms)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </Surface>
      </div>

      <Surface
        title="Spécification Socle (/spec)"
        subtitle={spec?.hash ? `Hash : ${spec.hash}` : 'Configuration déclarative chargée'}
        actions={
          <button type="button" className="btn btn-sm btn-primary" disabled={busy} onClick={reloadSpec}>
            {busy ? 'Rechargement…' : 'Recharger socle.yaml'}
          </button>
        }
      >
        {!spec ? (
          <Spinner label="Chargement…" />
        ) : (
          <div className="log-terminal">
            <pre className="log-pre max-h-[280px] whitespace-pre-wrap">{JSON.stringify(spec, null, 2)}</pre>
          </div>
        )}
      </Surface>

      <Surface title="Webhook Alertmanager (/webhooks/alertmanager)" subtitle="Envoie une vraie alerte de test : elle ouvre un incident, à résoudre ensuite">
        <form className="grid gap-4" onSubmit={sendAlertWebhook}>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Field label="Alertname">
              <input value={webhookForm.alertname} onChange={(e) => setWebhookForm({ ...webhookForm, alertname: e.target.value })} required />
            </Field>
            <Field label="Sévérité">
              <select value={webhookForm.severity} onChange={(e) => setWebhookForm({ ...webhookForm, severity: e.target.value })}>
                {ALERT_SEVERITIES.map((s) => <option key={s.id} value={s.id}>{s.label}</option>)}
              </select>
            </Field>
            <Field label="Environnement">
              <select value={webhookForm.environment} onChange={(e) => setWebhookForm({ ...webhookForm, environment: e.target.value })} required>
                <option value="">Sélectionner…</option>
                {Object.keys(spec?.environments || {}).map((name) => <option key={name} value={name}>{name}</option>)}
              </select>
            </Field>
            <Field label="Service">
              <input value={webhookForm.service} onChange={(e) => setWebhookForm({ ...webhookForm, service: e.target.value })} required />
            </Field>
          </div>
          <Field label="Résumé">
            <input value={webhookForm.summary} onChange={(e) => setWebhookForm({ ...webhookForm, summary: e.target.value })} />
          </Field>
          <div className="flex justify-end">
            <button type="submit" className="btn btn-primary" disabled={busy}>
              Envoyer l’alerte test
            </button>
          </div>
        </form>
      </Surface>
    </div>
  )
}

// ---------------------------------------------------------------------------

export default function SocleOps({ token, environments }) {
  const [tab, setTab] = useState('releases')

  return (
    <div className="grid animate-fade-up gap-5">
      <div>
        <h1 className="text-[20px] font-semibold tracking-tight text-ink">Socle — Pilotage avancé</h1>
        <p className="mt-0.5 text-[13px] text-ink-2">Releases, incidents, sauvegardes, maintenance, conformité, jetons, variables des stacks et gouvernance</p>
      </div>
      <div className="segmented max-sm:w-full max-sm:justify-between" role="tablist" aria-label="Sections Socle">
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
      {tab === 'releases' ? <ReleasesTab token={token} environments={environments} /> : null}
      {tab === 'incidents' ? <IncidentsTab token={token} environments={environments} /> : null}
      {tab === 'backups' ? <BackupsTab token={token} /> : null}
      {tab === 'maintenance' ? <MaintenanceTab token={token} environments={environments} /> : null}
      {tab === 'compliance' ? <ComplianceTab token={token} /> : null}
      {tab === 'tokens' ? <TokensTab token={token} /> : null}
      {tab === 'inputs' ? <InputsTab token={token} /> : null}
      {tab === 'governance' ? <GovernanceTab token={token} /> : null}
    </div>
  )
}
