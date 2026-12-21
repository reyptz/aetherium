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

export function CoolifyProjects({ token, query = '' }) {
  const [projects, setProjects] = useState(null)
  const [detail, setDetail] = useState(null)
  const [form, setForm] = useState(null)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState(null)

  const load = useCallback((showLoading = false) => {
    if (showLoading) setLoading(true)
    api('/v1/coolify/projects', { token })
      .then((data) => {
        setProjects(asArray(data))
        setError('')
      })
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false))
  }, [token])

  useEffect(() => {
    queueMicrotask(() => load())
  }, [load])

  async function inspect(project) {
    setError('')
    try {
      const data = await api(`/v1/coolify/projects/${project.uuid}`, { token })
      setDetail(data)
    } catch (err) {
      setError(err.message)
    }
  }

  async function submit(e) {
    e.preventDefault()
    setBusy(true)
    setError('')
    setMessage('')
    try {
      if (form.uuid) {
        await api(`/v1/coolify/projects/${form.uuid}`, {
          method: 'PATCH',
          body: { name: form.name, description: form.description || null },
          token,
        })
        setMessage(`Projet « ${form.name} » mis à jour.`)
      } else {
        await api('/v1/coolify/projects', {
          method: 'POST',
          body: { name: form.name, description: form.description || null },
          token,
        })
        setMessage(`Projet « ${form.name} » créé.`)
      }
      setForm(null)
      setDetail(null)
      load()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return
    setBusy(true)
    setError('')
    setMessage('')
    try {
      await api(`/v1/coolify/projects/${deleteTarget.uuid}`, { method: 'DELETE', token })
      setMessage(`Projet « ${deleteTarget.name} » supprimé.`)
      setDeleteTarget(null)
      if (detail?.uuid === deleteTarget.uuid) setDetail(null)
      load()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const needle = query.trim().toLowerCase()
  const filtered = (projects || []).filter((p) =>
    !needle || [p.name, p.uuid, p.description].filter(Boolean).some((v) => String(v).toLowerCase().includes(needle)),
  )

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-[13px] text-ink-2">Projets et environnements Coolify (backend Rust natif)</p>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => setForm({ name: '', description: '' })}
        >
          Nouveau projet
        </button>
      </div>

      <ErrorBanner error={error} onRetry={() => load(true)} />
      <SuccessBanner message={message} onDismiss={() => setMessage('')} />

      {form ? (
        <Surface title={form.uuid ? 'Modifier le projet' : 'Créer un projet'}>
          <form className="grid gap-4" onSubmit={submit}>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Nom">
                <input
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                  required
                />
              </Field>
              <Field label="Description (optionnel)">
                <input
                  value={form.description}
                  onChange={(e) => setForm({ ...form, description: e.target.value })}
                />
              </Field>
            </div>
            <div className="flex justify-end gap-2">
              <button type="button" className="btn btn-ghost" onClick={() => setForm(null)}>
                Annuler
              </button>
              <button type="submit" className="btn btn-primary" disabled={busy}>
                {busy ? 'Enregistrement…' : form.uuid ? 'Mettre à jour' : 'Créer'}
              </button>
            </div>
          </form>
        </Surface>
      ) : null}

      <Surface title="Projets Coolify" subtitle={`${filtered.length} projet(s)`} flush>
        {loading ? <Spinner label="Chargement des projets…" /> : null}
        {!loading && filtered.length === 0 ? (
          <EmptyState title="Aucun projet" hint="Créez un projet ou vérifiez la configuration Coolify." />
        ) : null}
        {!loading && filtered.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Nom</th>
                  <th>UUID</th>
                  <th>Description</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {filtered.map((project) => (
                  <tr key={project.uuid} className="is-clickable" onClick={() => inspect(project)}>
                    <td><strong className="font-semibold text-ink">{project.name}</strong></td>
                    <td className="mono text-[12px] text-ink-3">{project.uuid}</td>
                    <td className="text-[13px] text-ink-2">{project.description || '—'}</td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <div className="flex justify-end gap-2">
                        <button type="button" className="btn btn-sm btn-ghost" onClick={() => inspect(project)}>
                          Détails
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() =>
                            setForm({
                              uuid: project.uuid,
                              name: project.name,
                              description: project.description || '',
                            })
                          }
                        >
                          Éditer
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          onClick={() => setDeleteTarget(project)}
                        >
                          Supprimer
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
        <Surface
          title={`Projet : ${detail.name}`}
          subtitle={detail.uuid}
          actions={
            <button type="button" className="btn btn-sm btn-ghost" onClick={() => setDetail(null)}>
              Fermer
            </button>
          }
        >
          <p className="mb-3 text-[13px] text-ink-2">{detail.description || 'Aucune description.'}</p>
          <div className="text-[11px] font-medium uppercase tracking-wider text-ink-3">Environnements</div>
          <div className="mt-2 flex flex-wrap gap-2">
            {asArray(detail.environments).length === 0 ? (
              <span className="text-[13px] text-ink-3">Aucun environnement.</span>
            ) : (
              asArray(detail.environments).map((env) => (
                <span key={env.uuid || env.name} className="tag">
                  {env.name}
                  {env.uuid ? <span className="mono ml-1 text-ink-3">{env.uuid.slice(0, 8)}</span> : null}
                </span>
              ))
            )}
          </div>
        </Surface>
      ) : null}

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title={`Supprimer le projet « ${deleteTarget?.name} » ?`}
        description="Cette action supprime le projet, ses environnements et ses variables partagées."
        confirmLabel="Supprimer"
        tone="danger"
        busy={busy}
        onConfirm={confirmDelete}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  )
}

export function CoolifyServers({ token, query = '' }) {
  const [servers, setServers] = useState(null)
  const [detail, setDetail] = useState(null)
  const [form, setForm] = useState(null)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState(null)

  const load = useCallback((showLoading = false) => {
    if (showLoading) setLoading(true)
    api('/v1/coolify/servers', { token })
      .then((data) => {
        setServers(asArray(data))
        setError('')
      })
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false))
  }, [token])

  useEffect(() => {
    queueMicrotask(() => load())
  }, [load])

  async function inspect(server) {
    setError('')
    try {
      const data = await api(`/v1/coolify/servers/${server.uuid}`, { token })
      setDetail(data)
    } catch (err) {
      setError(err.message)
    }
  }

  async function submit(e) {
    e.preventDefault()
    setBusy(true)
    setError('')
    setMessage('')
    try {
      if (form.uuid) {
        const body = {
          name: form.name || undefined,
          description: form.description || null,
          ip: form.ip,
          port: Number(form.port || 22),
          user: form.user || 'root',
          server_role: form.server_role || 'both',
        }
        if (form.private_key_uuid?.trim()) body.private_key_uuid = form.private_key_uuid.trim()
        await api(`/v1/coolify/servers/${form.uuid}`, { method: 'PATCH', body, token })
        setMessage(`Serveur « ${form.name || form.ip} » mis à jour.`)
      } else {
        await api('/v1/coolify/servers', {
          method: 'POST',
          body: {
            name: form.name || undefined,
            description: form.description || null,
            ip: form.ip,
            port: Number(form.port || 22),
            user: form.user || 'root',
            private_key_uuid: form.private_key_uuid,
            server_role: form.server_role || 'both',
            proxy_type: form.proxy_type || 'TRAEFIK',
          },
          token,
        })
        setMessage(`Serveur « ${form.name || form.ip} » ajouté.`)
      }
      setForm(null)
      setDetail(null)
      load()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return
    setBusy(true)
    setError('')
    setMessage('')
    try {
      await api(`/v1/coolify/servers/${deleteTarget.uuid}`, { method: 'DELETE', token })
      setMessage(`Serveur « ${deleteTarget.name} » supprimé.`)
      setDeleteTarget(null)
      if (detail?.uuid === deleteTarget.uuid) setDetail(null)
      load()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const needle = query.trim().toLowerCase()
  const filtered = (servers || []).filter((s) =>
    !needle || [s.name, s.uuid, s.ip, s.user, s.description].filter(Boolean).some((v) => String(v).toLowerCase().includes(needle)),
  )

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-[13px] text-ink-2">Inventaire des serveurs SSH et rôles de build/déploiement</p>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() =>
            setForm({
              name: '',
              description: '',
              ip: '',
              port: '22',
              user: 'root',
              private_key_uuid: '',
              server_role: 'both',
              proxy_type: 'TRAEFIK',
            })
          }
        >
          Ajouter un serveur
        </button>
      </div>

      <ErrorBanner error={error} onRetry={() => load(true)} />
      <SuccessBanner message={message} onDismiss={() => setMessage('')} />

      {form ? (
        <Surface title={form.uuid ? 'Modifier le serveur' : 'Nouveau serveur'}>
          <form className="grid gap-4" onSubmit={submit}>
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <Field label="Nom">
                <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="eu-west-node-02" />
              </Field>
              <Field label="Adresse IP / Hôte">
                <input className="mono" value={form.ip} onChange={(e) => setForm({ ...form, ip: e.target.value })} required />
              </Field>
              <Field label="Port SSH">
                <input className="mono" type="number" value={form.port} onChange={(e) => setForm({ ...form, port: e.target.value })} />
              </Field>
              <Field label="Utilisateur SSH">
                <input className="mono" value={form.user} onChange={(e) => setForm({ ...form, user: e.target.value })} />
              </Field>
              <Field label={form.uuid ? 'UUID clé privée (optionnel)' : 'UUID clé privée'}>
                <input
                  className="mono"
                  value={form.private_key_uuid}
                  onChange={(e) => setForm({ ...form, private_key_uuid: e.target.value })}
                  required={!form.uuid}
                />
              </Field>
              <Field label="Rôle">
                <select value={form.server_role} onChange={(e) => setForm({ ...form, server_role: e.target.value })}>
                  <option value="both">both (build + deploy)</option>
                  <option value="deployment">deployment</option>
                  <option value="build">build</option>
                </select>
              </Field>
              {!form.uuid ? (
                <Field label="Proxy">
                  <select value={form.proxy_type} onChange={(e) => setForm({ ...form, proxy_type: e.target.value })}>
                    <option value="TRAEFIK">TRAEFIK</option>
                    <option value="CADDY">CADDY</option>
                    <option value="NGINX">NGINX</option>
                    <option value="NONE">NONE</option>
                  </select>
                </Field>
              ) : null}
              <Field label="Description">
                <input value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
              </Field>
            </div>
            <div className="flex justify-end gap-2">
              <button type="button" className="btn btn-ghost" onClick={() => setForm(null)}>
                Annuler
              </button>
              <button type="submit" className="btn btn-primary" disabled={busy}>
                {busy ? 'Enregistrement…' : form.uuid ? 'Mettre à jour' : 'Ajouter'}
              </button>
            </div>
          </form>
        </Surface>
      ) : null}

      <Surface title="Serveurs Coolify" subtitle={`${filtered.length} serveur(s)`} flush>
        {loading ? <Spinner label="Chargement des serveurs…" /> : null}
        {!loading && filtered.length === 0 ? <EmptyState title="Aucun serveur" /> : null}
        {!loading && filtered.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Serveur</th>
                  <th>Adresse SSH</th>
                  <th>UUID</th>
                  <th>Description</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {filtered.map((server) => (
                  <tr key={server.uuid} className="is-clickable" onClick={() => inspect(server)}>
                    <td><strong className="font-semibold text-ink">{server.name}</strong></td>
                    <td className="mono text-[12.5px] text-ink-2">{server.user}@{server.ip}:{server.port}</td>
                    <td className="mono text-[12px] text-ink-3">{server.uuid}</td>
                    <td className="text-[13px] text-ink-2">{server.description || '—'}</td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <div className="flex justify-end gap-2">
                        <button type="button" className="btn btn-sm btn-ghost" onClick={() => inspect(server)}>
                          Détails
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() =>
                            setForm({
                              uuid: server.uuid,
                              name: server.name,
                              description: server.description || '',
                              ip: server.ip,
                              port: String(server.port || 22),
                              user: server.user || 'root',
                              private_key_uuid: '',
                              server_role: 'both',
                            })
                          }
                        >
                          Éditer
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          onClick={() => setDeleteTarget(server)}
                        >
                          Supprimer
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
        <Surface
          title={`Serveur : ${detail.name}`}
          subtitle={`${detail.user}@${detail.ip}:${detail.port}`}
          actions={
            <button type="button" className="btn btn-sm btn-ghost" onClick={() => setDetail(null)}>
              Fermer
            </button>
          }
        >
          <div className="flex flex-wrap items-center gap-3">
            <StatusBadge
              status={detail.settings?.is_reachable ? 'ok' : 'error'}
              label={detail.settings?.is_reachable ? 'Joignable' : 'Injoignable'}
            />
            <StatusBadge
              status={detail.settings?.is_usable ? 'ok' : 'warning'}
              label={detail.settings?.is_usable ? 'Utilisable' : 'Non utilisable'}
            />
            <span className="mono text-[12px] text-ink-3">{detail.uuid}</span>
          </div>
          {detail.description ? <p className="mt-3 text-[13px] text-ink-2">{detail.description}</p> : null}
        </Surface>
      ) : null}

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title={`Supprimer le serveur « ${deleteTarget?.name} » ?`}
        description="Le serveur sera marqué comme supprimé (soft-delete) dans Coolify."
        confirmLabel="Supprimer"
        tone="danger"
        busy={busy}
        onConfirm={confirmDelete}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  )
}
