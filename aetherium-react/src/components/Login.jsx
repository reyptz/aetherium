import { useEffect, useState } from 'react'
import { api, saveSession } from '../api'
import Icon from './Icon'
import { ErrorBanner, Field, Spinner } from './ui'

export default function Login({ onLogin }) {
  const [config, setConfig] = useState(null)
  const [configError, setConfigError] = useState('')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let cancelled = false
    api('/auth/oidc/config')
      .then((data) => {
        if (!cancelled) setConfig(data)
      })
      .catch((err) => {
        if (!cancelled) setConfigError(err.message)
      })
    return () => {
      cancelled = true
    }
  }, [])

  async function submit(event) {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      const data = await api('/auth/login', {
        method: 'POST',
        body: { username, password },
      })
      onLogin(saveSession({ token: data.access_token, user: data.user, expires_in: data.expires_in }))
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function enterDemo() {
    setBusy(true)
    try {
      const user = await api('/auth/me', { token: 'demo-token' })
      onLogin(saveSession({ token: 'demo-token', user, expires_in: 86400, demo: true }))
    } finally {
      setBusy(false)
    }
  }

  if (!config && !configError) {
    return (
      <main className="grid min-h-dvh place-items-center bg-canvas p-6">
        <Spinner label="Initialisation du plan de contrôle…" />
      </main>
    )
  }

  return (
    <main className="relative grid min-h-dvh place-items-center overflow-hidden bg-canvas p-6">
      <div
        className="pointer-events-none absolute inset-x-0 top-0 h-[420px] opacity-70"
        style={{ background: 'radial-gradient(60% 100% at 50% 0%, var(--accent-soft), transparent 70%)' }}
        aria-hidden="true"
      />

      <section className="relative grid w-[min(430px,100%)] animate-fade-up gap-6 rounded-2xl border border-hairline bg-surface/95 p-8 shadow-elevated backdrop-blur-xl">
        <div className="flex flex-col items-start gap-3.5">
          <span
            className="grid size-10 place-items-center rounded-xl bg-gradient-to-br from-ink to-ink-2 text-[17px] font-bold tracking-tighter text-canvas shadow-md"
            aria-hidden="true"
          >
            Æ
          </span>
          <div>
            <h1 className="text-[1.5rem] font-semibold tracking-tight text-ink">Aetherium</h1>
            <p className="mt-1 text-[13.5px] text-ink-2">Plan de contrôle souverain unifié</p>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {[
              { label: 'Socle GitOps', icon: 'socleops' },
              { label: 'Coolify', icon: 'apps' },
              { label: 'Shinra eBPF', icon: 'shinra' },
              { label: 'Observabilité', icon: 'observability' },
            ].map((badge) => (
              <span key={badge.label} className="inline-flex items-center gap-1.5 rounded-md border border-hairline bg-surface-2 px-2 py-0.5 text-[10.5px] font-medium text-ink-2">
                <Icon name={badge.icon} className="text-[10px] text-accent-ink" />
                {badge.label}
              </span>
            ))}
          </div>
        </div>

        <ErrorBanner error={error} />

        {config?.oidc_enabled ? (
          <a className="btn btn-primary btn-block btn-lg no-underline" href={config.login_url}>
            <Icon name="tokens" className="text-[13px]" />
            Continuer avec SSO (OIDC)
          </a>
        ) : null}

        {config?.local_enabled ? (
          <form className="grid gap-3.5" onSubmit={submit}>
            <Field label="Identifiant">
              <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required />
            </Field>
            <Field label="Mot de passe">
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                required
              />
            </Field>
            <button className="btn btn-primary btn-block btn-lg" type="submit" disabled={busy}>
              {busy ? 'Connexion…' : 'Se connecter'}
            </button>
          </form>
        ) : null}

        {configError ? (
          <p className="text-[12.5px] text-ink-2">
            API locale indisponible ({configError}). Explorez l’interface complète via le bac à sable interactif.
          </p>
        ) : null}

        {config && !config.oidc_enabled && !config.local_enabled ? (
          <p className="text-[12.5px] text-ink-2">Aucun mode d’authentification configuré côté API.</p>
        ) : null}

        <div className="flex items-center gap-3 text-[12px] text-ink-3">
          <span className="h-px flex-1 bg-hairline" />
          ou
          <span className="h-px flex-1 bg-hairline" />
        </div>

        <button type="button" className="btn btn-block" onClick={enterDemo} disabled={busy}>
          <Icon name="rag" className="text-[12.5px] text-accent-ink" />
          Explorer en mode démo
        </button>
      </section>
    </main>
  )
}
