import { Suspense, lazy, useCallback, useEffect, useState } from 'react'
import { SESSION_EXPIRED, THEME_KEY, api, asArray, clearSession, loadSession, saveSession } from './api'
import CommandPalette from './components/CommandPalette'
import Login from './components/Login'
import Shell from './components/Shell'
import { Spinner } from './components/ui'
import Audit from './views/Audit'
import Crypto from './views/Crypto'
import Observability from './views/Observability'
import Overview from './views/Overview'
import Shinra from './views/Shinra'
import Workloads from './views/Workloads'

// Pilotage avancé : chargé à la première ouverture, hors du bundle initial.
const SocleOps = lazy(() => import('./views/SocleOps'))

const OIDC_ERRORS = {
  denied: 'Le fournisseur d’identité a refusé la connexion.',
  expired: 'La connexion a pris trop de temps ou a été ouverte dans un autre navigateur. Recommencez.',
  failed: 'La connexion auprès du fournisseur d’identité a échoué. Recommencez ou prévenez un administrateur.',
}

function readOidcCallback() {
  const hash = window.location.hash || ''
  if (!hash.includes('/auth/callback')) return null
  const query = hash.split('?')[1] || ''
  const params = new URLSearchParams(query)
  const failure = params.get('error')
  // Message fixe : le contenu de l'adresse n'est jamais affiché tel quel.
  if (failure) return { error: OIDC_ERRORS[failure] || OIDC_ERRORS.failed }
  const accessToken = params.get('access_token')
  if (!accessToken) return null
  return { accessToken, expiresIn: params.get('expires_in') }
}

function cleanHash() {
  window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}`)
}

export default function App() {
  const [session, setSession] = useState(() => loadSession())
  const [view, setView] = useState('overview')
  const [workloadsTab, setWorkloadsTab] = useState('socle')
  const [refreshKey, setRefreshKey] = useState(0)
  const [loginNotice, setLoginNotice] = useState('')
  const [refreshAttempt, setRefreshAttempt] = useState(0)
  const [booting, setBooting] = useState(true)
  const [theme, setTheme] = useState(() => localStorage.getItem(THEME_KEY) || 'dark')
  const [paletteOpen, setPaletteOpen] = useState(false)

  const [paletteData, setPaletteData] = useState({ environments: [], operations: [] })
  const [socleEnvironments, setSocleEnvironments] = useState([])
  const [initialOpId, setInitialOpId] = useState(null)
  const [openNewSocle, setOpenNewSocle] = useState(false)

  useEffect(() => {
    document.documentElement.dataset.theme = theme
    localStorage.setItem(THEME_KEY, theme)
  }, [theme])

  useEffect(() => {
    function onKeyDown(event) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setPaletteOpen((prev) => !prev)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  useEffect(() => {
    let cancelled = false

    async function boot() {
      await Promise.resolve()
      const callback = readOidcCallback()
      if (callback) {
        cleanHash()
        if (callback.error) {
          if (!cancelled) {
            setLoginNotice(callback.error)
            setBooting(false)
          }
          return
        }
        try {
          const user = await api('/auth/me', { token: callback.accessToken })
          if (!cancelled) {
            setSession(saveSession({ token: callback.accessToken, user, expires_in: callback.expiresIn }))
            setView('overview')
          }
        } catch (err) {
          clearSession()
          if (!cancelled) {
            setLoginNotice(err.message)
            setSession(null)
          }
        } finally {
          if (!cancelled) setBooting(false)
        }
        return
      }

      const current = loadSession()
      if (current?.token) {
        try {
          const user = await api('/auth/me', { token: current.token })
          if (!cancelled) setSession({ ...current, user })
        } catch (err) {
          // API arrêtée ou en redémarrage : la session reste valable.
          if (err.status === 401 || err.status === 403) {
            clearSession()
            if (!cancelled) setSession(null)
          }
        }
      }
      if (!cancelled) setBooting(false)
    }

    boot()
    return () => {
      cancelled = true
    }
  }, [])

  useEffect(() => {
    function onExpired(event) {
      // Réponse tardive à un jeton déjà remplacé : la session a changé depuis.
      if (event.detail !== loadSession()?.token && loadSession()) return
      clearSession()
      setSession(null)
      setPaletteOpen(false)
      setLoginNotice('Votre session a expiré. Reconnectez-vous.')
    }
    window.addEventListener(SESSION_EXPIRED, onExpired)
    return () => window.removeEventListener(SESSION_EXPIRED, onExpired)
  }, [])

  // Rafraîchissement automatique du jeton JWT (POST /api/auth/refresh) avant expiration.
  useEffect(() => {
    if (!session?.token || !session.expires_at) return
    const msLeft = session.expires_at - Date.now()
    const delay = Math.max(30_000, msLeft - 5 * 60_000)
    if (delay > 24 * 60 * 60 * 1000) return
    const timer = setTimeout(() => {
      api('/auth/refresh', { method: 'POST', body: {}, token: session.token })
        .then((data) => {
          if (data?.access_token) {
            setSession(
              saveSession({
                token: data.access_token,
                user: data.user || session.user,
                expires_in: data.expires_in,
              }),
            )
          }
        })
        // Nouvel essai tant que le jeton est valable ; ensuite l'API le refuse
        // et la session se ferme avec un message.
        .catch((err) => {
          if (err.status !== 401 && Date.now() < session.expires_at) setRefreshAttempt((n) => n + 1)
        })
    }, delay)
    return () => clearTimeout(timer)
  }, [session?.token, session?.expires_at, session?.user, refreshAttempt])

  useEffect(() => {
    if (!session?.token) return
    let cancelled = false
    api('/v1/socle/environments', { token: session.token })
      .then((data) => {
        if (!cancelled) setSocleEnvironments(asArray(data))
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [session?.token])

  useEffect(() => {
    if (!session?.token || !paletteOpen) return
    let cancelled = false
    Promise.allSettled([
      api('/v1/socle/environments', { token: session.token }),
      api('/v1/socle/operations?limit=20', { token: session.token }),
    ]).then(([e, o]) => {
      if (cancelled) return
      setPaletteData({
        environments: e.status === 'fulfilled' ? asArray(e.value) : [],
        operations: o.status === 'fulfilled' ? asArray(o.value) : [],
      })
      if (e.status === 'fulfilled') setSocleEnvironments(asArray(e.value))
    })
    return () => {
      cancelled = true
    }
  }, [session?.token, paletteOpen])

  const navigate = useCallback((nextView, nextSubTab) => {
    setView(nextView)
    if (nextSubTab) setWorkloadsTab(nextSubTab)
  }, [])

  const clearInitials = useCallback(() => {
    setInitialOpId(null)
    setOpenNewSocle(false)
  }, [])

  function handleLogin(nextSession) {
    setLoginNotice('')
    setSession(nextSession)
    setView('overview')
    setRefreshKey((value) => value + 1)
  }

  function handleLogout() {
    clearSession()
    setSession(null)
    setView('overview')
    setPaletteOpen(false)
  }

  if (booting) {
    return (
      <main className="grid min-h-dvh place-items-center bg-canvas p-6">
        <Spinner label="Initialisation d’Aetherium…" />
      </main>
    )
  }

  if (!session?.token) {
    return <Login onLogin={handleLogin} notice={loginNotice} />
  }

  const token = session.token

  return (
    <Shell
      user={session.user}
      view={view}
      theme={theme}
      onNavigate={(v) => navigate(v)}
      onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
      onOpenPalette={() => setPaletteOpen(true)}
      onLogout={handleLogout}
      onRefresh={() => setRefreshKey((value) => value + 1)}
    >
      <div key={`${view}-${refreshKey}`}>
        {view === 'overview' ? (
          <Overview
            token={token}
            onNavigate={navigate}
            onNewSocleOp={() => {
              setOpenNewSocle(true)
              navigate('workloads', 'socle')
            }}
            onInspectOp={(opId) => {
              setInitialOpId(opId)
              navigate('workloads', 'queue')
            }}
          />
        ) : null}
        {view === 'workloads' ? (
          <Workloads
            token={token}
            subTab={workloadsTab}
            onSubTabChange={setWorkloadsTab}
            initialOpId={initialOpId}
            openNewSocle={openNewSocle}
            onClearInitials={clearInitials}
          />
        ) : null}
        {view === 'socleops' ? (
          <Suspense fallback={<Spinner label="Chargement du pilotage Socle…" />}>
            <SocleOps token={token} environments={socleEnvironments} />
          </Suspense>
        ) : null}
        {view === 'shinra' ? <Shinra token={token} /> : null}
        {view === 'observability' ? <Observability token={token} /> : null}
        {view === 'crypto' ? <Crypto /> : null}
        {view === 'audit' ? <Audit token={token} /> : null}
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onNavigate={navigate}
        onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
        onRefresh={() => setRefreshKey((v) => v + 1)}
        theme={theme}
        environments={paletteData.environments}
        operations={paletteData.operations}
        onNewSocleOp={() => setOpenNewSocle(true)}
        onSelectOp={(opId) => setInitialOpId(opId)}
      />
    </Shell>
  )
}
