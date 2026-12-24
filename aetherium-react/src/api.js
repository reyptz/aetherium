export const API_BASE = import.meta.env.VITE_AETHERIUM_API_URL || '/api'
export const SESSION_KEY = 'aetherium.session'
export const THEME_KEY = 'aetherium.theme'

/** Émis quand l'API refuse le jeton de la session (expiré, révoqué, secret changé). */
export const SESSION_EXPIRED = 'aetherium:session-expired'

// L'état affiché par la console est celui du dernier appel, pas une supposition.
let reachable = true
const listeners = new Set()

function setReachable(value) {
  if (reachable === value) return
  reachable = value
  listeners.forEach((notify) => notify())
}

export function subscribeReachable(notify) {
  listeners.add(notify)
  return () => listeners.delete(notify)
}

export function isReachable() {
  return reachable
}

function errorFrom(response, text) {
  let data = null
  try {
    data = text ? JSON.parse(text) : null
  } catch {
    // Page d'erreur d'un intermédiaire (proxy, répartiteur) : rien à afficher.
  }
  const fallback = response.status >= 500 ? `L’API ne répond pas (HTTP ${response.status})` : `HTTP ${response.status}`
  const error = new Error(data?.error?.message || data?.message || fallback)
  error.status = response.status
  error.code = data?.error?.code
  error.data = data
  return error
}

async function send(path, { method, body, token }) {
  const headers = {}
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (token) headers.Authorization = `Bearer ${token}`

  let response
  let text
  try {
    response = await fetch(`${API_BASE}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    })
    text = await response.text()
  } catch {
    setReachable(false)
    throw new Error('aetherium-api est injoignable')
  }

  if (!response.ok) {
    const error = errorFrom(response, text)
    // Une erreur sans corps JSON vient d'un intermédiaire, pas de l'API.
    setReachable(response.status < 500 || error.data !== null)
    if (response.status === 401 && token) window.dispatchEvent(new CustomEvent(SESSION_EXPIRED, { detail: token }))
    throw error
  }
  setReachable(true)
  return text
}

export async function api(path, { method = 'GET', body, token } = {}) {
  const text = await send(path, { method, body, token })
  if (!text) return null
  try {
    return JSON.parse(text)
  } catch {
    return text
  }
}

/** Réponse brute : export d'audit, rapport ou postmortem en Markdown. */
export function apiText(path, { token } = {}) {
  return send(path, { method: 'GET', token })
}

export function downloadText(filename, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }))
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  URL.revokeObjectURL(url)
}

/** Intégration optionnelle absente de la configuration de l'API (pas une panne). */
export function isNotConfigured(error) {
  return error?.code === 'not_configured'
}

export function loadSession() {
  try {
    const raw = sessionStorage.getItem(SESSION_KEY)
    if (!raw) return null
    const session = JSON.parse(raw)
    if (session?.expires_at && Date.now() > session.expires_at) {
      clearSession()
      return null
    }
    return session
  } catch {
    return null
  }
}

export function saveSession({ token, user, expires_in }) {
  const session = {
    token,
    user,
    expires_at: Date.now() + Number(expires_in || 3600) * 1000,
  }
  sessionStorage.setItem(SESSION_KEY, JSON.stringify(session))
  return session
}

export function clearSession() {
  sessionStorage.removeItem(SESSION_KEY)
}

export function asArray(value) {
  if (Array.isArray(value)) return value
  if (Array.isArray(value?.data)) return value.data
  if (Array.isArray(value?.items)) return value.items
  if (Array.isArray(value?.environments)) return value.environments
  return []
}

export function fmtDate(value) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return String(value)
  return date.toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' })
}

export function fmtRelative(value) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return String(value)
  const diffSec = Math.round((Date.now() - date.getTime()) / 1000)
  const elapsed = Math.abs(diffSec)
  const prefix = diffSec < 0 ? 'dans' : 'il y a'
  if (elapsed < 60) return diffSec < 0 ? 'dans un instant' : 'à l’instant'
  const mins = Math.round(elapsed / 60)
  if (mins < 60) return `${prefix} ${mins} min`
  const hours = Math.round(mins / 60)
  if (hours < 24) return `${prefix} ${hours} h`
  return date.toLocaleDateString('fr-FR', { day: '2-digit', month: 'short' })
}

export function statusTone(status) {
  const value = String(status || '').toLowerCase()
  if (['running', 'finished', 'succeeded', 'success', 'deployed', 'ok', 'active', 'ready', 'healthy', 'completed', 'passed', 'resolved', 'conforme'].includes(value)) return 'good'
  if (['failed', 'error', 'rejected', 'cancelled', 'canceled', 'unhealthy', 'crashed', 'stopped', 'open', 'exited', 'dead'].includes(value)) return 'bad'
  if (['awaiting_approval', 'pending', 'queued', 'in_progress', 'deploying', 'building', 'starting', 'stopping', 'restarting', 'paused', 'warning', 'degraded', 'rolled_back', 'overridden', 'acknowledged', 'mitigated', 'provisioning', 'alert', 'à traiter'].includes(value)) return 'warn'
  return 'neutral'
}

export function isActiveStatus(status) {
  const value = String(status || '').toLowerCase()
  return ['awaiting_approval', 'pending', 'queued', 'running', 'in_progress', 'deploying', 'building', 'starting', 'restarting'].includes(value)
}

const STATUS_LABELS = {
  awaiting_approval: 'En attente d’approbation',
  queued: 'En file',
  running: 'En cours',
  succeeded: 'Réussie',
  failed: 'Échec',
  rolled_back: 'Retour arrière effectué',
  rejected: 'Refusée',
  cancelled: 'Annulée',
  open: 'Ouvert',
  acknowledged: 'Pris en charge',
  mitigated: 'Atténué',
  resolved: 'Résolu',
  closed: 'Clos',
  passed: 'Conforme',
  warning: 'Avertissement',
  overridden: 'Contournée (urgence)',
  active: 'Actif',
  provisioning: 'Démarrage',
}

export function statusLabel(status) {
  return STATUS_LABELS[String(status || '').toLowerCase()] || String(status || '')
}
