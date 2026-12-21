export const API_BASE = import.meta.env.VITE_AETHERIUM_API_URL || '/api'
export const SESSION_KEY = 'aetherium.session'
export const THEME_KEY = 'aetherium.theme'

export async function api(path, { method = 'GET', body, token } = {}) {
  const headers = {}
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (token) headers.Authorization = `Bearer ${token}`

  const response = await fetch(`${API_BASE}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const text = await response.text()
  let data = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = text
    }
  }

  if (!response.ok) {
    const message =
      data?.error?.message ||
      data?.message ||
      (typeof data === 'string' ? data : null) ||
      response.statusText ||
      `HTTP ${response.status}`
    const error = new Error(message)
    error.status = response.status
    error.code = data?.error?.code
    error.data = data
    throw error
  }
  return data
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
  if (diffSec < 60) return 'à l’instant'
  const mins = Math.round(diffSec / 60)
  if (mins < 60) return `il y a ${mins} min`
  const hours = Math.round(mins / 60)
  if (hours < 24) return `il y a ${hours} h`
  return date.toLocaleDateString('fr-FR', { day: '2-digit', month: 'short' })
}

export function statusTone(status) {
  const value = String(status || '').toLowerCase()
  if (['running', 'finished', 'succeeded', 'success', 'deployed', 'ok', 'active', 'ready', 'healthy', 'completed'].includes(value)) return 'good'
  if (['failed', 'error', 'rejected', 'cancelled', 'canceled', 'unhealthy', 'crashed', 'stopped'].includes(value)) return 'bad'
  if (['awaiting_approval', 'pending', 'queued', 'in_progress', 'deploying', 'building', 'starting', 'stopping', 'restarting', 'paused', 'warning', 'degraded'].includes(value)) return 'warn'
  return 'neutral'
}

export function isActiveStatus(status) {
  const value = String(status || '').toLowerCase()
  return ['awaiting_approval', 'pending', 'queued', 'in_progress', 'deploying', 'building', 'starting', 'restarting'].includes(value)
}
