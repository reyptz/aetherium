import { useEffect, useRef, useState } from 'react'
import { isActiveStatus, statusLabel, statusTone } from '../api'
import Icon from './Icon'

const TONE_CLASS = {
  good: 'chip-good',
  warn: 'chip-warn',
  bad: 'chip-bad',
  neutral: 'chip-neutral',
}

function badgeText(value) {
  if (value === null || value === undefined || value === '') return ''
  if (typeof value === 'object') {
    return String(value.id ?? value.name ?? value.state ?? value.status ?? value.label ?? JSON.stringify(value))
  }
  return String(value)
}

export function StatusBadge({ status, label, tone: forcedTone }) {
  const statusText = badgeText(status)
  const labelText = badgeText(label)
  const tone = forcedTone || statusTone(statusText)
  const pulse = isActiveStatus(statusText)
  return (
    <span className={`chip ${TONE_CLASS[tone] || TONE_CLASS.neutral}`}>
      <span className={`status-dot ${pulse ? 'animate-pulse-ring' : ''}`} aria-hidden="true" />
      <span>{labelText || statusLabel(statusText) || 'inconnu'}</span>
    </span>
  )
}

export function ErrorBanner({ error, onRetry }) {
  if (!error) return null
  return (
    <div
      className="flex items-center justify-between gap-3 rounded-xl border border-bad/25 bg-bad-soft px-4 py-3 text-[13px] text-bad-ink"
      role="alert"
    >
      <div className="flex items-center gap-2.5">
        <Icon name="error" className="text-[14px] shrink-0" />
        <span>
          <strong className="font-semibold">Erreur</strong> — {error}
        </span>
      </div>
      {onRetry ? (
        <button type="button" className="btn btn-sm btn-ghost" onClick={onRetry}>
          <Icon name="refresh" className="text-[11px]" />
          Réessayer
        </button>
      ) : null}
    </div>
  )
}

export function NoticeBanner({ children }) {
  if (!children) return null
  return (
    <div
      className="flex items-center gap-2.5 rounded-xl border border-hairline bg-surface-2 px-4 py-3 text-[13px] text-ink-2"
      role="status"
    >
      <Icon name="platform" className="text-[14px] shrink-0" />
      <span>{children}</span>
    </div>
  )
}

export function SuccessBanner({ message, onDismiss }) {
  if (!message) return null
  return (
    <div
      className="flex items-center justify-between gap-3 rounded-xl border border-good/25 bg-good-soft px-4 py-3 text-[13px] text-good-ink"
      role="status"
    >
      <div className="flex items-center gap-2.5">
        <Icon name="success" className="text-[14px] shrink-0" />
        <span>{message}</span>
      </div>
      {onDismiss ? (
        <button type="button" className="btn btn-sm btn-ghost" onClick={onDismiss}>
          Fermer
        </button>
      ) : null}
    </div>
  )
}

export function EmptyState({ title = 'Aucune donnée', hint, action }) {
  return (
    <div className="grid place-items-center gap-1.5 px-6 py-11 text-center text-ink-2">
      <h3 className="text-[14px] font-semibold text-ink">{title}</h3>
      {hint ? <p className="max-w-[380px] text-[13px]">{hint}</p> : null}
      {action ? <div className="mt-2.5">{action}</div> : null}
    </div>
  )
}

export function Spinner({ label = 'Chargement…' }) {
  return (
    <div className="inline-flex items-center gap-2.5 py-4 text-[13.5px] text-ink-2" role="status" aria-live="polite">
      <span className="size-4 animate-spin rounded-full border-2 border-strong border-t-ink" aria-hidden="true" />
      <span>{label}</span>
    </div>
  )
}

export function Surface({ title, subtitle, actions, flush = false, children, className = '' }) {
  return (
    <section className={`card ${className}`.trim()}>
      {(title || actions) && (
        <header className="card-head">
          <div>
            {title ? <h2 className="text-[15px] font-semibold tracking-tight text-ink">{title}</h2> : null}
            {subtitle ? <p className="mt-0.5 text-[13px] text-ink-2">{subtitle}</p> : null}
          </div>
          {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
        </header>
      )}
      <div className={flush ? '' : 'card-body'}>{children}</div>
    </section>
  )
}

export function Field({ label, children, hint }) {
  return (
    <label className="field">
      <span className="field-label">{label}</span>
      {children}
      {hint ? <small className="text-[12px] text-ink-3">{hint}</small> : null}
    </label>
  )
}

export function SearchInput({ value, onChange, placeholder = 'Rechercher…', label = 'Rechercher' }) {
  return (
    <div className="relative inline-flex w-full items-center sm:w-[280px]">
      <Icon
        name="search"
        className="pointer-events-none absolute left-3 text-[12.5px] text-ink-3"
      />
      <input
        className="control h-9 pl-9"
        type="search"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={label}
      />
    </div>
  )
}

/** Monté à chaque ouverture : un motif saisi puis abandonné ne resurgit pas. */
export function ConfirmDialog({ open, ...props }) {
  return open ? <ConfirmPanel {...props} /> : null
}

function ConfirmPanel({
  title,
  description,
  confirmLabel = 'Confirmer',
  tone = 'primary',
  withReason = false,
  reasonLabel = 'Motif',
  reasonPlaceholder = 'Précisez le motif…',
  reasonRequired = false,
  busy = false,
  onConfirm,
  onCancel,
}) {
  const [reason, setReason] = useState('')
  const panelRef = useRef(null)
  // Lu au premier rendu, avant que `autoFocus` ne déplace le focus.
  const previousFocus = useRef(typeof document === 'undefined' ? null : document.activeElement)

  useEffect(() => {
    function onKey(e) {
      if (e.key === 'Escape') {
        // Seule la confirmation se ferme, pas le panneau placé dessous.
        e.stopImmediatePropagation()
        if (!busy) onCancel?.()
      }
      if (e.key === 'Tab' && panelRef.current) {
        const nodes = panelRef.current.querySelectorAll(
          'button:not(:disabled), [href], input, select, textarea, [tabindex]:not([tabindex="-1"])',
        )
        if (nodes.length === 0) return
        const first = nodes[0]
        const last = nodes[nodes.length - 1]
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault()
          last.focus()
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault()
          first.focus()
        }
      }
    }
    window.addEventListener('keydown', onKey, true)
    return () => window.removeEventListener('keydown', onKey, true)
  }, [busy, onCancel])

  useEffect(() => {
    const previous = previousFocus.current
    return () => {
      if (previous instanceof HTMLElement) previous.focus()
    }
  }, [])

  function submit(e) {
    e.preventDefault()
    if (withReason && reasonRequired && !reason.trim()) return
    onConfirm?.(reason.trim())
  }

  return (
    <div
      className="fixed inset-0 z-[60] grid animate-fade-in place-items-center bg-black/60 p-5 backdrop-blur-sm"
      onClick={(e) => e.target === e.currentTarget && !busy && onCancel?.()}
    >
      <form
        ref={panelRef}
        className="flex w-[min(520px,100%)] animate-scale-in flex-col overflow-hidden rounded-2xl border border-hairline bg-surface shadow-elevated"
        role="dialog"
        aria-modal="true"
        aria-label={title}
        onSubmit={submit}
      >
        <header className="border-b border-hairline px-6 pt-5 pb-4">
          <h2 className="text-[16px] font-semibold tracking-tight text-ink">{title}</h2>
          {description ? <p className="mt-1 text-[13px] text-ink-2">{description}</p> : null}
        </header>
        {withReason ? (
          <div className="px-6 py-5">
            <Field label={reasonLabel}>
              <textarea
                rows={3}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder={reasonPlaceholder}
                required={reasonRequired}
                autoFocus
              />
            </Field>
          </div>
        ) : null}
        <footer className="flex items-center justify-end gap-2.5 border-t border-hairline bg-surface-2 px-6 py-3.5">
          <button
            type="button"
            className="btn btn-ghost"
            disabled={busy}
            autoFocus={!withReason}
            onClick={() => onCancel?.()}
          >
            Annuler
          </button>
          <button type="submit" className={`btn ${tone === 'danger' ? 'btn-danger' : 'btn-primary'}`} disabled={busy}>
            {busy ? 'En cours…' : confirmLabel}
          </button>
        </footer>
      </form>
    </div>
  )
}
