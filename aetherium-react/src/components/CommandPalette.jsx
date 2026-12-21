import { useEffect, useMemo, useRef, useState } from 'react'

export default function CommandPalette({
  open,
  onClose,
  onNavigate,
  onToggleTheme,
  onRefresh,
  theme,
  apps = [],
  environments = [],
  operations = [],
  onSelectApp,
  onNewSocleOp,
  onSelectOp,
}) {
  const [query, setQuery] = useState('')
  const [selectedIndex, setSelectedIndex] = useState(0)
  const [prevOpen, setPrevOpen] = useState(open)
  const listRef = useRef(null)

  // Réinitialise l’état à la fermeture, sans effet ni rendu en cascade.
  if (prevOpen !== open) {
    setPrevOpen(open)
    if (!open) {
      setQuery('')
      setSelectedIndex(0)
    }
  }

  const commands = useMemo(() => {
    const list = [
      { id: 'nav-overview', group: 'Navigation', label: 'Aller à Pilotage', hint: 'Vue d’ensemble', run: () => onNavigate('overview') },
      { id: 'nav-apps', group: 'Navigation', label: 'Aller à Workloads · Applications', hint: 'Coolify', run: () => onNavigate('workloads', 'apps') },
      { id: 'nav-socle', group: 'Navigation', label: 'Aller à Workloads · Socle', hint: 'Kubernetes & RHEL', run: () => onNavigate('workloads', 'socle') },
      { id: 'nav-queue', group: 'Navigation', label: 'Aller à Workloads · File d’exécution', hint: 'Déploiements & Opérations', run: () => onNavigate('workloads', 'queue') },
      { id: 'nav-projects', group: 'Navigation', label: 'Aller à Workloads · Projets Coolify', hint: 'Coolify CRUD', run: () => onNavigate('workloads', 'projects') },
      { id: 'nav-servers', group: 'Navigation', label: 'Aller à Workloads · Serveurs Coolify', hint: 'SSH & Rôles', run: () => onNavigate('workloads', 'servers') },
      { id: 'nav-socleops', group: 'Navigation', label: 'Aller à Socle Ops', hint: 'Releases, incidents, backups, gouvernance', run: () => onNavigate('socleops') },
      { id: 'nav-shinra', group: 'Navigation', label: 'Aller à Shinra', hint: 'Honeypots, eBPF, RAG, conteneurs', run: () => onNavigate('shinra') },
      { id: 'nav-observability', group: 'Navigation', label: 'Aller à Observabilité', hint: 'Prometheus, Alertmanager, Grafana, Sentry', run: () => onNavigate('observability') },
      { id: 'nav-crypto', group: 'Navigation', label: 'Aller à Crypto', hint: 'Spécification KEM', run: () => onNavigate('crypto') },
      { id: 'nav-audit', group: 'Navigation', label: 'Aller à Traçabilité', hint: 'Journal d’audit', run: () => onNavigate('audit') },
      { id: 'act-new-op', group: 'Actions', label: 'Nouvelle opération Socle', hint: 'Déploiement, rollback, scale', run: () => { onNavigate('workloads', 'socle'); onNewSocleOp?.() } },
      { id: 'act-refresh', group: 'Actions', label: 'Actualiser les données', hint: 'Synchroniser', run: () => onRefresh?.() },
      { id: 'act-theme', group: 'Apparence', label: theme === 'dark' ? 'Passer au thème Clair (Alabaster)' : 'Passer au thème Sombre (Obsidian)', hint: 'Thème', run: () => onToggleTheme?.() },
    ]

    apps.forEach((app) => {
      list.push({
        id: `app-${app.uuid}`,
        group: 'Applications Coolify',
        label: app.name || app.uuid,
        hint: app.status || 'application',
        run: () => {
          onNavigate('workloads', 'apps')
          onSelectApp?.(app)
        },
      })
    })

    environments.forEach((env) => {
      list.push({
        id: `env-${env.name}`,
        group: 'Environnements Socle',
        label: env.name,
        hint: env.tier,
        run: () => onNavigate('workloads', 'socle'),
      })
    })

    operations.slice(0, 8).forEach((op) => {
      list.push({
        id: `op-${op.id}`,
        group: 'Opérations Socle',
        label: `${op.request?.action?.kind || 'opération'} · ${op.request?.action?.service || op.id}`,
        hint: op.status,
        run: () => {
          onNavigate('workloads', 'queue')
          onSelectOp?.(op.id)
        },
      })
    })

    const needle = query.trim().toLowerCase()
    if (!needle) return list
    return list.filter((item) => [item.label, item.group, item.hint].some((v) => String(v || '').toLowerCase().includes(needle)))
  }, [apps, environments, operations, query, theme, onNavigate, onToggleTheme, onRefresh, onSelectApp, onNewSocleOp, onSelectOp])

  useEffect(() => {
    if (!open) return
    function onKey(e) {
      if (e.key === 'Escape') {
        e.preventDefault()
        onClose()
      } else if (e.key === 'ArrowDown') {
        e.preventDefault()
        setSelectedIndex((i) => Math.min(i + 1, Math.max(0, commands.length - 1)))
      } else if (e.key === 'ArrowUp') {
        e.preventDefault()
        setSelectedIndex((i) => Math.max(i - 1, 0))
      } else if (e.key === 'Enter') {
        const target = commands[Math.min(selectedIndex, Math.max(0, commands.length - 1))]
        if (target) {
          e.preventDefault()
          target.run()
          onClose()
        }
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, commands, selectedIndex, onClose])

  useEffect(() => {
    const node = listRef.current?.querySelector('[data-selected="true"]')
    node?.scrollIntoView({ block: 'nearest' })
  }, [selectedIndex])

  if (!open) return null

  const grouped = commands.reduce((acc, item) => {
    if (!acc[item.group]) acc[item.group] = []
    acc[item.group].push(item)
    return acc
  }, {})

  let flatIdx = -1

  return (
    <div
      className="fixed inset-0 z-[70] flex animate-fade-in items-start justify-center px-4 pt-[min(14vh,110px)] backdrop-blur-sm"
      style={{ background: 'var(--overlay)' }}
      onClick={(e) => e.target === e.currentTarget && onClose()}
    >
      <div
        className="w-[min(580px,100%)] animate-scale-in overflow-hidden rounded-2xl border border-strong bg-surface shadow-elevated"
        role="dialog"
        aria-modal="true"
        aria-label="Palette de commandes"
      >
        <div className="flex items-center gap-2.5 border-b border-hairline px-4 py-3.5">
          <svg className="text-ink-3" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
            <circle cx="11" cy="11" r="8" />
            <path d="m21 21-4.3-4.3" strokeLinecap="round" />
          </svg>
          <input
            className="flex-1 border-0 bg-transparent text-[14.5px] text-ink outline-none placeholder:text-ink-3"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value)
              setSelectedIndex(0)
            }}
            placeholder="Rechercher une application, un environnement, une action…"
            aria-label="Rechercher une commande"
            autoFocus
          />
          <span className="kbd">ESC</span>
        </div>

        <div ref={listRef} className="max-h-[360px] overflow-y-auto p-2" role="listbox" aria-label="Commandes">
          {commands.length === 0 ? (
            <div className="grid place-items-center px-4 py-7 text-center text-[13px] text-ink-2">Aucune commande correspondante.</div>
          ) : (
            Object.entries(grouped).map(([group, items]) => (
              <div key={group}>
                <div className="px-2.5 pt-1.5 pb-1 text-[11px] font-semibold uppercase tracking-wider text-ink-3">{group}</div>
                {items.map((item) => {
                  flatIdx += 1
                  const idx = flatIdx
                  return (
                    <button
                      key={item.id}
                      type="button"
                      role="option"
                      aria-selected={idx === selectedIndex}
                      data-selected={idx === selectedIndex}
                      className={`flex w-full items-center justify-between gap-3 rounded-lg border-0 px-2.5 py-2 text-left text-[13.5px] text-ink transition-colors ${
                        idx === selectedIndex ? 'bg-surface-2' : 'bg-transparent'
                      }`}
                      onMouseEnter={() => setSelectedIndex(idx)}
                      onClick={() => {
                        item.run()
                        onClose()
                      }}
                    >
                      <span>{item.label}</span>
                      <span className="text-[12px] text-ink-3">{item.hint}</span>
                    </button>
                  )
                })}
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  )
}
