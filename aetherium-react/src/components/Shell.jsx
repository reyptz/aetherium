import Icon from './Icon'

const NAV_ITEMS = [
  { id: 'overview', label: 'Pilotage' },
  { id: 'workloads', label: 'Workloads' },
  { id: 'socleops', label: 'Socle Ops' },
  { id: 'shinra', label: 'Shinra' },
  { id: 'observability', label: 'Observabilité' },
  { id: 'crypto', label: 'Crypto' },
  { id: 'audit', label: 'Traçabilité' },
]

export default function Shell({
  user,
  isDemo,
  view,
  theme,
  onNavigate,
  onToggleTheme,
  onOpenPalette,
  onLogout,
  onRefresh,
  children,
}) {
  const displayName = user?.name || user?.username || 'opérateur'
  const initials =
    displayName
      .split(/\s+/)
      .slice(0, 2)
      .map((p) => p[0]?.toUpperCase() || '')
      .join('') || 'A'

  return (
    <div className="flex min-h-dvh flex-col">
      <a
        href="#contenu"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-[80] focus:rounded-lg focus:bg-ink focus:px-4 focus:py-2 focus:text-sm focus:font-medium focus:text-canvas"
      >
        Aller au contenu
      </a>

      <header className="sticky top-0 z-30 border-b border-hairline backdrop-blur-xl backdrop-saturate-150 [background:var(--glass)]">
        {/* Barre supérieure : Marque + Actions globales */}
        <div className="mx-auto flex h-13 w-[min(1320px,100%)] items-center justify-between gap-4 px-5 max-sm:px-3.5">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              className="group inline-flex shrink-0 items-center gap-2.5 border-0 bg-transparent p-0 text-[15px] font-semibold tracking-tight text-ink"
              onClick={() => onNavigate('overview')}
            >
              <span
                className="grid size-7 place-items-center rounded-lg bg-gradient-to-br from-ink to-ink-2 text-[13px] font-bold tracking-tighter text-canvas shadow-sm transition-transform duration-150 group-hover:scale-105"
                aria-hidden="true"
              >
                Æ
              </span>
              <span>Aetherium</span>
            </button>

            <span className="h-4 w-px bg-hairline max-sm:hidden" aria-hidden="true" />

            {isDemo ? (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-warn/30 bg-warn-soft px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-warn-ink">
                <span className="size-1.5 rounded-full bg-warn" aria-hidden="true" />
                Démo
              </span>
            ) : (
              <span
                className="inline-flex items-center gap-1.5 rounded-full border border-good/25 bg-good-soft px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-good-ink"
                title="Connecté à aetherium-api"
              >
                <span className="size-1.5 animate-pulse-ring rounded-full bg-good" aria-hidden="true" />
                Live
              </span>
            )}
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              className="inline-flex h-8 items-center gap-2 rounded-lg border border-hairline bg-surface pl-2.5 pr-2 text-[12.5px] text-ink-2 transition-colors hover:border-strong hover:text-ink max-sm:w-8 max-sm:justify-center max-sm:px-0"
              onClick={onOpenPalette}
              title="Palette de commandes (⌘K)"
            >
              <Icon name="search" className="text-[12px] text-ink-3" />
              <span className="max-sm:hidden">Rechercher…</span>
              <span className="kbd max-sm:hidden">⌘K</span>
            </button>

            <button type="button" className="icon-btn" onClick={onRefresh} title="Actualiser" aria-label="Actualiser les données">
              <Icon name="refresh" className="text-[13px]" />
            </button>

            <button
              type="button"
              className="icon-btn"
              onClick={onToggleTheme}
              title={theme === 'dark' ? 'Passer en mode clair' : 'Passer en mode sombre'}
              aria-label="Basculer le thème"
            >
              <Icon name={theme === 'dark' ? 'sun' : 'moon'} className="text-[13.5px]" />
            </button>

            <div
              className="ml-1 inline-flex items-center gap-2 rounded-full border border-hairline bg-surface py-1 pl-1 pr-1.5 text-[12.5px] text-ink-2"
              title={user?.roles?.join(', ') || displayName}
            >
              <span
                className="grid size-6 place-items-center rounded-full bg-accent-soft text-[11px] font-semibold text-accent-ink"
                aria-hidden="true"
              >
                {initials}
              </span>
              <span className="max-md:hidden">{displayName}</span>
              <button
                type="button"
                className="inline-flex h-6 items-center gap-1.5 rounded-full px-2 text-[11.5px] font-medium text-ink-2 transition-colors hover:bg-surface-2 hover:text-ink"
                onClick={onLogout}
                title="Déconnexion"
                aria-label="Déconnexion"
              >
                <Icon name="logout" className="text-[11px]" />
                <span className="max-sm:hidden">Quitter</span>
              </button>
            </div>
          </div>
        </div>

        {/* Barre de navigation principale : icônes + labels toujours lisibles */}
        <nav
          className="border-t border-hairline/70"
          aria-label="Navigation principale"
        >
          <div
            className="mx-auto flex w-[min(1320px,100%)] items-center gap-1 overflow-x-auto px-5 py-1.5 max-sm:px-3.5"
            style={{ scrollbarWidth: 'none' }}
          >
            {NAV_ITEMS.map((item) => {
              const active = view === item.id
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={active ? 'page' : undefined}
                  className={
                    active
                      ? 'relative inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-lg border border-hairline bg-surface px-3 py-1.5 text-[13px] font-medium text-ink shadow-sm transition-colors'
                      : 'inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-lg border border-transparent px-3 py-1.5 text-[13px] font-medium text-ink-2 transition-colors hover:bg-surface-2 hover:text-ink'
                  }
                  onClick={() => onNavigate(item.id)}
                >
                  <Icon name={item.id} className={`text-[12px] ${active ? 'text-accent-ink' : 'text-ink-3'}`} />
                  <span>{item.label}</span>
                </button>
              )
            })}
          </div>
        </nav>
      </header>

      <main id="contenu" className="mx-auto w-[min(1320px,100%)] flex-1 px-5 pb-16 pt-7 max-sm:px-3.5 max-sm:pb-12">
        {children}
      </main>

      <footer className="border-t border-hairline/70 py-4 text-[12px] text-ink-3">
        <div className="mx-auto flex w-[min(1320px,100%)] flex-wrap items-center justify-between gap-2 px-5 max-sm:px-3.5">
          <span>Aetherium · Plan de contrôle souverain (Socle, Coolify, Shinra, Observabilité)</span>
          <button
            type="button"
            className="inline-flex items-center gap-1.5 border-0 bg-transparent p-0 text-[12px] text-ink-3 transition-colors hover:text-ink"
            onClick={onOpenPalette}
          >
            Palette rapide <span className="kbd">⌘K</span>
          </button>
        </div>
      </footer>
    </div>
  )
}
