# aetherium-api

Passerelle unifiée entre la console `aetherium-react` et les services de la
plateforme. Elle embarque deux moteurs en bibliothèques Rust et relaie les
API externes :

- `socle` (crate `crates/socle` + `crates/socle-core`) : plan de contrôle
  Kubernetes/RHEL — déploiements avec approbations, audit chaîné, releases,
  incidents, sauvegardes, maintenance, conformité, jetons PAT. La spec vit
  dans `socle.yaml` ; les workers d'exécution et l'ordonnanceur tournent dans
  le même processus.
- `shinra` (module `src/shinra`) : moteur de défense — honeypots SMB/SSH/HTTP
  provisionnés via Docker/Podman, ingestion d'événements eBPF, artefacts,
  moteur RAG par similarité cosinus, WebSocket de diffusion. Persistance
  SQLite.
- `Coolify` : backend Rust natif pour les opérations cœur, avec relais legacy
  pour les routes non encore migrées.
- `shinra-agent` (`crates/shinra-agent`) : agent eBPF (aya) standalone,
  compilé séparément (hors workspace, nécessite la chaîne BPF).

Le navigateur ne reçoit qu'un JWT de session émis par `aetherium-api`. Les
jetons `socle_pat_*` et Coolify restent côté serveur ; le JWT est traduit en
`Principal` socle (équipes via `AETHERIUM_SOCLE_ROLE_TEAMS` ou `idp_groups`
de la spec) et exigé par toutes les routes shinra sauf `/health`.

## Authentification

Deux modes peuvent coexister :

- **OIDC** (recommandé) : flux authorization code, jeton d'identité vérifié
  par JWKS. Les groupes OIDC sont convertis en rôles via
  `AETHERIUM_OIDC_ROLE_MAP`.
- **Local** (développement) : utilisateurs déclarés dans `AETHERIUM_USERS`
  avec hash bcrypt.

## Lancement

```bash
cargo run
```

Au démarrage, `socle.yaml` est chargé si présent (engine + workers +
ordonnanceur), puis la base SQLite shinra est ouverte. Les deux sont
indépendants : une panne de l'un ne bloque pas l'autre (erreur journalisée).

## Routes

- `GET /api/health`
- `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/refresh`
- `GET /api/auth/oidc/{config,login,callback}`
- `GET /api/v1/overview`
- `/api/v1/coolify/{*path}` → `{COOLIFY_URL}/api/v1/{path}` (relais)
- `/api/v1/sentry/{*path}` → `{SENTRY_URL}/api/{path}` (relais)
- `/api/v1/socle/{*path}` → moteur socle embarqué **ou** relais
  `{SOCLE_URL}/api/v1/{path}` si `AETHERIUM_SOCLE_URL`+`AETHERIUM_SOCLE_TOKEN`
  sont définis (repli)
- `/api/v1/shinra/{*path}` → moteur shinra embarqué
  (`/health`, `/stats`, `/honeypots`, `/events`, `/artifacts`, `/rag/*`,
  `/containers/*`, `/ws`)
- `/api/v1/observability/{prometheus,grafana,alertmanager}/{*path}` → relais
- `GET /api/v1/services` → registre des services et chemins d'accès

Si `AETHERIUM_WEB_DIST` pointe vers le build React, l'API sert aussi le
frontend.

## Backend Coolify natif

Définir `AETHERIUM_COOLIFY_DATABASE_URL` pour exécuter nativement les routes
projets, serveurs, applications et déploiements. Les jetons Coolify `id|secret`
sont vérifiés directement dans `personal_access_tokens` ; les sessions JWT
Aetherium utilisent `AETHERIUM_COOLIFY_TEAM_ID`.

Les routes Coolify non encore portées restent relayées vers
`AETHERIUM_COOLIFY_URL`. Une route native prend toujours priorité sur le
relais.

## Compatibilité Sentry

Définir `AETHERIUM_SENTRY_URL` pour exposer toutes les routes Sentry via
`/api/v1/sentry`. Les routes d'ingestion (`store`, `envelope`, `minidump`,
`security`, `event`, `chromium`, `nel`, `profile`) restent publiques comme
dans Sentry. Les routes API utilisent le JWT de session Aetherium et le jeton
serveur `AETHERIUM_SENTRY_TOKEN` est injecté côté serveur.

## Contrats conservés

Les contrats OpenAPI de Coolify et Sentry sont conservés dans
[`contracts/`](contracts/) pour maintenir la compatibilité des routes.

## CLI socle embarquée

La crate `socle` reste buildable en binaire (`cargo build -p socle`) pour la
CLI d'administration (`validate`, `token create`, `serve` autonome) et les
scripts (`make socle-*`).

## Variables d'environnement

Voir [.env.example](.env.example).

Minimum :

- `AETHERIUM_JWT_SECRET` ou `AETHERIUM_DEV_INSECURE=true` (dev uniquement)
- `AETHERIUM_USERS` (JSON) ou configuration OIDC complète
- `socle.yaml` à côté du binaire (ou `AETHERIUM_SOCLE_SPEC`)
- `AETHERIUM_COOLIFY_URL` + `AETHERIUM_COOLIFY_TOKEN` (ou `COOLIFY_URL`/`COOLIFY_TOKEN`)
- `AETHERIUM_PROMETHEUS_URL`, `AETHERIUM_GRAFANA_URL`, `AETHERIUM_ALERTMANAGER_URL`
