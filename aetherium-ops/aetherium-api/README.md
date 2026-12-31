# aetherium-api

Passerelle unifiée entre la console `aetherium-react` et les services de la
plateforme. Elle embarque deux moteurs en bibliothèques Rust et relaie les
API externes :

- `socle` (crate `crates/socle` + `crates/socle-core`) : plan de contrôle
  Kubernetes/RHEL — déploiements avec approbations, audit chaîné, releases,
  incidents, sauvegardes, maintenance, conformité, jetons PAT, variables et
  identifiants des stacks Terraform saisis dans la console et chiffrés en
  AES-256-GCM (clé `AETHERIUM_SOCLE_SECRETS_KEY`). La spec vit dans
  `socle.yaml` ; les workers d'exécution et l'ordonnanceur tournent dans le
  même processus.
- `shinra` (module `src/shinra`) : moteur de défense — honeypots SMB/SSH/HTTP
  provisionnés via Docker/Podman, ingestion d'événements eBPF, artefacts,
  moteur RAG par similarité cosinus, WebSocket de diffusion.
- `shinra-agent` (`crates/shinra-agent`) : agent eBPF (aya) standalone,
  compilé séparément (hors workspace, nécessite la chaîne BPF).

Toutes les données (socle et Shinra) vivent dans **une seule base MongoDB**
(`AETHERIUM_MONGODB_URL`), en collections préfixées `socle_*` et `shinra_*`.

Le navigateur ne reçoit qu'un JWT de session émis par `aetherium-api`. Les
jetons `socle_pat_*` et ceux des services relayés restent côté serveur ; le JWT est traduit en
`Principal` socle (équipes via `AETHERIUM_SOCLE_ROLE_TEAMS` ou `idp_groups`
de la spec) et exigé par toutes les routes shinra sauf `/health`.

## Authentification

Deux modes peuvent coexister :

- **OIDC** (recommandé) : flux authorization code avec PKCE, jeton d'identité
  vérifié par JWKS. Les groupes OIDC sont convertis en rôles via
  `AETHERIUM_OIDC_ROLE_MAP`.
- **Local** (développement) : utilisateurs déclarés dans `AETHERIUM_USERS`
  avec hash bcrypt. Après 5 échecs, la connexion à ce compte depuis cette
  adresse est bloquée 60 s, puis deux fois plus longtemps à chaque récidive
  (15 min au plus). La réponse est un `429` avec `Retry-After`.

Une session dure une heure, la console la prolonge, et elle s'arrête après
12 h dans tous les cas (`AETHERIUM_JWT_TTL_SECS`, `AETHERIUM_SESSION_MAX_SECS`).
Retirer un compte local ou changer ses rôles prend effet au rafraîchissement
suivant.

Les rôles de `AETHERIUM_WRITE_ROLES` peuvent écrire, les autres ne font que
lire. Dans socle, chaque action est en plus soumise aux permissions des équipes.

## Démarrage strict

L'API refuse de démarrer, en disant quoi corriger, si :

- `AETHERIUM_JWT_SECRET` est absent, fait moins de 32 caractères ou reprend une
  valeur d'exemple (`openssl rand -hex 32` en produit un bon) ;
- le compte d'exemple `admin` / `admin` est présent alors que l'API écoute sur
  le réseau ;
- une variable ou une ligne du fichier `.env` est illisible ;
- la clé du coffre socle (`AETHERIUM_SOCLE_SECRETS_KEY`, ou le fichier de
  `AETHERIUM_SOCLE_SECRETS_KEY_FILE`) ne fait pas 32 octets, est triviale, ou
  les deux variables sont définies à la fois.

`AETHERIUM_DEV_INSECURE=true` est réservé au poste de développement : il tolère
le compte d'exemple et, sans secret, en tire un au hasard à chaque démarrage
(il faut alors se reconnecter). Par défaut, l'API n'écoute que sur `127.0.0.1`.

**Derrière un reverse proxy**, activez `AETHERIUM_TRUST_PROXY_HEADERS` : sinon
tous les clients ont l'adresse du proxy et partagent le même compteur d'échecs.
Ne l'activez que si l'API n'est joignable que par ce proxy, car n'importe qui
peut écrire l'en-tête `X-Forwarded-For`.

## Base de données : MongoDB

MongoDB doit tourner en **replica set** (un seul nœud suffit) : chaque
changement d'état du socle et son événement d'audit sont écrits dans la même
transaction, et plusieurs réplicas de l'API peuvent partager la base. Le
numéro de séquence de l'audit est l'`_id` du document : deux écrivains ne
peuvent pas sceller le même maillon, la transaction perdante est rejouée.

```bash
make -C .. mongo-up    # MongoDB 8 en replica set sur 127.0.0.1:27017
```

Sans `make` :

```bash
docker run -d --name aetherium-mongo -p 127.0.0.1:27017:27017 mongo:8.0 --replSet rs0 --bind_ip_all
docker exec aetherium-mongo mongosh --quiet --eval "rs.initiate({_id:'rs0',members:[{_id:0,host:'127.0.0.1:27017'}]})"
```

Le nom de la base est le chemin de l'URL (`…/aetherium?…`, défaut
`aetherium`). Un MongoDB autonome (sans replica set) est refusé au démarrage
avec un message explicite.

## Lancement

```bash
cargo run
```

Au démarrage, `socle.yaml` est chargé si présent (moteur, workers et
ordonnanceur), puis Shinra ouvre ses collections. Les deux sont
indépendants : une panne de l'un ne bloque pas l'autre. Un moteur qui n'a pas
pu démarrer (MongoDB absent, par exemple) est relancé en arrière-plan jusqu'à
ce qu'il réponde.

## Exploitation

| Besoin | Comment |
|---|---|
| Le processus répond | `GET /api/health` : `ok`, ou `degraded` si un moteur ou MongoDB manque |
| Prêt à recevoir du trafic | `GET /api/ready` : `200`, ou `503` avec la liste de ce qui manque |
| Métriques Prometheus | `/metrics` sur `AETHERIUM_METRICS_BIND`, une écoute à part, absente par défaut |
| Arrêt propre | `SIGTERM` ou Ctrl-C : les opérations socle en cours se terminent (5 min au plus) ; un second signal arrête tout de suite |

Avec un socle externe relayé (`AETHERIUM_SOCLE_URL`), toutes les actions
portent l'identité du jeton de service : la règle des quatre yeux n'y distingue
plus les utilisateurs de la console. Préférez le moteur embarqué.

## Leurres Shinra

Un leurre `ssh`, `http` ou `smb` créé depuis la console démarre un conteneur
(Cowrie, nginx, Samba) sur un réseau à part, sans élévation de privilèges, avec
une mémoire, un processeur et un nombre de processus bornés. Shinra ne voit et
ne supprime que les conteneurs qu'il a créés. Les fichiers déposés dans un
leurre SMB restent dans le volume `shinra-smb-<numéro>` après sa suppression ;
`docker volume rm` les efface.

L'accès au socket Docker donne les pleins pouvoirs sur l'hôte : placez l'API sur
une machine dédiée si vous exposez des leurres, ou désactivez leur création
(`SHINRA_AUTO_PROVISION=false`).

L'[agent eBPF](crates/shinra-agent/README.md) s'authentifie avec `AETHERIUM_SHINRA_AGENT_TOKEN`, qui ne permet
que d'envoyer des événements et de lire la liste des leurres.

## Routes

- `GET /api/health`, `GET /api/ready`
- `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/refresh`
- `GET /api/auth/oidc/{config,login,callback}`
- `GET /api/v1/overview`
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

## Compatibilité Sentry

Définir `AETHERIUM_SENTRY_URL` pour exposer toutes les routes Sentry via
`/api/v1/sentry`. Les routes d'ingestion d'un projet
(`/{numéro}/store/`, `/{numéro}/envelope/`…) restent publiques comme dans
Sentry, et ne reçoivent jamais le jeton du serveur. Les autres exigent le JWT de
session Aetherium ; `AETHERIUM_SENTRY_TOKEN` y est injecté côté serveur.

## CLI socle embarquée

La crate `socle` reste buildable en binaire (`cargo build -p socle`) pour la
CLI d'administration (`validate`, `token create`, `serve` autonome) et les
scripts (`make socle-*`).

## Variables d'environnement

Voir [.env.example](.env.example).

Minimum :

- `AETHERIUM_MONGODB_URL` (MongoDB en replica set)
- `AETHERIUM_JWT_SECRET` ou `AETHERIUM_DEV_INSECURE=true` (dev uniquement)
- `AETHERIUM_USERS` (JSON) ou configuration OIDC complète
- `socle.yaml` à côté du binaire (ou `AETHERIUM_SOCLE_SPEC`)

Optionnel : `AETHERIUM_PROMETHEUS_URL`, `AETHERIUM_GRAFANA_URL`,
`AETHERIUM_ALERTMANAGER_URL`, `AETHERIUM_SENTRY_URL`.

## Tests

Les tests d'intégration utilisent un vrai MongoDB (une base jetable par
test) :

```bash
AETHERIUM_TEST_MONGODB_URL="mongodb://127.0.0.1:27017/?directConnection=true" cargo test --workspace
```
