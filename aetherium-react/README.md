# Aetherium React

Console de déploiement React/Vite pour les projets gérés par `socle` (Kubernetes/RHEL) et `Coolify` (applications conteneurisées).

Le frontend ne contient aucun secret : il appelle `aetherium-api`, qui authentifie l'utilisateur (OIDC ou compte local de développement) et relaie les appels vers les API socle et Coolify avec les jetons conservés côté serveur.

## Démarrage

```bash
npm install
npm run dev
```

Par défaut, Vite écoute sur `http://localhost:5173` et proxifie `/api` vers `http://127.0.0.1:8080`.

### Sans backend : mode démo

Sur l'écran de connexion, **« Explorer en mode démo »** ouvre la console avec
des données fictives servies par [`src/demo.js`](src/demo.js), sans appel
réseau. C'est le moyen le plus rapide de découvrir l'interface ou de
travailler sur l'UI.

### Avec l'API

Démarrez `aetherium-api` (voir le [README principal](../README.md#démarrage-rapide)),
puis connectez-vous avec le compte de développement `admin` / `admin`.

## Configuration

Voir [.env.example](.env.example) :

- `VITE_AETHERIUM_API_URL` : URL de l'API (`/api` par défaut).
- `VITE_PROXY_TARGET` : cible du proxy `/api` en développement.

## API attendue

- `POST /api/auth/login` : connexion locale de développement.
- `GET /api/auth/oidc/config` : modes d'authentification disponibles.
- `GET /api/auth/oidc/login` puis `/api/auth/oidc/callback` : flux OIDC.
- `GET /api/v1/overview` : synthèse socle + Coolify.
- `GET /api/v1/coolify/*` : relais vers l'API Coolify `/api/v1/*`.
- `GET|POST /api/v1/socle/*` : relais vers l'API socle `/api/v1/*`.

## Vérifications

```bash
npm run lint
npm run build
```
