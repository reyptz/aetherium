<div align="center">

# Aetherium

**Plan de contrôle DevSecOps auto-hébergé, console web et KEM post-quantique hybride — dans un seul dépôt.**

[![socle](https://github.com/reyptz/aetherium/actions/workflows/socle.yml/badge.svg)](https://github.com/reyptz/aetherium/actions/workflows/socle.yml)
[![console](https://github.com/reyptz/aetherium/actions/workflows/cicd.yml/badge.svg)](https://github.com/reyptz/aetherium/actions/workflows/cicd.yml)
[![crypto](https://github.com/reyptz/aetherium/actions/workflows/crypto.yml/badge.svg)](https://github.com/reyptz/aetherium/actions/workflows/crypto.yml)
[![terraform](https://github.com/reyptz/aetherium/actions/workflows/terraform-cloud.yml/badge.svg)](https://github.com/reyptz/aetherium/actions/workflows/terraform-cloud.yml)
[![Licence Apache 2.0](https://img.shields.io/badge/licence-Apache%202.0-blue.svg)](LICENSE)

[Démarrage rapide](#démarrage-rapide) · [Architecture](#architecture) · [Contribuer](CONTRIBUTING.md) · [Sécurité](SECURITY.md)

<img src="docs/images/console-overview.png" alt="Console Aetherium connectée à aetherium-api : socle opérationnel, aucune approbation en attente" width="900">

<sub>La console au premier lancement, connectée à l’API avec le <code>socle.yaml</code> du dépôt.</sub>

</div>

---

Aetherium est un laboratoire d'ingénierie de plateforme mené de bout en bout :
un backend Rust qui pilote les déploiements (Kubernetes, VMs RHEL, Terraform
multi-cloud) derrière des portes de sécurité et des approbations, une console
React pour l'exploiter, et une implémentation de référence d'un mécanisme
d'encapsulation de clé hybride ML-KEM-1024 + X25519.

*English: Aetherium is a self-hosted DevSecOps control plane (Rust), its React
console, and a reference hybrid post-quantum KEM (Python). Docs are in French;
issues and pull requests in English are welcome.*

## Ce que contient le dépôt

| | Dossier | Langage | En une phrase |
|---|---|---|---|
| 🛠️ | [`aetherium-ops/`](aetherium-ops/) | Rust, Terraform, Ansible, Kustomize | **socle**, le plan de contrôle : chaque changement passe par portes → approbation → exécution → vérification → retour arrière, avec un journal d'audit chaîné. Embarque aussi **Shinra** (honeypots, agent eBPF). |
| 🖥️ | [`aetherium-react/`](aetherium-react/) | React 19 + Vite | La console : vue d'ensemble, workloads, opérations socle, audit, observabilité, branchée sur l'API. |
| 🔐 | [`aetherium-crypto/`](aetherium-crypto/) | Python | KEM hybride ML-KEM-1024 + X25519 avec combinateur HKDF-SHA3-512, tests, banc d'attaque et notes de recherche. |

## Démarrage rapide

La console n'affiche que des données réelles : elle a besoin de
`aetherium-api`, qui lit votre spécification
[`socle.yaml`](aetherium-ops/socle.yaml) et exécute les opérations.

### 1. Démarrer l'API

**Avec Docker** (API + MongoDB + Prometheus + Grafana + Alertmanager) :

```bash
cd aetherium-ops
cp .env.example .env        # compte console admin / admin, local uniquement
make api-up
curl http://127.0.0.1:8080/api/health
```

**Ou l'API en local** (Rust ≥ 1.88), avec seulement MongoDB dans Docker :

```bash
cd aetherium-ops
make mongo-up               # MongoDB 8 en replica set sur 127.0.0.1:27017
cd aetherium-api
cp .env.example .env
cargo run                   # http://127.0.0.1:8080
```

Toutes les données (socle et Shinra) vivent dans **une seule base MongoDB**,
en replica set : chaque changement d'état et son événement d'audit sont écrits
dans la même transaction.

> [!WARNING]
> Cette configuration est faite pour un poste de développement : port lié à
> `127.0.0.1`, `AETHERIUM_DEV_INSECURE=true`, compte par défaut connu, et
> socket Docker monté dans le conteneur pour les honeypots Shinra. Ne l'exposez
> pas tel quel sur un réseau : retirez d'abord `AETHERIUM_DEV_INSECURE` et
> définissez `AETHERIUM_JWT_SECRET` et vos propres comptes
> ([démarrage strict](aetherium-ops/aetherium-api/README.md#démarrage-strict)).

### 2. Ouvrir la console (Node.js ≥ 20.19)

```bash
cd aetherium-react
npm ci
npm run dev
```

Ouvrez <http://localhost:5173> et connectez-vous avec `admin` / `admin`. Vous
voyez alors l'état réel de votre plateforme : services et environnements
déclarés dans `socle.yaml`, opérations, approbations, journal d'audit. Au
premier lancement, la base est vide ; chaque action passe par le circuit de
socle (portes, approbation, exécution, vérification).

Pour piloter de vraies cibles, adaptez `socle.yaml` à votre infrastructure
(clusters, comptes cloud, hôtes RHEL) : voir
[docs/socle/operations.md](aetherium-ops/docs/socle/operations.md).

### 3. Tester le backend

Les tests d'intégration tournent sur un vrai MongoDB (une base jetable par
test) :

```bash
cd aetherium-ops/aetherium-api
AETHERIUM_TEST_MONGODB_URL="mongodb://127.0.0.1:27017/?directConnection=true" cargo test --workspace
```

### 4. Essayer le KEM (Python ≥ 3.10)

```bash
cd aetherium-crypto
pip install -r requirements.txt
python -m pytest -q
```

```python
from aetherium import keygen, encapsulate, decapsulate

kp = keygen()
artifact, k_sender = encapsulate(kp.pk)
assert decapsulate(kp.sk, kp.pk, artifact) == k_sender   # clé de session 512 bits
```

## Architecture

```mermaid
flowchart LR
    UI["Console React<br/>(aetherium-react)"] -->|"/api · JWT ou OIDC"| API

    subgraph API["aetherium-api (Rust, un seul point d'entrée)"]
        SOCLE["socle<br/>plan de contrôle"]
        SHINRA["Shinra<br/>honeypots + eBPF"]
        PROXY["relais<br/>Sentry · observabilité"]
    end

    SPEC[("socle.yaml")] --> SOCLE
    SOCLE --> K8S["Kubernetes<br/>Kustomize · Argo CD"]
    SOCLE --> RHEL["VMs RHEL<br/>Ansible"]
    SOCLE --> TF["Terraform<br/>AWS · Azure · GCP · OVHcloud · Scaleway"]
    SOCLE --> DB[("MongoDB<br/>replica set · audit chaîné")]
    SHINRA --> DB
    PROXY --> OBS["Prometheus · Grafana · Alertmanager"]
    OBS -->|alertes → incidents| SOCLE
```

La spécification [`aetherium-ops/socle.yaml`](aetherium-ops/socle.yaml) est la
source de vérité : environnements, cibles, applications, portes, sauvegardes,
fenêtres de maintenance. Détails dans
[docs/socle/architecture.md](aetherium-ops/docs/socle/architecture.md).

## État du projet

Projet personnel d'apprentissage, développé en public. À savoir avant de
l'utiliser :

- **socle** est testé (tests unitaires, intégration sur MongoDB en CI)
  mais n'a pas d'utilisateur en production.
- Les stacks **Terraform** sont validées hors ligne (`fmt`, `validate`,
  Checkov) ; aucun compte cloud n'est fourni ni requis pour les tests.
- L'application `erp-app` des manifests GitOps est un **exemple de workload** :
  son image n'est pas construite par ce dépôt.
- Le **KEM** n'a ni preuve formelle ni audit externe. Les failles de la v1 et
  leurs corrections sont documentées dans
  [SECURITY_FINDINGS.md](aetherium-crypto/SECURITY_FINDINGS.md). Ne l'utilisez
  pas pour protéger de vraies données.

## Contribuer

Les contributions sont les bienvenues : correctifs, tests, documentation,
traductions, nouvelles cibles. Commencez par [CONTRIBUTING.md](CONTRIBUTING.md) ;
les tickets marqués `good first issue` sont un bon point d'entrée.

Les vulnérabilités se signalent en privé : voir [SECURITY.md](SECURITY.md).

## Licence

[Apache 2.0](LICENSE), sauf le programme eBPF de
[`shinra-agent/ebpf/`](aetherium-ops/aetherium-api/crates/shinra-agent/ebpf/),
sous double licence GPL-2.0 / BSD comme l'exige le noyau Linux.
