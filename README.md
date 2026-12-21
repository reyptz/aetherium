<div align="center">

# Aetherium

**Plan de contrôle DevSecOps auto-hébergé, console web et KEM post-quantique hybride — dans un seul dépôt.**

[![socle](https://github.com/reyptz/aetherium/actions/workflows/socle.yml/badge.svg)](https://github.com/reyptz/aetherium/actions/workflows/socle.yml)
[![console](https://github.com/reyptz/aetherium/actions/workflows/cicd.yml/badge.svg)](https://github.com/reyptz/aetherium/actions/workflows/cicd.yml)
[![crypto](https://github.com/reyptz/aetherium/actions/workflows/crypto.yml/badge.svg)](https://github.com/reyptz/aetherium/actions/workflows/crypto.yml)
[![terraform](https://github.com/reyptz/aetherium/actions/workflows/terraform-cloud.yml/badge.svg)](https://github.com/reyptz/aetherium/actions/workflows/terraform-cloud.yml)
[![Licence Apache 2.0](https://img.shields.io/badge/licence-Apache%202.0-blue.svg)](LICENSE)

[Démarrage rapide](#démarrage-rapide) · [Architecture](#architecture) · [Contribuer](CONTRIBUTING.md) · [Sécurité](SECURITY.md)

<img src="docs/images/console-overview.png" alt="Console Aetherium en mode démo : approbations en attente, déploiements Coolify et état des plans de contrôle" width="900">

<sub>La console en mode démo (données fictives).</sub>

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
| 🖥️ | [`aetherium-react/`](aetherium-react/) | React 19 + Vite | La console : vue d'ensemble, workloads, opérations socle, audit, observabilité. Un **mode démo** fonctionne sans backend. |
| 🔐 | [`aetherium-crypto/`](aetherium-crypto/) | Python | KEM hybride ML-KEM-1024 + X25519 avec combinateur HKDF-SHA3-512, tests, banc d'attaque et notes de recherche. |

## Démarrage rapide

### 1. Voir la console en 1 minute (Node.js ≥ 20, aucun backend)

```bash
cd aetherium-react
npm ci
npm run dev
```

Ouvrez <http://localhost:5173> puis **« Explorer en mode démo »**. Les données
affichées sont fictives (fichier [`src/demo.js`](aetherium-react/src/demo.js)).

### 2. Lancer la plateforme complète (Docker)

```bash
cd aetherium-ops
cp .env.example .env        # compte console admin / admin, local uniquement
make api-up                 # API + Prometheus + Grafana + Alertmanager
curl http://127.0.0.1:8080/api/health
```

Puis lancez la console contre cette API (`npm run dev` dans `aetherium-react/`)
et connectez-vous avec `admin` / `admin`.

> [!WARNING]
> Cette configuration est faite pour un poste de développement : port lié à
> `127.0.0.1`, `AETHERIUM_DEV_INSECURE=true`, compte par défaut connu, et
> socket Docker monté dans le conteneur pour les honeypots Shinra. Ne l'exposez
> pas tel quel sur un réseau.

### 3. Développer le backend sans Docker (Rust ≥ 1.88)

```bash
cd aetherium-ops/aetherium-api
cp .env.example .env
cargo run                   # http://127.0.0.1:8080
cargo test --workspace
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
        PROXY["relais<br/>Coolify · Sentry · observabilité"]
    end

    SPEC[("socle.yaml")] --> SOCLE
    SOCLE --> K8S["Kubernetes<br/>Kustomize · Argo CD"]
    SOCLE --> RHEL["VMs RHEL<br/>Ansible"]
    SOCLE --> TF["Terraform<br/>AWS · Azure · GCP · OVHcloud · Scaleway"]
    SOCLE --> DB[("SQLite / PostgreSQL<br/>audit chaîné")]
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

- **socle** est testé (tests unitaires, intégration SQLite et PostgreSQL en CI)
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
