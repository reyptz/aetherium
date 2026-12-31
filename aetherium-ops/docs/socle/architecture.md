# socle — architecture

**socle** est le plan de contrôle du cycle de vie des déploiements applicatifs et
des infrastructures du lab : déploiement, CI/CD, supervision, scalabilité,
environnements, sauvegardes et restaurations, sécurité, incidents et maintenance.
Il couvre le multi-cloud (AWS, Azure, GCP, OVHcloud, Scaleway) et l'on-premise
(RHEL), Kubernetes comme VMs, à l'échelle d'une ETI (plusieurs équipes, haute
disponibilité).

## Choix structurants

| Sujet | Décision | Raison |
|---|---|---|
| Langage | Rust (workspace `aetherium-api/crates/`) | Binaire unique, sûreté mémoire, performances ; noyau métier testable sans E/S |
| Interfaces | CLI + API REST + console web | Une seule logique métier, trois portes d'entrée ; la console n'utilise que l'API publique |
| Modèle | `socle.yaml` déclaratif, versionné, validé (références croisées) | Source de vérité unique, revue en merge request, empreinte enregistrée sur chaque opération |
| Kubernetes | GitOps Argo CD (+ Argo Rollouts pour canary/blue-green) | socle écrit le dépôt (digest immuable), Argo CD converge, socle vérifie |
| VMs RHEL | Ansible (Podman/Quadlet), par lots | Outillage existant du lab, sans agent supplémentaire |
| Infrastructure | Terraform/OpenTofu, plan puis application du plan approuvé | Ce qui est appliqué est exactement ce qui a été approuvé |
| Persistance | MongoDB en replica set (un nœud en lab, trois en production) | Transactions multi-documents ; HA par réplicas sans état |
| Secrets | Références (`env:`, `file:`, `vault:`, `aws-sm:`, `azure-kv:`, `gcp-sm:`) ; entrées de stack saisies dans la console, chiffrées en AES-256-GCM | Les valeurs ne sortent du coffre que vers l'exécuteur ; elles sont masquées dans tous les journaux |
| Identité | OIDC (Entra ID, Keycloak, Okta, Google) + jetons d'API hachés | Groupes du fournisseur d'identité → équipes → rôles |

## Vue d'ensemble

```mermaid
flowchart LR
  subgraph Entrées
    CLI[CLI socle]
    UI[Console web]
    CI[CI GitHub Actions]
    AM[Alertmanager]
  end
  subgraph socle[socle — serveur sans état, N réplicas]
    API[API REST + authentification]
    ENG[Moteur : portes, approbations, planification]
    WRK[Workers : exécution, vérification, retour arrière]
    SCH[Ordonnanceur : sauvegardes, exercices, RPO, dérive]
  end
  DB[(MongoDB : opérations, releases, incidents, audit chaîné)]
  CLI --> API
  UI --> API
  CI --> API
  AM -->|webhook| API
  API --> ENG --> DB
  WRK --> DB
  SCH --> DB
  WRK -->|commit digest| GIT[(Dépôt GitOps)]
  GIT --> ARGO[Argo CD / Rollouts : EKS, AKS, GKE…]
  WRK -->|playbooks| ANS[Ansible : VMs RHEL]
  WRK -->|plan / apply| TF[Terraform / OpenTofu : clouds]
  WRK -->|restic, PBM, Velero| BK[(Stockage objet multi-fournisseurs)]
  WRK -->|PromQL| PROM[Prometheus]
```

Le cœur (`crates/socle-core`) est **pur** : il ne fait aucune entrée/sortie. Il
décrit le modèle, évalue les politiques et produit des plans déterministes.
Le crate `crates/socle` fournit les adaptateurs (stockage, exécuteur,
notifications, authentification) et les trois interfaces.

## Un seul circuit pour tous les changements

Déploiement, promotion, retour arrière, mise à l'échelle, plan et application
d'infrastructure, sauvegarde, restauration, exercice, correctifs et runbooks
sont tous des **opérations** qui suivent le même circuit :

```mermaid
stateDiagram-v2
  [*] --> Refusée: porte en échec
  [*] --> EnAttente: approbations requises
  [*] --> Planifiée: aucune approbation
  EnAttente --> Planifiée: quorum atteint (quatre yeux)
  EnAttente --> Refusée: refus motivé
  EnAttente --> Annulée: annulation ou délai d'approbation dépassé
  Planifiée --> Annulée: annulation
  Planifiée --> EnCours: réservée par un worker
  EnCours --> Planifiée: verrou occupé (nouvel essai)
  EnCours --> Réussie: exécution + vérification OK
  EnCours --> RetourArrière: échec ou interruption, puis compensation réussie
  EnCours --> Échec: échec ou interruption sans compensation possible
  EnCours --> Annulée: interruption avant la première étape
```

1. **Planification** : la requête est résolue (release, release en place,
   instantané, plan d'infrastructure approuvé) puis transformée en plan :
   étapes, vérifications, compensation, verrous. Le plan est **haché**.
2. **Portes** : sécurité (tests, vulnérabilités, signature, SBOM, secrets —
   jamais contournables) et processus (ticket, fenêtre, gel, incident en cours,
   maintenance, promotion — contournables par la procédure d'urgence, tracée).
3. **Approbations** : nombre fixé par la politique de l'environnement ; le
   demandeur ne peut jamais approuver sa propre opération ; une approbation
   porte sur l'empreinte exacte du plan. Une demande oubliée expire
   (`approval_timeout`).
4. **Exécution** : un worker réserve l'opération (bail renouvelé), revérifie
   l'intégrité du plan et les portes sensibles au temps, prend les verrous
   puis joue les étapes. Toutes les 2 s, il renouvelle le bail et regarde si une
   interruption est demandée ; l'étape est alors arrêtée avec tous ses processus.
5. **Vérification** : sonde HTTP et indicateur SLO (PromQL) après le changement.
6. **Compensation** : en cas d'échec, retour arrière automatique vers l'état
   connu et sain ; en production, ouverture d'un incident lié (sauf pour une
   interruption demandée et compensée).
7. **Clôture** : les étapes de nettoyage (levée des silences d'alerte, espace
   d'exercice) sont jouées quelle que soit l'issue.

## Redondances éliminées

| Avant | Après |
|---|---|
| EC2 RHEL + ECS + EKS créés pour la même application | EKS (Kubernetes) + EC2 RHEL ; ECS supprimé |
| RDS PostgreSQL **et** Aurora | Une seule base MongoDB : Amazon DocumentDB (PITR, multi-AZ) |
| Manifests bruts + chart Helm + Kustomize (3 noms) | Kustomize base/overlays GitOps, HPA intégré à la base |
| GitHub Actions + GitLab CI identiques | GitHub Actions, logique métier dans socle |
| `backup_rotate.sh`, `managed_backup.sh`, scripts deploy/rollback/health-check de Shinra | Politiques de sauvegarde socle (restic, Percona Backup for MongoDB, Velero) avec RPO/RTO et exercices |
| `hardening.yml` + `cis_benchmark.yml` + `cis_audit.sh` | Playbooks Ansible ; l'audit = mode contrôle (runbook `audit-cis-rhel`) |
| Kyverno + Gatekeeper (mêmes règles) | Kyverno seul (règles Gatekeeper portées) |
| ESO + Vault Agent Injector | External Secrets Operator, backend AWS Secrets Manager ou Vault |
| Deux `prometheus.yml`, Logstash, Envoy inutilisés | Une configuration de supervision (`observability/`) |
| `sed` du tag d'image en CI | Release immuable (digest) enregistrée avec ses preuves, déployée par socle |
| `null_resource` « notes » dans Terraform | Documentation (`docs/aws/architecture-notes.md`) |
| État Terraform local | Backend S3 chiffré et verrouillé par environnement |

## Sécurité (DevSecOps)

- **Chaîne d'approvisionnement** : une release est un digest immuable
  accompagné de preuves (tests, rapport Trivy, signature cosign vérifiée,
  SBOM CycloneDX attesté, provenance CI). Les portes de sécurité ne se
  contournent pas, même en urgence. On promeut le même digest de dev à prod.
- **Moindre privilège** : rôles `viewer`, `auditor`, `operator`, `deployer`,
  `approver`, `admin`, portés par des équipes et restreints par environnement
  et par service ; liaisons versionnées dans `socle.yaml`.
- **Exécution** : aucune commande ne passe par un shell ; liste blanche de
  programmes ; environnement filtré (les variables `SOCLE_*` ne sont jamais
  transmises) ; délais ; chemins confinés au dépôt ; secrets résolus au dernier
  moment et masqués dans les journaux.
- **API** : CSP stricte, `X-Frame-Options: DENY`, pas de détail d'erreur
  interne renvoyé au client (référence corrélée dans les journaux), limite de
  taille de requête, délais.
- **Traçabilité** : journal d'audit chaîné (SHA-256), écrit dans la même
  transaction que chaque changement d'état ; vérifiable et exportable.

## Haute disponibilité

- Réplicas sans état derrière un Service Kubernetes ; état dans MongoDB.
- Réservation des opérations par `findOneAndUpdate` atomique (statut
  `queued` → `running`) : une opération n'est exécutée que par un seul worker.
- Bail renouvelé pendant l'exécution ; à expiration (perte d'un réplica),
  l'opération est marquée en échec, jamais rejouée silencieusement. Le réplica
  qui perd son bail arrête ses processus et n'écrit plus rien.
- Notifications en file dans MongoDB : n'importe quel réplica reprend les envois
  en échec, dans l'ordre d'émission pour chaque canal.
- Verrous à durée limitée (par service, cible, stack, politique) : pas de
  changements concurrents sur la même ressource.
- Ordonnanceur actif sur un seul réplica (verrou `scheduler`).
- Chaînage de l'audit : le numéro de séquence est l'`_id` du document, deux
  transactions concurrentes ne peuvent pas sceller le même maillon (la perdante
  est rejouée).

## Conformité (ISO 27001 / SOC 2, benchmarks CIS)

`socle compliance --markdown` produit un dossier de preuves :

| Contrôle | Preuve produite par socle |
|---|---|
| A.8.32 / CC8.1 — gestion des changements | approbations par opération, quatre yeux, changements d'urgence listés |
| A.8.15 / CC7.2 — journalisation | intégrité de la chaîne d'audit vérifiée |
| A.8.13 / A1.2 — sauvegarde | RPO tenu, exercices à jour et dans le RTO |
| A.5.24–A.5.27 / CC7.4 — incidents | délais d'acquittement et de résolution, postmortems Sev1/Sev2 |
| A.5.15, A.5.18 / CC6.1–6.3 — accès | revue des équipes, rôles et jetons (expiration) |
| A.8.9, A.8.8 / CC7.1 — configuration et vulnérabilités | spécification versionnée, refus par les portes |

## Limites connues et suites

- Les zones d'accueil Azure, GCP, OVHcloud et Scaleway sont en place ; leur
  analyse Checkov reste non bloquante jusqu'au traitement des premiers écarts.
- L'exercice DocumentDB contrôle la connectivité du clone, pas encore une
  requête applicative.
- Agents d'exécution déportés (sites sans accès entrant) : non nécessaires à
  l'échelle ETI, prévus si le besoin apparaît.
