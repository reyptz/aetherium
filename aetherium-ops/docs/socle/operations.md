# socle — guide d'exploitation

## 1. Installation

### Poste de travail (lab, mode local)

```bash
make socle-build                       # binaire : aetherium-api/target/release/socle
socle validate                          # contrôle complet de socle.yaml
socle --local status                    # moteur embarqué, MongoDB local (make mongo-up)
```

Le mode `--local` exécute exactement le même moteur, directement sur la base MongoDB.
Il convient au lab et à la CI. Les opérations soumises à approbation exigent le
serveur, car le demandeur ne peut pas s'approuver lui-même.

### Serveur (production, haute disponibilité)

1. **Amorçage de l'état Terraform** (une fois) : créer le bucket S3
   `aetherium-tfstate`, versionné, chiffré KMS, accès public bloqué.
   Les fichiers `infrastructure/terraform/aws/backend/<env>.hcl` y pointent.
2. **Base MongoDB** : 7 ou plus, en replica set (transactions), TLS imposé
   (`tls=true` dans l'URL), authentification par utilisateur dédié.
3. **Secrets Kubernetes** (via External Secrets Operator) dans le namespace
   `socle` : `socle-database` (clé `url`), `socle-git` (`id_ed25519`,
   `known_hosts` : clé de déploiement en écriture sur le dépôt), et en option
   `socle-notifications` (`SOCLE_SLACK_WEBHOOK`, `SOCLE_TEAMS_WEBHOOK`,
   `SOCLE_PAGERDUTY_KEY`).
4. **Identité cloud** par fédération, sans clé statique : IRSA (AWS),
   Workload Identity (Azure, GCP). Le compte de service `socle` porte les droits
   Terraform, Argo CD (lecture des Applications) et stockage de sauvegarde.
5. **Déploiement** : socle est embarqué dans `aetherium-api` — déployer l'image
   `aetherium-api` (docker-compose ou manifeste Kubernetes dédié) ; le moteur,
   ses workers et l'ordonnanceur démarrent avec le processus.
6. **Premier administrateur** (accès direct à la base, une fois) :
   ```bash
   SOCLE_DATABASE_URL=mongodb://… socle token create --bootstrap \
     --name amorcage --subject admin@exemple.fr --team platform --ttl 1d
   ```
   Configurez ensuite l'OIDC (`SOCLE_OIDC_ISSUER`, `SOCLE_OIDC_AUDIENCE`) ; les
   groupes du fournisseur d'identité sont mappés sur les équipes (`idp_groups`).
   Révoquez enfin le jeton d'amorçage.
7. **Jeton CI** : `socle token create --name ci --subject github:reyptz/aetherium --team ci --ttl 90d`,
   à enregistrer dans le secret GitHub `SOCLE_CI_TOKEN`, avec `SOCLE_URL` en
   variable du dépôt.

### Variables du serveur

| Variable | Rôle |
|---|---|
| `SOCLE_DATABASE_URL` | `mongodb://…` ou `mongodb+srv://…` (replica set requis) |
| `SOCLE_SPEC`, `SOCLE_REPO_ROOT` | spécification et dépôt de travail |
| `SOCLE_BIND`, `SOCLE_WORKERS`, `SOCLE_PUBLIC_URL` | écoute (`127.0.0.1:8080` par défaut, `0.0.0.0:8080` pour l'exposer), parallélisme, liens des notifications |
| `SOCLE_OIDC_ISSUER`, `SOCLE_OIDC_AUDIENCE`, `SOCLE_OIDC_GROUPS_CLAIM`, `SOCLE_OIDC_SUBJECT_CLAIM` | authentification SSO |
| `SOCLE_ALLOWED_PROGRAMS` | liste blanche des outils exécutables (serveur et mode `--local`) |
| `SOCLE_ENV_PASSTHROUGH` | préfixes de variables supplémentaires transmis aux outils |
| `SOCLE_SECRETS_KEY` ou `SOCLE_SECRETS_KEY_FILE` | clé du coffre des entrées de stack (32 octets en hexadécimal ou base64) ; dans la passerelle : `AETHERIUM_SOCLE_SECRETS_KEY` ou `AETHERIUM_SOCLE_SECRETS_KEY_FILE` (voir § 3) |
| `SOCLE_LOG`, `SOCLE_LOG_FORMAT=json` | niveau et format des journaux |
| `SOCLE_NO_SCHEDULER` | désactive l'ordonnanceur sur un réplica |

## 2. Livraison applicative

```bash
# La CI enregistre la release (digest + preuves) et la déploie en dev.
socle release list --service erp-app

# Promotion du même artefact : staging puis production.
socle promote erp-app -e staging --wait
socle promote erp-app -e prod --ticket CHG-1234 --reason "Livraison 1.4.0" --dry-run   # aperçu : plan + portes
socle promote erp-app -e prod --ticket CHG-1234 --reason "Livraison 1.4.0"
socle approve <id-operation> --comment "RAS"                                         # par une autre personne (sre)
socle ops logs <id-operation> --follow
```

En production, le canary est conduit par Argo Rollouts (paliers 10, 25, 50,
75 et 100 %, avec analyse). socle attend ensuite la convergence, vérifie la
santé puis le taux d'erreur (PromQL). En cas d'échec, il rétablit
automatiquement la release précédente et ouvre un incident.

```bash
socle rollback erp-app -e prod --reason "régression facturation"   # pré-approuvé, hors fenêtre autorisé
socle scale erp-app -e prod --min 4 --max 12 --ticket CHG-1240     # bornes HPA, dans les limites déclarées
socle env                                                          # versions en place, dérives GitOps
```

**Interrompre une opération** (demandeur ou administrateur) :

```bash
socle cancel <id-operation> --reason "mauvaise version"
```

Une opération en attente est annulée. Une opération en cours est interrompue :
l'étape en cours est arrêtée (30 s pour se terminer proprement, 5 min pour
Terraform), puis le retour arrière prévu par le plan est exécuté. Sans retour
arrière prévu (sauvegarde, correctifs, runbook, Terraform), l'opération finit en
échec avec la mention « aucun retour arrière » : vérifiez l'état réel. Une
écriture GitOps en cours va toujours à son terme. En mode `--local`, `Ctrl-C`
interrompt de la même façon ; un second `Ctrl-C` arrête tout sans retour arrière.

**Demandes oubliées** : une demande sans approbation expire après
`approval_timeout` (politique de l'environnement, 7 jours par défaut) et doit
être soumise à nouveau.

**Procédure d'urgence** (`--emergency`, motif obligatoire) : elle contourne
les portes de processus (fenêtre, gel, ticket, incident) si la politique
l'autorise. Une seule approbation reste nécessaire, et l'opération figure
dans le rapport de conformité pour revue a posteriori. Les portes de sécurité
ne se contournent jamais.

## 3. Infrastructure multi-cloud

```bash
socle infra plan aws-core -e prod                         # calcule et empreinte le plan
socle ops show <id-plan>                                  # ressources modifiées
socle infra apply aws-core -e prod --plan-op <id-plan> --ticket CHG-1300
```

L'application recalcule le plan et le compare à l'empreinte approuvée. Si
l'infrastructure a changé entre-temps, elle refuse de s'exécuter. Une détection
de dérive (`drift_check: 24h`) lance des plans planifiés et notifie
`drift.detected`.

Stacks déclarées dans `socle.yaml` (même convention : `env/<env>.tfvars`
versionné sans secret, `backend/<env>.hcl` pour l'état distant verrouillé) :

| Stack | Dossier | Rôle | Environnements |
|---|---|---|---|
| `aws-core` | `infrastructure/terraform/aws` | Production principale (VPC, EKS, RHEL EC2, DocumentDB) | dev, staging, prod |
| `azure-dr` | `infrastructure/terraform/azure` | Reprise d'activité (AKS, VMs RHEL optionnelles) | prod |
| `gcp-preview` | `infrastructure/terraform/gcp` | GKE privé, environnements éphémères et analytique | dev |
| `ovh-backup` | `infrastructure/terraform/ovh` | Copies de sauvegarde souveraines, Managed Kubernetes (prod) | prod |
| `scaleway-backup` | `infrastructure/terraform/scaleway` | Seconde copie souveraine, Kapsule (prod) | prod |

Identifiants (jamais versionnés, fédérés de préférence) : `TF_VAR_subscription_id`
+ Workload Identity (Azure), `TF_VAR_project_id` + Workload Identity (GCP),
`TF_VAR_service_name` + `OVH_*` (OVHcloud), `SCW_*` (Scaleway). Azure et GCP
exigent aussi `TF_VAR_api_authorized_cidrs` : les plages (de /24 à /32) qui
joignent l'API Kubernetes, celle de socle comprise, par exemple
`export TF_VAR_api_authorized_cidrs='["203.0.113.10/32"]'`. Ces valeurs peuvent
aussi être saisies dans la console (voir ci-dessous). Sur Azure,
l'abonnement doit avoir la fonctionnalité `EncryptionAtHost` enregistrée
(chiffrement à l'hôte des nœuds AKS et des VMs RHEL). Les états
distants se créent une fois hors Terraform (compte de stockage Azure, bucket
GCS, buckets S3 OVHcloud/Scaleway). Ajouter un fournisseur = déclarer ses
cibles et ses stacks dans `socle.yaml` ; aucun code n'est nécessaire.

### Variables et identifiants saisis dans la console

Chaque stack déclare dans `socle.yaml` les noms des entrées qu'elle attend,
jamais leurs valeurs :

```yaml
stacks:
  aws-core:
    variables:                 # transmises comme TF_VAR_<nom>
      allowed_ssh_cidr: { required: true, description: "Plage CIDR du bastion" }
    credentials:               # transmises sous leur nom (AWS_, ARM_, GOOGLE_, OVH_, SCW_…)
      AWS_SECRET_ACCESS_KEY: { description: "Secret de la clé d'accès IAM" }
      GOOGLE_CREDENTIALS: { multiline: true }   # contenu JSON sur plusieurs lignes
```

Un administrateur de l'environnement les saisit dans **Socle → Variables**
(API : `PUT /stacks/<stack>/environments/<env>/inputs/<nom>`, corps
`{"value": "…"}`). socle chiffre chaque valeur en AES-256-GCM, avec une clé
dérivée par HKDF-SHA256 de `SOCLE_SECRETS_KEY`. La stack, l'environnement et le
nom de l'entrée sont liés au chiffré : une valeur copiée vers une autre entrée
ne se déchiffre pas. MongoDB (`socle_stack_inputs`) ne contient que ce chiffré.
La console et l'API n'en renvoient que l'état (enregistrée, fournie par le
serveur, à renseigner, à ressaisir), la version, l'auteur et la date. Le
journal d'audit trace `stack_input.set` et `stack_input.deleted`, sans valeur.

Le plan d'une opération ne porte que des références `socle:<stack>/<env>/<nom>`.
L'exécuteur les déchiffre au lancement de chaque commande Terraform et masque
les valeurs dans les journaux. Les identifiants vont à `init`, `plan` et
`apply`, les variables au seul `plan` (l'application reprend le plan approuvé).
Une entrée `required` absente du coffre et de l'environnement du serveur
bloque le plan par la porte `variables`. Une détection de dérive bloquée de la
sorte ne réessaie qu'à l'échéance suivante.

Ordre de priorité : une valeur du coffre l'emporte sur la variable de même nom
dans l'environnement du serveur. Côté Terraform, une valeur fixée dans
`env/<env>.tfvars` l'emporte sur `TF_VAR_<nom>` : n'y déclarez pas une
variable saisie dans la console. Supprimer une valeur rend la main à
l'environnement du serveur.

Clé du coffre :

```bash
openssl rand -hex 32 > /etc/socle/secrets.key && chmod 600 /etc/socle/secrets.key
export SOCLE_SECRETS_KEY_FILE=/etc/socle/secrets.key   # passerelle : AETHERIUM_SOCLE_SECRETS_KEY_FILE
```

Conservez-la dans le coffre de l'organisation et sauvegardez-la à part des
sauvegardes MongoDB : sans elle, les valeurs enregistrées sont perdues. Tous
les réplicas doivent partager la même clé. Sans clé, la console signale le
coffre non configuré et n'enregistre rien. Une clé invalide arrête le
démarrage. Pour changer de clé, démarrez avec la nouvelle : les entrées
passent à l'état « à ressaisir » (empreinte de clé différente) et les plans
restent bloqués jusqu'à une nouvelle saisie.

## 4. Sauvegardes, restaurations, exercices

```bash
socle backup status                                  # RPO tenu ? dernier exercice dans le RTO ?
socle backup run rhel-files -e prod
socle backup drill erp-k8s -e prod                   # restauration jetable, mesure du RTO
socle backup restore rhel-files -e prod --confirm prod --ticket CHG-1400              # à côté de l'existant
socle backup restore rhel-files -e prod --in-place --confirm prod --ticket CHG-1401   # écrase (approbation requise)
socle backup drill docdb-erp -e prod                 # restauration PITR DocumentDB mesurée, supprimée ensuite
```

**DocumentDB (`docdb-erp`)** : la base MongoDB de l'ERP tourne sur Amazon
DocumentDB (API compatible MongoDB). Son RPO repose sur le PITR natif. socle
le **vérifie** toutes les 10 minutes : l'action `check` de
`playbooks/docdb_pitr.yml` échoue si le dernier point restaurable a plus de
15 minutes, ce qui déclenche l'alerte et l'incident RPO. Chaque semaine,
l'exercice restaure le cluster au dernier instant restaurable dans un cluster
jetable, crée une instance de test, contrôle la connectivité puis supprime
tout ; sa durée est comparée au RTO d'une heure. La rétention quotidienne
reste assurée par AWS Backup (35 jours). Prérequis : l'identité de socle peut
créer et supprimer des clusters et instances DocumentDB `socle-drill-*` dans
le sous-réseau et les groupes de sécurité du cluster.

**MongoDB autogéré (source `mongodb`)** : pour un replica set sur VMs, la
source `{ kind: mongodb, target: <vm>, replica_set: <nom> }` s'appuie sur
Percona Backup for MongoDB (`playbooks/backup_mongodb.yml`). La capture
continue de l'oplog donne la restauration à un instant donné (en place
uniquement, avec approbation). L'exercice exige un `drill.target` distinct de
la production : un cluster jetable qui lit le même stockage PBM ; socle refuse
une spécification où l'exercice viserait la source.

L'ordonnanceur lance les sauvegardes à la cadence déclarée (`every`) et les
exercices (`drill.every`). `every` doit être plus courte que `rpo`, sinon la
spécification est refusée : l'âge d'une sauvegarde se compte depuis son début. Il ouvre un incident Sev2 si le RPO est dépassé en
production, et le résout dès que le RPO est de nouveau tenu.

Prérequis sur les hôtes (provisionnés hors socle, jamais transmis par lui) :
`/etc/socle/restic.password` et `/etc/socle/restic.env` (root, 0600), ainsi
que l'URI de connexion de PBM (`/etc/socle/pbm.uri`, utilisateur dédié) et
des agents `pbm-agent` configurés sur chaque nœud pour les politiques
`mongodb`. Les dépôts `copies` (OVHcloud, Scaleway) appliquent la
règle 3-2-1 chez un autre fournisseur. Activez le verrouillage d'objets (WORM)
sur les buckets de sauvegarde pour vous protéger des rançongiciels.

## 5. Incidents

```bash
socle incident open --title "API facturation en 5xx" --severity sev2 -e prod --service erp-app
socle incident ack <id> --note "pris en charge"
socle incident note <id> "rollback lancé"
socle incident resolve <id>
socle incident update <id> --root-cause "migration non rétrocompatible"
socle incident close <id>                    # Sev1/Sev2 : cause racine ou postmortem obligatoire
socle incident postmortem <id> > pm.md
```

Les alertes Alertmanager (`severity=critical|page`) ouvrent des incidents
dédupliqués et les résolvent automatiquement : voir
`observability/alertmanager.yml`. Un incident Sev2 ou plus grave ouvert
sur un environnement bloque les déploiements selon la politique (porte
« incidents »).

**Notifications** : elles sont enregistrées en base avant l'envoi. Un canal en
panne est réessayé après 30 s, puis de plus en plus rarement (une heure au plus),
pendant 24 h. Les métriques `socle_notifications{state="pending"}` et
`{state="abandoned"}` comptent les messages en attente et abandonnés. Un message
peut arriver deux fois après une coupure : le champ `id` des webhooks permet
d'écarter le doublon.

## 6. Maintenance et correctifs

```bash
socle maintenance start -e prod --duration 2h --reason "Montée de version EKS"   # gèle les déploiements, silence les alertes
socle maintenance end <id>
socle patch rhel-onprem -e prod --ticket CHG-1500     # dnf par lots, redémarrage si nécessaire, contrôle des services
socle runbook audit-cis-rhel -e prod                  # audit CIS en mode contrôle
```

## 7. Gouvernance

```bash
socle audit verify                       # intégrité de toute la chaîne
socle audit export --out audit.jsonl     # archivage (SIEM, WORM)
socle compliance --days 90 --markdown > preuves.md
socle token list                         # revue des jetons (expiration, dernier usage)
```

## 8. Dépannage

| Symptôme | Cause probable | Action |
|---|---|---|
| Opération refusée | une porte a échoué | `socle ops show <id>` liste chaque porte ; `--dry-run` pour tester avant soumission |
| « verrou occupé » | une autre opération modifie la même ressource | nouvel essai automatique toutes les 15 s |
| « spécification modifiée depuis la planification » | `socle.yaml` a changé (rechargement) | soumettre à nouveau l'opération |
| Opération en échec « perte du worker » | réplica arrêté pendant l'exécution | vérifier l'état réel puis relancer ; rien n'est rejoué automatiquement |
| « programme non autorisé » | outil hors liste blanche | ajuster `SOCLE_ALLOWED_PROGRAMS` (`AETHERIUM_SOCLE_PROGRAMS` dans aetherium-api) |
| « commit(s) local(aux) » à une étape GitOps | le dépôt de travail contient des commits non poussés | les pousser ou les retirer : socle ne publie jamais le travail d'autrui |
| « n'a rien vérifié » à une étape PromQL | la requête ne renvoie aucune donnée | corriger la requête ou la collecte ; ajouter `or vector(0)` si l'absence de série vaut zéro |
| Sonde HTTP en échec sur un 302 | les redirections ne sont pas suivies | sonder l'adresse finale |
| Notifications absentes | canal en panne ou secret introuvable | alerte `NotificationsSocleBloquees`, journal du serveur |
| Dérive GitOps signalée | overlay modifié hors socle | redéployer la release voulue avec socle (ou revenir sur le commit manuel) |

## 9. Suites prévues

- Rendre bloquants les scans Checkov des zones d'accueil Azure, GCP, OVHcloud
  et Scaleway (aujourd'hui en rapport non bloquant) après traitement des écarts.
- Contrôle applicatif (requête MongoDB) dans l'exercice DocumentDB, en plus de la connectivité.
