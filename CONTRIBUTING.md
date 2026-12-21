# Contribuer à Aetherium

Merci de votre intérêt ! Toute contribution compte : un ticket bien décrit, une
faute corrigée, un test ajouté ou une nouvelle fonctionnalité.

*English speakers: issues and pull requests in English are welcome.*

## Avant de commencer

- **Petite correction** (typo, doc, bug évident) : ouvrez directement une pull
  request.
- **Changement plus important** (nouvelle fonctionnalité, refonte, nouvelle
  dépendance) : ouvrez d'abord un ticket pour en discuter. Cela évite de
  travailler sur quelque chose qui ne sera pas fusionné.
- **Faille de sécurité** : ne l'ouvrez pas en ticket public, suivez
  [SECURITY.md](SECURITY.md).

Les tickets marqués `good first issue` sont choisis pour une première
contribution.

## Mettre en place l'environnement

| Sous-projet | Outils | Installer et vérifier |
|---|---|---|
| `aetherium-react/` | Node.js ≥ 20.19 | `npm ci && npm run lint && npm run build` |
| `aetherium-ops/aetherium-api/` | Rust ≥ 1.88 (`rustfmt`, `clippy`) | `cargo test --workspace` |
| `aetherium-crypto/` | Python ≥ 3.10 | `pip install -r requirements.txt && python -m pytest -q` |
| `aetherium-ops/infrastructure/` | Terraform 1.10, Ansible | `make cloud-validate ansible-syntax` (depuis `aetherium-ops/`) |

Pas besoin de tout installer : travaillez uniquement sur le sous-projet qui
vous intéresse. Le [README](README.md#démarrage-rapide) explique comment lancer
chaque partie.

## Les contrôles de la CI, en local

Une pull request doit passer les mêmes contrôles que la CI. Pour le
sous-projet modifié :

```bash
# Console
cd aetherium-react && npm run lint && npm run build

# Backend (identique à .github/workflows/socle.yml)
cd aetherium-ops/aetherium-api
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# Crypto
cd aetherium-crypto && python -m pytest -q

# Terraform (si modifié)
cd aetherium-ops/infrastructure/terraform/<cloud> && terraform fmt -check -recursive
```

Les tests PostgreSQL du backend sont optionnels en local : définissez
`SOCLE_TEST_POSTGRES_URL` pour les lancer, sinon la CI s'en charge.

## Proposer une pull request

1. Forkez le dépôt et créez une branche depuis `main`
   (`fix/…`, `feat/…`, `docs/…`).
2. Gardez la pull request centrée sur un seul sujet.
3. Ajoutez ou mettez à jour les tests quand le comportement change.
4. Mettez à jour la documentation concernée (README, `docs/`).
5. Remplissez le modèle de pull request.

### Messages de commit

Écrivez un titre court à l'impératif qui dit ce que fait le commit, par
exemple `socle: refuser une promotion sans ticket en prod`. Le préfixe du
sous-projet (`socle:`, `console:`, `crypto:`, `infra:`, `docs:`) aide à la
relecture.

## Règles propres au dépôt

- **Aucun secret** dans le dépôt : pas de clé, jeton, mot de passe réel ni
  fichier `.env`. Les valeurs d'exemple vont dans les `.env.example`, les
  secrets d'infrastructure dans `TF_VAR_*` ou un coffre.
- **Crypto** : toute modification du protocole doit mettre à jour la
  spécification du [README de aetherium-crypto](aetherium-crypto/README.md) et
  les tests. N'affaiblissez jamais le comportement « fail-closed » (refus de
  démarrer sans ML-KEM).
- **socle** : une nouvelle action doit passer par le circuit existant
  (portes → approbation → exécution → vérification) et écrire dans le journal
  d'audit.
- **Données de démo** : la console doit continuer de fonctionner en mode démo
  (`src/demo.js`) quand vous ajoutez un appel d'API.

## Code de conduite

Ce projet applique le [code de conduite](CODE_OF_CONDUCT.md). En participant,
vous vous engagez à le respecter.

## Licence

En contribuant, vous acceptez que votre contribution soit publiée sous la
[licence Apache 2.0](LICENSE) du projet.
