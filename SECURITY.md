# Politique de sécurité

## Signaler une vulnérabilité

**N'ouvrez pas de ticket public** pour une faille de sécurité.

Utilisez le signalement privé de GitHub : onglet **Security** du dépôt, puis
**Report a vulnerability**
(<https://github.com/reyptz/aetherium/security/advisories/new>).

Indiquez si possible :

- le composant touché (`aetherium-api`/socle, Shinra, console, KEM,
  Terraform, Ansible…) et la version ou le commit ;
- les étapes pour reproduire, ou une preuve de concept ;
- l'impact que vous estimez.

Vous recevrez un accusé de réception sous 7 jours. Ce projet est maintenu
bénévolement : les délais de correction dépendent de la gravité, et vous serez
tenu informé. Si vous le souhaitez, vous serez crédité dans l'avis publié.

## Versions prises en charge

Seule la branche `main` reçoit des correctifs.

## Ce qu'il faut savoir avant de signaler

- **Configuration de développement.** Les fichiers `.env.example` fournissent
  un compte `admin` / `admin` et activent `AETHERIUM_DEV_INSECURE` ; le
  `docker-compose.yml` monte le socket Docker. Ces choix sont volontaires pour
  un usage local et sont documentés. En dehors de ce cadre, `aetherium-api`
  refuse de démarrer avec un secret absent, trop court ou d'exemple, et avec le
  compte d'exemple s'il écoute sur le réseau : contourner ces refus sans
  configuration explicite est une vulnérabilité.
- **KEM (`aetherium-crypto`).** C'est une implémentation de référence sans
  preuve formelle ni audit. Les attaques sur la construction sont les
  bienvenues, et peuvent être publiées en ticket ou en pull request (voir
  [SECURITY_FINDINGS.md](aetherium-crypto/SECURITY_FINDINGS.md) et
  `attacks/`), puisqu'aucun déploiement réel n'en dépend.
- **Shinra** exploite des honeypots : un honeypot qui se fait attaquer ne pose
  pas de problème. Une évasion vers l'hôte, elle, est une vulnérabilité.
