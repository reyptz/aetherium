# Makefile du lab Cloud / DevOps / RHEL
# Sous Windows : utiliser Git Bash, WSL ou installer make via choco.
#
# Les opérations de cycle de vie (déploiement, promotion, retour arrière,
# infrastructure, sauvegardes, correctifs, incidents) passent par socle :
# `make socle-help` ou `socle --help`. Les cibles ci-dessous couvrent la
# construction de l'outil, les contrôles locaux et le lab.

.PHONY: help api-bootstrap api-up mongo-up api-down api-logs socle-build socle-test socle-lint socle-validate socle-serve socle-help \
	monitoring-up monitoring-down ansible-deps ansible-site ansible-syntax security-audit \
	cloud-validate checkov sre-check sre-apply policies-kyverno scan-trivy gitops-render clean

SOCLE_MANIFEST := aetherium-api/Cargo.toml
SOCLE ?= aetherium-api/target/release/socle

help: ## Affiche l'aide
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-18s\033[0m %s\n", $$1, $$2}'

api-bootstrap: ## Crée un jeton PAT socle (alertmanager) dans le conteneur api
	@test -f .env || (echo "Copiez .env.example vers .env." && exit 1)
	@set -a; . ./.env; set +a; \
		docker compose exec api socle token create --bootstrap --local \
			--name alertmanager --subject alertmanager --team sre --ttl 365d --output json \
			--spec /repo/socle.yaml --database 'mongodb://mongodb:27017/aetherium?replicaSet=rs0' --repo-root /repo
	@echo "Copiez le 'secret' affiché dans SOCLE_TOKEN (.env) puis 'make api-up'."

api-up: ## Démarre tous les services derrière l'unique point d'entrée aetherium-api
	@test -f .env || (echo "Copiez .env.example vers .env puis renseignez GF_ADMIN_PASSWORD." && exit 1)
	@set -a; . ./.env; set +a; \
		mkdir -p observability/secrets; \
		touch observability/secrets/socle-token; \
		if [ -n "$${SOCLE_TOKEN:-}" ]; then printf '%s' "$$SOCLE_TOKEN" > observability/secrets/socle-token; fi; \
		docker compose up -d --build

mongo-up: ## Démarre seulement MongoDB (replica set, 127.0.0.1:27017) pour le développement local
	GF_ADMIN_PASSWORD=$${GF_ADMIN_PASSWORD:-inutilise} docker compose up -d --wait mongodb

api-down: ## Arrête la plateforme unifiée
	docker compose down

api-logs: ## Suit les logs de la plateforme unifiée
	docker compose logs -f

# ---------------------------------------------------------------
# socle — plan de contrôle du cycle de vie
# ---------------------------------------------------------------
socle-build: ## Compile socle (binaire optimisé, crate embarquée dans aetherium-api)
	cargo build --release --locked --manifest-path $(SOCLE_MANIFEST) -p socle

socle-test: ## Tests unitaires et d'intégration de socle
	cargo test --workspace --locked --manifest-path $(SOCLE_MANIFEST)

socle-lint: ## Formatage et lint strict (identiques à la CI)
	cargo fmt --all --check --manifest-path $(SOCLE_MANIFEST)
	cargo clippy --workspace --all-targets --locked --manifest-path $(SOCLE_MANIFEST) -- -D warnings

socle-validate: socle-build ## Valide socle.yaml (références croisées)
	$(SOCLE) validate --spec socle.yaml

socle-serve: socle-build ## Serveur local socle autonome (MongoDB local requis : make mongo-up)
	$(SOCLE) serve --bind 127.0.0.1:8080

socle-help: socle-build ## Aide de la CLI socle
	$(SOCLE) --help

# ---------------------------------------------------------------
# Monitoring local (Prometheus + Grafana)
# ---------------------------------------------------------------
monitoring-up: ## Demarre la stack monitoring
	docker compose -f observability/docker-compose.yml up -d

monitoring-down: ## Arrete la stack monitoring
	docker compose -f observability/docker-compose.yml down

# ---------------------------------------------------------------
# Ansible (RHEL)
# ---------------------------------------------------------------
ansible-deps: ## Installe les collections Ansible requises
	cd infrastructure/ansible && ansible-galaxy collection install -r requirements.yml

ansible-site: ## Lance le playbook Ansible principal (RHCSA + durcissement)
	cd infrastructure/ansible && ansible-playbook -i inventory/inventory.yml site.yml

ansible-syntax: ## Verifie la syntaxe de tous les playbooks
	cd infrastructure/ansible && for pb in site.yml playbooks/*.yml; do ansible-playbook -i inventory/inventory.yml --syntax-check $$pb || exit 1; done

security-audit: ## Audit CIS en mode controle (aucune modification ; ecart = tache changed)
	cd infrastructure/ansible && ansible-playbook -i inventory/inventory.yml --check --diff playbooks/cis_benchmark.yml playbooks/hardening.yml

# ---------------------------------------------------------------
# Infrastructure (validation locale ; plan/application via socle)
# ---------------------------------------------------------------
cloud-validate: ## Valide toutes les stacks Terraform (AWS, Azure, GCP, OVHcloud, Scaleway)
	for s in aws azure gcp ovh scaleway; do (cd infrastructure/terraform/$$s && terraform fmt -check -recursive && terraform init -backend=false -input=false && terraform validate) || exit 1; done

checkov: ## Scan de securite de toutes les stacks Terraform avec Checkov (bloquant, comme la CI)
	for s in aws azure gcp ovh scaleway; do checkov -d infrastructure/terraform/$$s --config-file infrastructure/terraform/$$s/.checkov.yaml || exit 1; done

# ---------------------------------------------------------------
# GitOps, SRE et politiques Kubernetes
# ---------------------------------------------------------------
gitops-render: ## Rend tous les overlays Kustomize (erreurs de manifests)
	for o in gitops/apps/erp/overlays/*/; do kubectl kustomize $$o > /dev/null || exit 1; done

sre-check: ## Verifie les regles Prometheus (SRE et socle)
	promtool check rules observability/rules/sre.yml observability/rules/socle.yml

# observability/rules/sre.yml est un fichier de regles Prometheus natif (pas un CRD
# PrometheusRule) : il est publie en ConfigMap, a monter dans rule_files.
sre-apply: ## Applique les regles Prometheus et le dashboard
	kubectl create configmap prometheus-rules-invoices --from-file=observability/rules/sre.yml -n monitoring --dry-run=client -o yaml | kubectl apply -f -
	kubectl create configmap grafana-dashboard-invoices --from-file=observability/dashboards/api-facturation.json -n monitoring --dry-run=client -o yaml | kubectl apply -f -

policies-kyverno: ## Applique les policies Kyverno (unique moteur d'admission)
	kubectl apply -f gitops/cluster/policies/

scan-trivy: ## Scan local avec Trivy (IMAGE=<ref>)
	trivy image --config security/trivy/trivy-config.yaml $(IMAGE)

# ---------------------------------------------------------------
# Nettoyage
# ---------------------------------------------------------------
clean: ## Supprime les fichiers temporaires
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name .terraform -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name '*.retry' -delete 2>/dev/null || true
	find . -type f -name '.socle-*.tfplan' -delete 2>/dev/null || true
