# Kyverno Policies

Policies Kubernetes plus simples et YAML-friendly.

## Installation

```bash
kubectl apply -f https://github.com/kyverno/kyverno/releases/download/v1.11.0/install.yaml
kubectl apply -f gitops/cluster/policies/
```

## Policies

Les trois premières ignorent les namespaces de plateforme (`exclude`) : adaptez
cette liste à votre cluster avant de les appliquer.

- `require-labels.yaml` — Exige les labels `app` et `team`.
- `require-resources.yaml` — Exige les `resources.requests` et `resources.limits`.
- `restrict-image-registries.yaml` — N'autorise que les registres approuvés.
- `disallow-latest-tag.yaml` — Interdit le tag `latest` et les images sans tag.
- `disallow-privileged-and-host-namespaces.yaml` — Interdit les conteneurs privilégiés et le partage des espaces de noms de l'hôte (reprise des contraintes Gatekeeper).
