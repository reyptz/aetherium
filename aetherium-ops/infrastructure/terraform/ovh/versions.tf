terraform {
  required_version = ">= 1.10.0"

  required_providers {
    # La branche 1.x ne sait pas créer de bucket Object Storage. La stack est
    # validée avec la 2.27 (ressource ovh_cloud_storage_object_bucket).
    ovh = {
      source  = "ovh/ovh"
      version = "~> 2.27"
    }
  }

  # État distant sur l'Object Storage S3 d'OVHcloud (backend s3 compatible),
  # un fichier par environnement : backend/<env>.hcl.
  backend "s3" {}
}

# Identifiants : OVH_APPLICATION_KEY, OVH_APPLICATION_SECRET, OVH_CONSUMER_KEY
# (ou OAuth2 OVH_CLIENT_ID / OVH_CLIENT_SECRET), jamais dans le dépôt.
provider "ovh" {
  endpoint = "ovh-eu"
}
