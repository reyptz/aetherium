variable "project_id" {
  description = "Projet GCP cible (fourni par TF_VAR_project_id)"
  type        = string
}

variable "project_name" {
  description = "Nom du projet (préfixe des ressources)"
  type        = string
  default     = "aetherium"
}

variable "environment" {
  description = "Environnement (dev, staging, prod)"
  type        = string
}

variable "region" {
  description = "Région GCP"
  type        = string
  default     = "europe-west9"
}

variable "subnet_cidr" {
  description = "Plage primaire du sous-réseau des nœuds"
  type        = string
  default     = "10.30.0.0/20"
}

variable "pods_cidr" {
  description = "Plage secondaire des pods"
  type        = string
  default     = "10.31.0.0/16"
}

variable "services_cidr" {
  description = "Plage secondaire des services"
  type        = string
  default     = "10.32.0.0/20"
}

variable "master_cidr" {
  description = "Plage /28 du plan de contrôle privé"
  type        = string
  default     = "172.16.30.0/28"
}

variable "api_authorized_cidrs" {
  description = "Plages autorisées à joindre le plan de contrôle : socle et administrateurs (TF_VAR_api_authorized_cidrs, obligatoire, jamais 0.0.0.0/0)"
  type        = list(string)
  sensitive   = true

  # Fail-closed, comme allowed_ssh_cidr côté AWS : pas de plan sans plages
  # explicitement restreintes.
  validation {
    condition = length(var.api_authorized_cidrs) > 0 && alltrue([
      for c in var.api_authorized_cidrs : can(cidrnetmask(c)) && try(tonumber(split("/", c)[1]) >= 24, false)
    ])
    error_message = "api_authorized_cidrs doit lister des CIDR IPv4 de /24 à /32 (ex: [\"1.2.3.4/32\"])."
  }
}

variable "node_machine_type" {
  description = "Type de machine des nœuds GKE"
  type        = string
  default     = "e2-standard-4"
}

variable "node_min" {
  description = "Nombre minimal de nœuds par zone"
  type        = number
  default     = 1
}

variable "node_max" {
  description = "Nombre maximal de nœuds par zone"
  type        = number
  default     = 3
}
