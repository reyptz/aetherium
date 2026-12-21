# Variables non sensibles de l'environnement dev (versionnées).
# Les valeurs sensibles (allowed_ssh_cidr, mots de passe) passent par
# TF_VAR_* ou le coffre de secrets, jamais par ce fichier.
environment       = "dev"
instance_type_app = "t3.small"
monthly_budget    = "100"
enable_waf        = false
enable_config     = false
