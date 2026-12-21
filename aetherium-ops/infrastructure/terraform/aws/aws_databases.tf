# ---------------------------------------------------------------------------
# AWS Solutions Architect Professional — DocumentDB, DynamoDB, ElastiCache
# ---------------------------------------------------------------------------

# Base applicative : Amazon DocumentDB (API compatible MongoDB), multi-AZ.
# TLS obligatoire, journal d'audit et requêtes lentes exportés vers CloudWatch.
resource "aws_docdb_cluster_parameter_group" "docdb" {
  name   = "${var.project_name}-docdb-${var.environment}"
  family = "docdb5.0"

  parameter {
    name  = "tls"
    value = "enabled"
  }

  parameter {
    name  = "audit_logs"
    value = "enabled"
  }

  parameter {
    name  = "profiler"
    value = "enabled"
  }

  parameter {
    name  = "profiler_threshold_ms"
    value = "1000"
  }
}

resource "aws_docdb_subnet_group" "main" {
  name       = "${var.project_name}-docdb-subnet-group-${var.environment}"
  subnet_ids = aws_subnet.private[*].id

  tags = {
    Name = "${var.project_name}-docdb-subnet-group"
  }
}

resource "aws_docdb_cluster" "main" {
  cluster_identifier              = "${var.project_name}-docdb-${var.environment}"
  engine                          = "docdb"
  engine_version                  = "5.0.0"
  master_username                 = "dbadmin"
  master_password                 = local.db_password
  db_subnet_group_name            = aws_docdb_subnet_group.main.name
  vpc_security_group_ids          = [aws_security_group.internal.id]
  db_cluster_parameter_group_name = aws_docdb_cluster_parameter_group.docdb.name
  storage_encrypted               = true
  kms_key_id                      = aws_kms_key.platform.arn
  # Restauration à un instant donné sur toute la fenêtre de rétention.
  backup_retention_period         = 7
  preferred_backup_window         = "02:00-03:00"
  skip_final_snapshot             = true
  deletion_protection             = var.environment == "prod"
  enabled_cloudwatch_logs_exports = ["audit", "profiler"]
}

resource "aws_docdb_cluster_instance" "main" {
  count                       = 2
  identifier                  = "${var.project_name}-docdb-${count.index + 1}-${var.environment}"
  cluster_identifier          = aws_docdb_cluster.main.id
  instance_class              = "db.t3.medium"
  auto_minor_version_upgrade  = true
  enable_performance_insights = true
}

# DynamoDB table
resource "aws_dynamodb_table" "app_sessions" {
  name         = "${var.project_name}-sessions-${var.environment}"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "session_id"

  attribute {
    name = "session_id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.platform.arn
  }

  tags = {
    Name = "${var.project_name}-sessions"
  }
}

# ElastiCache Redis subnet group
resource "aws_elasticache_subnet_group" "redis" {
  name       = "${var.project_name}-redis-subnet-${var.environment}"
  subnet_ids = aws_subnet.private[*].id
}

# Auth token Redis (le chiffrement en transit exige un token côté client de toute façon).
resource "random_password" "redis_auth" {
  length  = 32
  special = false # certains clients Redis rejettent les caractères spéciaux dans l'AUTH
}

locals {
  redis_auth_token = var.redis_auth_token != "" ? var.redis_auth_token : random_password.redis_auth.result
}

# ElastiCache Redis cluster
resource "aws_elasticache_replication_group" "redis" {
  replication_group_id       = "${var.project_name}-redis-${var.environment}"
  description                = "Redis cluster for application caching"
  engine                     = "redis"
  engine_version             = "7.1"
  node_type                  = "cache.t3.micro"
  num_cache_clusters         = 2
  automatic_failover_enabled = true
  multi_az_enabled           = true
  subnet_group_name          = aws_elasticache_subnet_group.redis.name
  security_group_ids         = [aws_security_group.internal.id]
  at_rest_encryption_enabled = true
  transit_encryption_enabled = true
  kms_key_id                 = aws_kms_key.platform.arn
  auth_token                 = local.redis_auth_token

  tags = {
    Name = "${var.project_name}-redis"
  }
}

# ---------------------------------------------------------------------------
# AWS Backup : sauvegarde quotidienne de DocumentDB (en complément du PITR
# continu, RPO <= 5 min). Les sauvegardes des VMs et de Kubernetes, les exercices de
# restauration et le suivi RPO/RTO sont pilotés par socle (socle.yaml).
# ---------------------------------------------------------------------------
resource "aws_backup_vault" "main" {
  name        = "${var.project_name}-vault-${var.environment}"
  kms_key_arn = aws_kms_key.platform.arn
}

resource "aws_backup_plan" "databases" {
  name = "${var.project_name}-db-backup-${var.environment}"

  rule {
    rule_name         = "daily"
    target_vault_name = aws_backup_vault.main.name
    schedule          = "cron(0 3 * * ? *)"

    lifecycle {
      delete_after = 35
    }
  }
}

resource "aws_iam_role" "backup" {
  name = "${var.project_name}-backup-${var.environment}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "backup.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "backup" {
  role       = aws_iam_role.backup.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"
}

resource "aws_backup_selection" "databases" {
  name         = "${var.project_name}-db-selection-${var.environment}"
  iam_role_arn = aws_iam_role.backup.arn
  plan_id      = aws_backup_plan.databases.id

  resources = [
    aws_docdb_cluster.main.arn,
  ]
}
