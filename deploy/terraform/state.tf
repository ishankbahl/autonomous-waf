# Encrypted storage for what awaf remembers between restarts (2026-12-27)
resource "aws_efs_file_system" "state" {
  # checkov:skip=CKV_AWS_184:Encrypted with the key AWS holds for EFS unless you name your own in kms_key_arn. A key of your own costs more.
  count           = var.keep_state ? 1 : 0
  encrypted       = true
  kms_key_id      = var.kms_key_arn
  throughput_mode = "bursting"
  tags            = merge(var.tags, { Name = "${var.name}-state" })
}

resource "aws_efs_access_point" "state" {
  count          = var.keep_state ? 1 : 0
  file_system_id = aws_efs_file_system.state[0].id
  tags           = merge(var.tags, { Name = "${var.name}-state" })

  posix_user {
    uid = 10001
    gid = 10001
  }

  root_directory {
    path = "/awaf"
    creation_info {
      owner_uid   = 10001
      owner_gid   = 10001
      permissions = "0700"
    }
  }
}

# The task role holds only what `awaf permissions --bucket NAME` prints, so access is limited here and by the network rule instead.
resource "aws_efs_file_system_policy" "state" {
  count          = var.keep_state ? 1 : 0
  file_system_id = aws_efs_file_system.state[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "OnlyThroughTheAccessPoint"
      Effect    = "Allow"
      Principal = { AWS = "*" }
      Action    = ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite"]
      Resource  = aws_efs_file_system.state[0].arn
      Condition = {
        StringEquals = { "elasticfilesystem:AccessPointArn" = aws_efs_access_point.state[0].arn }
        Bool = {
          "aws:SecureTransport"                      = "true"
          "elasticfilesystem:AccessedViaMountTarget" = "true"
        }
      }
    }]
  })
}

resource "aws_efs_mount_target" "state" {
  for_each        = var.keep_state ? toset(var.subnet_ids) : []
  file_system_id  = aws_efs_file_system.state[0].id
  subnet_id       = each.value
  security_groups = [aws_security_group.state[0].id]
}

resource "aws_security_group" "state" {
  count       = var.keep_state ? 1 : 0
  name        = "${var.name}-state"
  description = "awaf state: only the awaf task may connect"
  vpc_id      = var.vpc_id
  tags        = merge(var.tags, { Name = "${var.name}-state" })
}

resource "aws_vpc_security_group_ingress_rule" "state" {
  count                        = var.keep_state ? 1 : 0
  security_group_id            = aws_security_group.state[0].id
  referenced_security_group_id = aws_security_group.task.id
  description                  = "The awaf task reads and writes its state"
  ip_protocol                  = "tcp"
  from_port                    = 2049
  to_port                      = 2049
  tags                         = var.tags
}

resource "aws_vpc_security_group_egress_rule" "state" {
  count                        = var.keep_state ? 1 : 0
  security_group_id            = aws_security_group.task.id
  referenced_security_group_id = aws_security_group.state[0].id
  description                  = "The awaf task reads and writes its state"
  ip_protocol                  = "tcp"
  from_port                    = 2049
  to_port                      = 2049
  tags                         = var.tags
}
