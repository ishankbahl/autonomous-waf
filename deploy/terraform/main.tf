# The log group, the network rules and the one task (2026-12-27)
locals {
  log_group = "/awaf/${var.name}"
  webhook_setting = {
    webhook = "AWAF_WEBHOOK_URL"
    slack   = "AWAF_SLACK_URL"
  }
}

resource "aws_cloudwatch_log_group" "output" {
  # checkov:skip=CKV_AWS_158:Always encrypted, with a key AWS holds unless you name your own in kms_key_arn. A key of your own costs more.
  # checkov:skip=CKV_AWS_338:Kept 30 days unless you ask for more. It holds what awaf prints, with every message in full, and not your WAF logs.
  name              = local.log_group
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
  tags              = var.tags
}

resource "aws_security_group" "task" {
  name        = "${var.name}-task"
  description = "awaf: nothing may connect in"
  vpc_id      = var.vpc_id
  tags        = merge(var.tags, { Name = "${var.name}-task" })
}

resource "aws_vpc_security_group_egress_rule" "https" {
  security_group_id = aws_security_group.task.id
  description       = "HTTPS to AWS and to your message address"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
  tags              = var.tags
}

resource "aws_ecs_cluster" "this" {
  # checkov:skip=CKV_AWS_65:Container Insights costs extra each month. The health check and the daily message show whether awaf runs.
  name = var.name
  tags = var.tags
}

resource "aws_ecs_task_definition" "awaf" {
  family                   = var.name
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = var.cpu
  memory                   = var.memory
  task_role_arn            = aws_iam_role.task.arn
  execution_role_arn       = aws_iam_role.start.arn
  tags                     = var.tags

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = var.cpu_architecture
  }

  container_definitions = jsonencode([{
    name      = "awaf"
    image     = var.image
    essential = true
    command   = concat(["watch", "--yes", "--no-ai", "--firewall", var.web_acl_arn], var.site == null ? [] : ["--site", var.site], ["--log", var.log_form])

    user                   = "10001:10001"
    privileged             = false
    readonlyRootFilesystem = true
    linuxParameters        = { capabilities = { drop = ["ALL"] } }

    environment = [{ name = "AWS_DEFAULT_REGION", value = local.region }]
    secrets     = [{ name = local.webhook_setting[var.webhook_kind], valueFrom = data.aws_secretsmanager_secret.webhook.arn }]

    mountPoints = [
      { sourceVolume = "data", containerPath = "/data", readOnly = false },
      { sourceVolume = "tmp", containerPath = "/tmp", readOnly = false },
    ]

    healthCheck = {
      command     = ["CMD", "/opt/awaf/bin/awaf", "health", "--running"]
      interval    = 300
      timeout     = 20
      retries     = 3
      startPeriod = 300
    }
    stopTimeout = 60

    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.output.name
        awslogs-region        = local.region
        awslogs-stream-prefix = "awaf"
      }
    }
  }])

  volume {
    name = "tmp"
  }

  volume {
    name = "data"
    dynamic "efs_volume_configuration" {
      for_each = var.keep_state ? [1] : []
      content {
        file_system_id     = aws_efs_file_system.state[0].id
        transit_encryption = "ENABLED"
        authorization_config {
          access_point_id = aws_efs_access_point.state[0].id
          iam             = "DISABLED"
        }
      }
    }
  }
}

resource "aws_ecs_service" "awaf" {
  # checkov:skip=CKV_AWS_333:A public subnet needs a public address to reach AWS without a NAT gateway. No port is open; set assign_public_ip to false in a private subnet.
  name                   = var.name
  cluster                = aws_ecs_cluster.this.id
  task_definition        = aws_ecs_task_definition.awaf.arn
  launch_type            = "FARGATE"
  enable_execute_command = false
  propagate_tags         = "SERVICE"
  tags                   = var.tags

  # The old task stops before the new one starts, as two must never write the same state.
  desired_count                      = 1
  deployment_minimum_healthy_percent = 0
  deployment_maximum_percent         = 100

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  network_configuration {
    subnets          = var.subnet_ids
    security_groups  = [aws_security_group.task.id]
    assign_public_ip = var.assign_public_ip
  }

  depends_on = [aws_efs_mount_target.state, aws_iam_role_policy.start, aws_iam_role_policy.read]
}
