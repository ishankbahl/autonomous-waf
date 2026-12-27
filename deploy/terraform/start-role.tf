# The role ECS uses to start the task: pull the image, read the one secret, write awaf's own output (2026-12-27)
data "aws_caller_identity" "here" {}
data "aws_partition" "here" {}
data "aws_region" "here" {}

# Reads the secret's name, ARN and key only. The value never reaches Terraform or its state.
data "aws_secretsmanager_secret" "webhook" {
  name = var.webhook_secret_name
}

# A policy needs the key's full ARN, and a secret may name its key in other ways.
data "aws_kms_key" "secret" {
  count  = local.secret_own_key ? 1 : 0
  key_id = local.secret_key
}

locals {
  account   = data.aws_caller_identity.here.account_id
  partition = data.aws_partition.here.partition
  region    = data.aws_region.here.region

  # Only images in your own registry need rights to pull.
  ecr = try(regex("^(?P<account>[0-9]{12})\\.dkr\\.ecr\\.(?P<region>[a-z0-9-]+)\\.amazonaws\\.com[a-z.]*/(?P<repository>[^@:]+)", var.image), null)

  # AWS gives no key, or its own alias, when the secret uses the key that AWS holds.
  secret_key     = coalesce(data.aws_secretsmanager_secret.webhook.kms_key_id, "alias/aws/secretsmanager")
  secret_own_key = !endswith(local.secret_key, "alias/aws/secretsmanager")

  only_our_tasks = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Condition = {
        StringEquals = { "aws:SourceAccount" = local.account }
        ArnLike      = { "aws:SourceArn" = "arn:${local.partition}:ecs:${local.region}:${local.account}:*" }
      }
    }]
  })
}

resource "aws_iam_role" "start" {
  name               = "${var.name}-start"
  description        = "ECS starts the awaf task with this. awaf itself never has it."
  assume_role_policy = local.only_our_tasks
  tags               = var.tags
}

resource "aws_iam_role_policy" "start" {
  name = "start-the-task"
  role = aws_iam_role.start.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadTheWebhookAddress"
        Effect   = "Allow"
        Action   = "secretsmanager:GetSecretValue"
        Resource = data.aws_secretsmanager_secret.webhook.arn
      },
      {
        Sid      = "WriteOwnOutput"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "arn:${local.partition}:logs:${local.region}:${local.account}:log-group:${local.log_group}:*"
      },
    ]
  })
}

# Only made when the secret has a key of its own.
resource "aws_iam_role_policy" "secret_key" {
  count = local.secret_own_key ? 1 : 0
  name  = "decrypt-the-secret"
  role  = aws_iam_role.start.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DecryptTheSecret"
      Effect    = "Allow"
      Action    = "kms:Decrypt"
      Resource  = data.aws_kms_key.secret[0].arn
      Condition = { StringEquals = { "kms:ViaService" = "secretsmanager.${local.region}.amazonaws.com" } }
    }]
  })
}

# Only made when the image is in a private AWS registry (ECR).
resource "aws_iam_role_policy" "pull" {
  # checkov:skip=CKV_AWS_355:AWS only accepts "*" for ecr:GetAuthorizationToken. It signs in to registries and gives no rights to an image.
  count = local.ecr == null ? 0 : 1
  name  = "pull-the-image"
  role  = aws_iam_role.start.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "PullTheImage"
        Effect   = "Allow"
        Action   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
        Resource = "arn:${local.partition}:ecr:${local.ecr.region}:${local.ecr.account}:repository/${local.ecr.repository}"
      },
      {
        Sid      = "SignInToTheRegistry"
        Effect   = "Allow"
        Action   = "ecr:GetAuthorizationToken"
        Resource = "*"
      },
    ]
  })
}
