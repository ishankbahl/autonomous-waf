# The role awaf itself has. Its actions are exactly the ones `awaf permissions` prints; a test compares them (2026-12-27)
locals {
  log_buckets = [for b in compact([var.waf_log_bucket, var.access_log_bucket]) : "arn:${local.partition}:s3:::${b}"]
}

resource "aws_iam_role" "task" {
  name               = "${var.name}-task"
  description        = "awaf reads WAF logs and settings with this. It cannot change anything."
  assume_role_policy = local.only_our_tasks
  tags               = var.tags
}

resource "aws_iam_role_policy" "read" {
  # checkov:skip=CKV_AWS_355:AWS has no way to limit the actions in the Lists part to one resource. They only list settings.
  name = "read-logs-and-settings"
  role = aws_iam_role.task.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # AWS only accepts "*" as the resource for these.
        Sid    = "Lists"
        Effect = "Allow"
        Action = [
          "cloudfront:ListDistributionsByWebACLId",
          "elasticloadbalancing:DescribeLoadBalancerAttributes",
          "logs:DescribeDeliveries",
          "logs:DescribeDeliverySources",
          "wafv2:ListLoggingConfigurations",
          "wafv2:ListWebACLs",
        ]
        Resource = "*"
      },
      {
        Sid      = "SitesOfTheWebAcl"
        Effect   = "Allow"
        Action   = "wafv2:ListResourcesForWebACL"
        Resource = var.web_acl_arn
      },
      {
        Sid    = "WhereAccessLogsGo"
        Effect = "Allow"
        Action = ["cloudfront:GetDistributionConfig", "logs:GetDeliveryDestination"]
        Resource = [
          "arn:${local.partition}:cloudfront::${local.account}:distribution/*",
          "arn:${local.partition}:logs:*:${local.account}:delivery-destination:*",
        ]
      },
      {
        Sid      = "ListLogFiles"
        Effect   = "Allow"
        Action   = "s3:ListBucket"
        Resource = local.log_buckets
      },
      {
        Sid      = "ReadLogFiles"
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = [for b in local.log_buckets : "${b}/*"]
      },
      {
        Sid      = "ReadWafLogGroups"
        Effect   = "Allow"
        Action   = "logs:FilterLogEvents"
        Resource = "arn:${local.partition}:logs:*:${local.account}:log-group:aws-waf-logs-*"
      },
    ]
  })
}

# Only made when a log bucket has its own key, as `awaf permissions` says.
resource "aws_iam_role_policy" "log_keys" {
  count = length(var.log_kms_key_arns) > 0 ? 1 : 0
  name  = "decrypt-logs"
  role  = aws_iam_role.task.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Sid = "DecryptLogs", Effect = "Allow", Action = "kms:Decrypt", Resource = var.log_kms_key_arns }]
  })
}
