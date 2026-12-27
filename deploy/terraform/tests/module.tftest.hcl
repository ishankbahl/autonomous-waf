# Plans the module against a made-up AWS, so no account is needed: terraform test (2026-12-27)
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }
  mock_data "aws_secretsmanager_secret" {
    defaults = {
      arn        = "arn:aws:secretsmanager:us-east-1:123456789012:secret:awaf/webhook-AbCdEf"
      kms_key_id = "alias/aws/secretsmanager"
    }
  }
  mock_data "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:us-east-1:123456789012:key/3f2b8a52-6c1d-4e7a-9b3c-5d8e7f6a1b2c" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/awaf" }
  }
  mock_resource "aws_efs_file_system" {
    defaults = { arn = "arn:aws:elasticfilesystem:us-east-1:123456789012:file-system/fs-0123456789abcdef0", id = "fs-0123456789abcdef0" }
  }
  mock_resource "aws_efs_access_point" {
    defaults = { arn = "arn:aws:elasticfilesystem:us-east-1:123456789012:access-point/fsap-0123456789abcdef0", id = "fsap-0123456789abcdef0" }
  }
}

variables {
  image               = "123456789012.dkr.ecr.us-east-1.amazonaws.com/awaf@sha256:0000000000000000000000000000000000000000000000000000000000000000"
  web_acl_arn         = "arn:aws:wafv2:us-east-1:123456789012:global/webacl/shop-acl/11111111-1111-1111-1111-111111111111"
  waf_log_bucket      = "aws-waf-logs-shop"
  access_log_bucket   = "shop-access-logs"
  webhook_secret_name = "awaf/webhook"
  vpc_id              = "vpc-00000000000000000"
  subnet_ids          = ["subnet-00000000000000000", "subnet-00000000000000001"]
}

run "the_usual_settings" {
  assert {
    condition     = alltrue([for c in jsondecode(aws_ecs_task_definition.awaf.container_definitions) : c.readonlyRootFilesystem && c.user == "10001:10001" && !c.privileged && c.linuxParameters.capabilities.drop == ["ALL"]])
    error_message = "The container must run as an ordinary user with a read-only disk."
  }
  assert {
    condition     = !can(jsondecode(aws_ecs_task_definition.awaf.container_definitions)[0].portMappings)
    error_message = "The task must open no port."
  }
  assert {
    condition     = jsondecode(aws_ecs_task_definition.awaf.container_definitions)[0].secrets == [{ name = "AWAF_WEBHOOK_URL", valueFrom = "arn:aws:secretsmanager:us-east-1:123456789012:secret:awaf/webhook-AbCdEf" }]
    error_message = "The web address must come from the secret."
  }
  assert {
    condition     = toset(flatten([for s in jsondecode(aws_iam_role_policy.read.policy).Statement : s.Resource if contains(flatten([s.Action]), "s3:GetObject")])) == toset(["arn:aws:s3:::aws-waf-logs-shop/*", "arn:aws:s3:::shop-access-logs/*"])
    error_message = "Only the two log buckets may be read."
  }
  assert {
    condition     = length(aws_iam_role_policy.log_keys) == 0 && length(aws_iam_role_policy.secret_key) == 0 && length(aws_iam_role_policy.pull) == 1
    error_message = "Rights to keys are only given when there are keys."
  }
  assert {
    condition     = aws_efs_file_system.state[0].encrypted && length(aws_efs_mount_target.state) == 2 && aws_vpc_security_group_ingress_rule.state[0].referenced_security_group_id == aws_security_group.task.id
    error_message = "The saved state must be encrypted, and open to the task only."
  }
  assert {
    condition     = aws_ecs_service.awaf.desired_count == 1 && aws_ecs_service.awaf.deployment_maximum_percent == 100 && !aws_ecs_service.awaf.enable_execute_command
    error_message = "Two tasks must never run at once, and nobody may open a shell in the task."
  }
  assert {
    condition     = aws_cloudwatch_log_group.output.retention_in_days == 30
    error_message = "What awaf prints must not be kept for ever."
  }
  assert {
    condition     = aws_cloudwatch_log_group.output.kms_key_id == null
    error_message = "Without a key of your own, the output must use the key AWS holds."
  }
}

run "the_state_and_the_output_use_your_own_key" {
  variables {
    kms_key_arn = "arn:aws:kms:us-east-1:123456789012:key/33333333-3333-3333-3333-333333333333"
  }
  assert {
    condition     = aws_efs_file_system.state[0].encrypted && aws_efs_file_system.state[0].kms_key_id == var.kms_key_arn && aws_cloudwatch_log_group.output.kms_key_id == var.kms_key_arn
    error_message = "The saved state and the output must both use the key you name."
  }
  assert {
    condition     = length(aws_iam_role_policy.log_keys) == 0 && length(aws_iam_role_policy.secret_key) == 0
    error_message = "Your own key must give neither role more rights."
  }
}

run "a_key_that_is_not_a_full_arn_is_refused" {
  command = plan
  variables {
    kms_key_arn = "alias/my-key"
  }
  expect_failures = [var.kms_key_arn]
}

run "own_keys_slack_and_no_access_logs" {
  variables {
    access_log_bucket = null
    keep_state        = false
    webhook_kind      = "slack"
    site              = "shop.example.com"
    log_kms_key_arns  = ["arn:aws:kms:us-east-1:123456789012:key/22222222-2222-2222-2222-222222222222"]
    image             = "registry.example.com/awaf@sha256:0000000000000000000000000000000000000000000000000000000000000000"
  }
  override_data {
    target = data.aws_secretsmanager_secret.webhook
    values = {
      arn        = "arn:aws:secretsmanager:us-east-1:123456789012:secret:awaf/webhook-AbCdEf"
      kms_key_id = "3f2b8a52-6c1d-4e7a-9b3c-5d8e7f6a1b2c"
    }
  }
  assert {
    condition     = jsondecode(aws_iam_role_policy.secret_key[0].policy).Statement[0].Resource == "arn:aws:kms:us-east-1:123456789012:key/3f2b8a52-6c1d-4e7a-9b3c-5d8e7f6a1b2c"
    error_message = "The secret's own key must be named in full."
  }
  assert {
    condition     = jsondecode(aws_iam_role_policy.log_keys[0].policy).Statement[0].Resource == ["arn:aws:kms:us-east-1:123456789012:key/22222222-2222-2222-2222-222222222222"]
    error_message = "Only the named log keys may be used."
  }
  assert {
    condition     = length(aws_efs_file_system.state) == 0 && length(aws_iam_role_policy.pull) == 0 && output.file_system_id == null
    error_message = "Without saved state there is no file system, and other registries need no AWS rights."
  }
  assert {
    condition     = jsondecode(aws_ecs_task_definition.awaf.container_definitions)[0].secrets[0].name == "AWAF_SLACK_URL" && join(" ", slice(jsondecode(aws_ecs_task_definition.awaf.container_definitions)[0].command, 5, 7)) == "--site shop.example.com"
    error_message = "Slack and the site must reach awaf."
  }
}

run "a_web_address_is_refused_as_the_secret_name" {
  command = plan
  variables {
    webhook_secret_name = "https://hooks.example.com/services/T000/B000"
  }
  expect_failures = [var.webhook_secret_name]
}

run "an_image_without_a_digest_is_refused" {
  command = plan
  variables {
    image = "123456789012.dkr.ecr.us-east-1.amazonaws.com/awaf:latest"
  }
  expect_failures = [var.image]
}
