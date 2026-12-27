# The smallest use of the module: fill in the values marked CHANGE (2026-12-27)
terraform {
  required_version = ">= 1.9"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = "us-east-1" # CHANGE to the region you want awaf to run in
}

module "awaf" {
  source = "../.."

  # CHANGE: your own image with its digest. deploy/terraform/README.md shows how to build and push it.
  image = "123456789012.dkr.ecr.us-east-1.amazonaws.com/awaf@sha256:0000000000000000000000000000000000000000000000000000000000000000"

  # CHANGE: the web ACL and the buckets its logs are in. `awaf permissions` and the AWS console show them.
  web_acl_arn       = "arn:aws:wafv2:us-east-1:123456789012:global/webacl/shop-acl/11111111-1111-1111-1111-111111111111"
  waf_log_bucket    = "aws-waf-logs-shop"
  access_log_bucket = "shop-access-logs"

  # CHANGE: the name of the secret, not the web address in it.
  webhook_secret_name = "awaf/webhook"
  webhook_kind        = "webhook"

  # CHANGE: where the task runs.
  vpc_id     = "vpc-00000000000000000"
  subnet_ids = ["subnet-00000000000000000"]
}

output "log_group" {
  value = module.awaf.log_group
}
