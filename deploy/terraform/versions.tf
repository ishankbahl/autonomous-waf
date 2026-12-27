# Runs `awaf watch` as one small Fargate task that can only read (2026-12-27)
terraform {
  required_version = ">= 1.9"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}
