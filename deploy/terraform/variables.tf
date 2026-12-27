# What you choose, with checks that stop common mistakes before anything is made (2026-12-27)
variable "name" {
  description = "Name for everything this module makes."
  type        = string
  default     = "awaf"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}$", var.name))
    error_message = "Use 2 to 31 small letters, digits and dashes, starting with a letter."
  }
}

variable "image" {
  description = "The container image, with its digest, for example 123456789012.dkr.ecr.us-east-1.amazonaws.com/awaf@sha256:... A tag alone can be moved to other code, so it is refused."
  type        = string
  validation {
    condition     = can(regex("^[^\\s@]+@sha256:[0-9a-f]{64}$", var.image))
    error_message = "End the image with @sha256: and its 64 characters."
  }
}

variable "web_acl_arn" {
  description = "ARN of the web ACL (the AWS firewall) whose logs are watched."
  type        = string
  validation {
    condition     = can(regex("^arn:[a-z-]+:wafv2:[a-z0-9-]+:[0-9]{12}:(global|regional)/webacl/[A-Za-z0-9_-]+/[A-Za-z0-9-]+$", var.web_acl_arn))
    error_message = "Use the full ARN, as in arn:aws:wafv2:us-east-1:123456789012:global/webacl/NAME/ID."
  }
}

variable "waf_log_bucket" {
  description = "Name of the S3 bucket that the web ACL saves its logs in. AWS makes these names start with aws-waf-logs-."
  type        = string
  validation {
    condition     = can(regex("^aws-waf-logs-[a-z0-9.-]{1,50}$", var.waf_log_bucket))
    error_message = "Give the bucket's name only. It starts with aws-waf-logs-."
  }
}

variable "access_log_bucket" {
  description = "Name of the S3 bucket with the access logs of CloudFront or the load balancer. Leave it out if there are none: awaf then works with the firewall logs alone."
  type        = string
  default     = null
  validation {
    condition     = var.access_log_bucket == null || can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.access_log_bucket))
    error_message = "Give the bucket's name only, without s3:// and without a folder."
  }
}

variable "log_kms_key_arns" {
  description = "ARNs of the KMS keys that encrypt the log buckets, if they have their own. Adds kms:Decrypt on these keys only."
  type        = list(string)
  default     = []
  validation {
    condition     = alltrue([for k in var.log_kms_key_arns : can(regex("^arn:[a-z-]+:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+$", k))])
    error_message = "Use full key ARNs, as in arn:aws:kms:us-east-1:123456789012:key/ID."
  }
}

variable "kms_key_arn" {
  description = "ARN of a KMS key of your own, to encrypt the saved state and awaf's output. Left out, both use keys that AWS holds. The key's policy must allow it first: see README.md. Changing this later makes a new, empty file system."
  type        = string
  default     = null
  validation {
    condition     = var.kms_key_arn == null || can(regex("^arn:[a-z-]+:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+$", var.kms_key_arn))
    error_message = "Use the full key ARN, as in arn:aws:kms:us-east-1:123456789012:key/ID."
  }
}

variable "site" {
  description = "Which site to watch, if the web ACL protects several. The same as `awaf watch --site`."
  type        = string
  default     = null
  validation {
    condition     = var.site == null || can(regex("^[A-Za-z0-9][A-Za-z0-9._:/-]{0,200}$", var.site))
    error_message = "Use letters, digits and . _ : / - only."
  }
}

variable "webhook_secret_name" {
  description = "Name of the Secrets Manager secret that holds the web address for messages, as plain text. Only its name is given here: Terraform never reads the address."
  type        = string
  validation {
    condition     = can(regex("^[A-Za-z0-9/_+=.@-]{1,512}$", var.webhook_secret_name))
    error_message = "Give the secret's name, not the web address itself."
  }
}

variable "webhook_kind" {
  description = "What the secret holds: \"webhook\" for any address that takes JSON, or \"slack\" for a Slack incoming webhook."
  type        = string
  default     = "webhook"
  validation {
    condition     = contains(["webhook", "slack"], var.webhook_kind)
    error_message = "Pick webhook or slack."
  }
}

variable "vpc_id" {
  description = "The network (VPC) to run in."
  type        = string
}

variable "subnet_ids" {
  description = "Subnets to run in, at most one in each availability zone. They need a way out to the internet."
  type        = list(string)
  validation {
    condition     = length(var.subnet_ids) > 0 && length(var.subnet_ids) == length(distinct(var.subnet_ids))
    error_message = "Give at least one subnet, and none twice."
  }
}

variable "assign_public_ip" {
  description = "Whether the task gets a public address. Needed in a public subnet to reach AWS; nothing can connect to it, as no port is open. Use false in private subnets that go out through a NAT gateway."
  type        = bool
  default     = true
}

variable "keep_state" {
  description = "Keep what awaf remembers on an encrypted EFS file system, so a restart goes on where it stopped. With false it is on the task's own disk: cheaper, but each restart copies a week of logs again and misses what happened while it was down."
  type        = bool
  default     = true
}

variable "cpu" {
  description = "Processor units for the task. 1024 is one processor."
  type        = number
  default     = 512
  validation {
    condition     = contains([512, 1024, 2048, 4096], var.cpu)
    error_message = "Pick 512, 1024, 2048 or 4096."
  }
}

variable "memory" {
  description = "Memory for the task in MiB. awaf gives its database half of this, and at most 4 GB. A busy site needs 8192 with cpu 1024 while awaf reads the first week."
  type        = number
  default     = 4096
  validation {
    condition     = var.memory >= 2048 && var.memory <= 30720 && var.memory % 1024 == 0
    error_message = "Pick 2048 to 30720, in steps of 1024."
  }
}

variable "cpu_architecture" {
  description = "X86_64 or ARM64. It must match the image. ARM64 costs about a fifth less."
  type        = string
  default     = "X86_64"
  validation {
    condition     = contains(["X86_64", "ARM64"], var.cpu_architecture)
    error_message = "Pick X86_64 or ARM64."
  }
}

variable "log_form" {
  description = "json: one JSON object per line, and each finding with its whole rule. text: plain lines, without findings."
  type        = string
  default     = "json"
  validation {
    condition     = contains(["json", "text"], var.log_form)
    error_message = "Pick json or text."
  }
}

variable "log_retention_days" {
  description = "How many days to keep what awaf prints. That includes every message in full, but not your WAF logs."
  type        = number
  default     = 30
  validation {
    condition     = contains([7, 14, 30, 60, 90, 120, 150, 180, 365, 400], var.log_retention_days)
    error_message = "Pick 7, 14, 30, 60, 90, 120, 150, 180, 365 or 400."
  }
}

variable "tags" {
  description = "Tags for everything this module makes."
  type        = map(string)
  default     = {}
}
