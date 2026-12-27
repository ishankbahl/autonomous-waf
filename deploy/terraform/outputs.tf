# What you need to look at the task afterwards (2026-12-27)
output "log_group" {
  description = "Log group with what awaf prints, every message included. See it with: aws logs tail NAME --follow"
  value       = aws_cloudwatch_log_group.output.name
}

output "cluster" {
  description = "ECS cluster the task runs in."
  value       = aws_ecs_cluster.this.name
}

output "service" {
  description = "ECS service that keeps the task running."
  value       = aws_ecs_service.awaf.name
}

output "task_role_arn" {
  description = "The read-only role that awaf has. Give it kms:Decrypt in the key policy if a log bucket has its own key."
  value       = aws_iam_role.task.arn
}

output "security_group_id" {
  description = "Security group of the task. It has no inbound rule."
  value       = aws_security_group.task.id
}

output "file_system_id" {
  description = "EFS file system with what awaf remembers, or null when keep_state is false."
  value       = one(aws_efs_file_system.state[*].id)
}
