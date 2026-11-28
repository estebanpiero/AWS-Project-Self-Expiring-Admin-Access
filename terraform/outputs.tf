output "add_member_command" {
  description = "AWS CLI command to add a user to the JIT group (replace <USER_ID>)"
  value       = "aws identitystore create-group-membership --identity-store-id ${local.identity_store_id} --group-id ${aws_identitystore_group.jit.group_id} --member-id UserId=<USER_ID> --region ${var.aws_region}"
}

output "identity_store_id" {
  description = "Identity Store ID of the Identity Center instance"
  value       = local.identity_store_id
}

output "jit_group_id" {
  description = "Identity Store group ID of the JIT group"
  value       = aws_identitystore_group.jit.group_id
}

output "sns_topic_arn" {
  description = "SNS topic that receives grant/revoke/tripwire notifications"
  value       = aws_sns_topic.notifications.arn
}

output "state_machine_arn" {
  description = "ARN of the revoker state machine"
  value       = aws_sfn_state_machine.revoker.arn
}
