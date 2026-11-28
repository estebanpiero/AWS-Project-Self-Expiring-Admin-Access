locals {
  name_prefix       = "jit-admin"
  account_id        = data.aws_caller_identity.current.account_id
  identity_store_id = tolist(data.aws_ssoadmin_instances.main.identity_store_ids)[0]
  instance_arn      = tolist(data.aws_ssoadmin_instances.main.arns)[0]

  state_machine_name = "${local.name_prefix}-revoker"
  state_machine_arn  = "arn:aws:states:${var.aws_region}:${local.account_id}:stateMachine:${local.state_machine_name}"
  jit_rule_name      = "${local.name_prefix}-membership-created"
  tripwire_rule_name = "${local.name_prefix}-tripwire"
  alert_rule_name    = "${local.name_prefix}-workflow-alert"
  enable_tripwire    = length(var.watched_group_ids) > 0

  identity_store_arn = "arn:aws:identitystore::${local.account_id}:identitystore/${local.identity_store_id}"
}
