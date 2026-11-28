variable "aws_region" {
  description = "Region where IAM Identity Center is enabled (its home Region)"
  type        = string
}

variable "jit_group_name" {
  description = "Display name of the Identity Center group that grants time-boxed access"
  type        = string
  default     = "JIT-Admins"
}

variable "notification_email" {
  description = "Email address subscribed to grant/revoke notifications (must confirm the SNS subscription)"
  type        = string
}

variable "permission_set_policy_arn" {
  description = "AWS managed policy attached to the JIT permission set. ReadOnlyAccess for the lab; swap for your real admin policy later"
  type        = string
  default     = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

variable "target_account_id" {
  description = "12-digit AWS account ID the JIT group gets access to (prefer a member account, not the management account)"
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.target_account_id))
    error_message = "target_account_id must be a 12-digit AWS account ID."
  }
}

variable "ttl_minutes" {
  description = "Minutes a user stays in the JIT group before automatic removal"
  type        = number
  default     = 60

  validation {
    condition     = var.ttl_minutes >= 1 && var.ttl_minutes <= 720
    error_message = "ttl_minutes must be between 1 and 720."
  }
}

variable "revoke_active_sessions" {
  description = "Optional. Also end sessions of the JIT permission set that were issued before the revoke (deny-older-sessions inline policy on the permission set). Ends ALL older sessions of that permission set, not just the removed user's"
  type        = bool
  default     = false
}

variable "watched_group_ids" {
  description = "Identity Store group IDs of standing privileged groups; any new membership triggers a tripwire alert. Empty list disables the tripwire"
  type        = list(string)
  default     = []
}
