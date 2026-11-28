data "aws_caller_identity" "current" {}

data "aws_ssoadmin_instances" "main" {}

# ---------------------------------------------------------------------------
# Identity Center: JIT group, permission set, account assignment
# ---------------------------------------------------------------------------
resource "aws_identitystore_group" "jit" {
  identity_store_id = local.identity_store_id
  display_name      = var.jit_group_name
  description       = "Time-boxed access. Members are removed automatically after ${var.ttl_minutes} minutes."
}

resource "aws_ssoadmin_permission_set" "jit" {
  name             = "JIT-ReadOnly"
  description      = "Permission set granted through the JIT group"
  instance_arn     = local.instance_arn
  session_duration = "PT1H" # minimum allowed; bounds how long issued sessions outlive the membership
}

resource "aws_ssoadmin_managed_policy_attachment" "jit" {
  instance_arn       = local.instance_arn
  managed_policy_arn = var.permission_set_policy_arn
  permission_set_arn = aws_ssoadmin_permission_set.jit.arn
}

resource "aws_ssoadmin_account_assignment" "jit" {
  instance_arn       = local.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.jit.arn
  principal_id       = aws_identitystore_group.jit.group_id
  principal_type     = "GROUP"
  target_id          = var.target_account_id
  target_type        = "AWS_ACCOUNT"

  depends_on = [aws_ssoadmin_managed_policy_attachment.jit]
}

# ---------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------
resource "aws_sns_topic" "notifications" {
  name = "${local.name_prefix}-notifications"
  # Not encrypted with the AWS managed aws/sns key on purpose: EventBridge (tripwire rule)
  # cannot publish to topics encrypted with an AWS managed key. Use a customer managed
  # KMS key for production (see the article's hardening section).
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.notifications.arn
  protocol  = "email"
  endpoint  = var.notification_email
}

# ---------------------------------------------------------------------------
# Step Functions: verify -> notify -> wait -> revoke -> notify
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "sfn_trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["states.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = [local.state_machine_arn]
    }
  }
}

resource "aws_iam_role" "sfn" {
  name               = "${local.name_prefix}-sfn-role"
  assume_role_policy = data.aws_iam_policy_document.sfn_trust.json
}

data "aws_iam_policy_document" "sfn" {
  # The Identity Store authorizes membership calls against the store, the membership,
  # the user AND the group, and reports a denial as ResourceNotFoundException.
  statement {
    sid     = "ReadAnyMembership"
    actions = ["identitystore:DescribeGroupMembership"]
    resources = [
      local.identity_store_arn,
      "arn:aws:identitystore:::membership/*",
      "arn:aws:identitystore:::user/*",
      "arn:aws:identitystore:::group/*",
    ]
  }

  # Deletes are limited to memberships of the JIT group.
  statement {
    sid     = "RevokeJitMembershipOnly"
    actions = ["identitystore:DeleteGroupMembership"]
    resources = [
      local.identity_store_arn,
      "arn:aws:identitystore:::membership/*",
      "arn:aws:identitystore:::user/*",
      "arn:aws:identitystore:::group/${aws_identitystore_group.jit.group_id}",
    ]
  }

  statement {
    sid       = "ReadUserName"
    actions   = ["identitystore:DescribeUser"]
    resources = [local.identity_store_arn, "arn:aws:identitystore:::user/*"]
  }

  statement {
    sid       = "Notify"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.notifications.arn]
  }

  # Optional: end sessions issued before the revoke.
  dynamic "statement" {
    for_each = var.revoke_active_sessions ? [1] : []
    content {
      sid = "EndOlderSessions"
      actions = [
        "sso:PutInlinePolicyToPermissionSet",
        "sso:ProvisionPermissionSet",
        "sso:DescribePermissionSetProvisioningStatus",
      ]
      resources = [
        local.instance_arn,
        aws_ssoadmin_permission_set.jit.arn,
        "arn:aws:sso:::account/*",
      ]
    }
  }
}

resource "aws_iam_role_policy" "sfn" {
  name   = "${local.name_prefix}-sfn-policy"
  role   = aws_iam_role.sfn.id
  policy = data.aws_iam_policy_document.sfn.json
}

resource "aws_sfn_state_machine" "revoker" {
  name     = local.state_machine_name
  type     = "STANDARD"
  role_arn = aws_iam_role.sfn.arn

  definition = templatefile("${path.module}/../statemachine/jit-revoke.asl.json", {
    JitGroupId       = aws_identitystore_group.jit.group_id
    TopicArn         = aws_sns_topic.notifications.arn
    TtlMinutes       = var.ttl_minutes
    RevokeSessions   = tostring(var.revoke_active_sessions)
    InstanceArn      = local.instance_arn
    PermissionSetArn = aws_ssoadmin_permission_set.jit.arn
  })

  depends_on = [aws_iam_role_policy.sfn]
}

# ---------------------------------------------------------------------------
# EventBridge: start the workflow when someone joins the JIT group
# ---------------------------------------------------------------------------
resource "aws_cloudwatch_event_rule" "jit" {
  name        = local.jit_rule_name
  description = "Identity Store GroupMembership Created for the JIT group"

  event_pattern = jsonencode({
    source        = ["aws.identitystore"]
    "detail-type" = ["GroupMembership Created"]
    detail = {
      group = {
        id = [aws_identitystore_group.jit.group_id]
      }
    }
  })
}

data "aws_iam_policy_document" "events_trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.jit.arn]
    }
  }
}

resource "aws_iam_role" "events" {
  name               = "${local.name_prefix}-events-role"
  assume_role_policy = data.aws_iam_policy_document.events_trust.json
}

data "aws_iam_policy_document" "events" {
  statement {
    sid       = "StartRevoker"
    actions   = ["states:StartExecution"]
    resources = [aws_sfn_state_machine.revoker.arn]
  }
}

resource "aws_iam_role_policy" "events" {
  name   = "${local.name_prefix}-events-policy"
  role   = aws_iam_role.events.id
  policy = data.aws_iam_policy_document.events.json
}

resource "aws_cloudwatch_event_target" "jit" {
  rule     = aws_cloudwatch_event_rule.jit.name
  arn      = aws_sfn_state_machine.revoker.arn
  role_arn = aws_iam_role.events.arn
}

# ---------------------------------------------------------------------------
# Workflow alert: email when a revoker execution FAILS, TIMES OUT or is ABORTED.
# A stopped or failed execution means nobody removes the membership, so the
# user may keep access. Step Functions Standard sends these status-change events
# to the default bus by default.
# ---------------------------------------------------------------------------
resource "aws_cloudwatch_event_rule" "workflow_alert" {
  name        = local.alert_rule_name
  description = "Alert when a JIT revoker execution does not finish successfully"

  event_pattern = jsonencode({
    source        = ["aws.states"]
    "detail-type" = ["Step Functions Execution Status Change"]
    detail = {
      status          = ["FAILED", "TIMED_OUT", "ABORTED"]
      stateMachineArn = [aws_sfn_state_machine.revoker.arn]
    }
  })
}

resource "aws_cloudwatch_event_target" "workflow_alert" {
  rule = aws_cloudwatch_event_rule.workflow_alert.name
  arn  = aws_sns_topic.notifications.arn

  input_transformer {
    input_paths = {
      status    = "$.detail.status"
      execution = "$.detail.executionArn"
      error     = "$.detail.error"
      time      = "$.time"
    }
    input_template = "\"JIT WORKFLOW <status> (error: <error>) at <time>: <execution>. If this execution was handling a real grant, the user may STILL be in the JIT group. Check the group and remove them by hand. (A FAILED run with error NotAJitMembership is the forged-input check working.)\""
  }

  depends_on = [aws_sns_topic_policy.notifications]
}

# ---------------------------------------------------------------------------
# Topic policy: let the EventBridge rules (workflow alert, optional tripwire)
# publish. The Step Functions role publishes through its own IAM policy.
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "topic" {
  statement {
    sid       = "AllowJitEventBridgeRules"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.notifications.arn]

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values = concat(
        [aws_cloudwatch_event_rule.workflow_alert.arn],
        aws_cloudwatch_event_rule.tripwire[*].arn,
      )
    }
  }
}

resource "aws_sns_topic_policy" "notifications" {
  arn    = aws_sns_topic.notifications.arn
  policy = data.aws_iam_policy_document.topic.json
}

# ---------------------------------------------------------------------------
# Optional tripwire: alert when anyone is added to a standing privileged group
# ---------------------------------------------------------------------------
resource "aws_cloudwatch_event_rule" "tripwire" {
  count = local.enable_tripwire ? 1 : 0

  name        = local.tripwire_rule_name
  description = "Alert on new memberships in standing privileged groups"

  event_pattern = jsonencode({
    source        = ["aws.identitystore"]
    "detail-type" = ["GroupMembership Created"]
    detail = {
      group = {
        id = var.watched_group_ids
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "tripwire" {
  count = local.enable_tripwire ? 1 : 0

  rule = aws_cloudwatch_event_rule.tripwire[0].name
  arn  = aws_sns_topic.notifications.arn

  input_transformer {
    input_paths = {
      group = "$.detail.group.id"
      user  = "$.detail.member.user.id"
      time  = "$.time"
    }
    input_template = "\"TRIPWIRE: user ID <user> was added to watched privileged group <group> at <time>. This did not go through the JIT group.\""
  }

  depends_on = [aws_sns_topic_policy.notifications]
}
