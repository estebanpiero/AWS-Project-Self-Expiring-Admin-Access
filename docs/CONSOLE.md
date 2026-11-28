# Console deployment guide (Option C)

Companion to the article *Admin access that removes itself*. Builds the same thing as the Terraform/CloudFormation code, one piece at a time in the AWS console. Run the article's Step 1 first so the shell variables exist.

Use this path if you want to see each part. Console labels change over time, so follow the intent if a button name differs.

**C1. Group, permission set, assignment** (IAM Identity Center console)
1. **Groups → Create group.** Name it `JIT-Admins` and leave it without members (this is the one group you create by hand only on the console path). Copy the **Group ID** into `JIT_GROUP_ID`.
2. **Permission sets → Create permission set → Predefined permission set → ReadOnlyAccess.**
   - Name: `JIT-ReadOnly`
   - **Session duration: 1 hour**. That's the [minimum](https://docs.aws.amazon.com/singlesignon/latest/userguide/howtosessionduration.html), and it matters later.
3. **AWS accounts →** select the target account **→ Assign users or groups → Groups →** `JIT-Admins` **→** `JIT-ReadOnly` **→ Submit.**

ReadOnlyAccess keeps the lab harmless. In real use, swap in the permission set you actually want to time-box.

**C2. SNS topic** (SNS console)
1. **Topics → Create topic → Standard**, named `jit-admin-notifications`. Leave encryption off for now (see hardening).
2. **Create subscription →** protocol **Email**, endpoint your address. Confirm it from your inbox.

**C3. Render the state machine definition.** The definition in `code/statemachine/jit-revoke.asl.json` has three placeholders. Fill them in locally:
```bash
sed -e "s|\${JitGroupId}|$JIT_GROUP_ID|g" \
    -e "s|\${TopicArn}|$TOPIC_ARN|g" \
    -e "s|\${TtlMinutes}|5|g" \
    code/statemachine/jit-revoke.asl.json > /tmp/jit-revoke.rendered.json
grep -c '\${' /tmp/jit-revoke.rendered.json   # expect 0
```

**C4. IAM role for Step Functions** (IAM console → **Roles → Create role → Custom trust policy**)

Trust policy:
```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Service": "states.amazonaws.com" },
    "Action": "sts:AssumeRole",
    "Condition": {
      "StringEquals": { "aws:SourceAccount": "<ACCOUNT_ID>" },
      "ArnLike": { "aws:SourceArn": "arn:aws:states:<REGION>:<ACCOUNT_ID>:stateMachine:jit-admin-revoker" }
    }
  }]
}
```
Skip the managed policies. Name the role `jit-admin-sfn-role`, then add this **inline policy** as `jit-admin-sfn-policy`:
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadAndRevokeMembership",
      "Effect": "Allow",
      "Action": ["identitystore:DescribeGroupMembership", "identitystore:DeleteGroupMembership"],
      "Resource": [
        "arn:aws:identitystore::<ACCOUNT_ID>:identitystore/<IDENTITY_STORE_ID>",
        "arn:aws:identitystore:::membership/*"
      ]
    },
    {
      "Sid": "ReadUserName",
      "Effect": "Allow",
      "Action": "identitystore:DescribeUser",
      "Resource": [
        "arn:aws:identitystore::<ACCOUNT_ID>:identitystore/<IDENTITY_STORE_ID>",
        "arn:aws:identitystore:::user/*"
      ]
    },
    {
      "Sid": "Notify",
      "Effect": "Allow",
      "Action": "sns:Publish",
      "Resource": "arn:aws:sns:<REGION>:<ACCOUNT_ID>:jit-admin-notifications"
    }
  ]
}
```
Resource ARN formats come from the [Identity Store service authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentitystore.html). Note that membership ARNs don't include the group ID, and there's no group condition key. That means IAM alone **can't** restrict this role to one group. The `VerifyMembership` + `IsJitMembership` check in the workflow covers that gap.

**C5. State machine** (Step Functions console)
1. **State machines → Create state machine →** start from a blank template. Name it `jit-admin-revoker`, type **Standard**.
2. In the **Code** view, paste `/tmp/jit-revoke.rendered.json`. The graph should show 13 states.
3. Under **Config → Permissions**, choose **existing role** `jit-admin-sfn-role` → **Create**.

**C6. EventBridge rule** (EventBridge console → **Rules → Create rule**, following the [AWS setup guide](https://docs.aws.amazon.com/singlesignon/latest/userguide/setup-event-notifications.html))
1. Name it `jit-admin-membership-created`, event bus **default**, **Rule with an event pattern**.
2. Event source: **AWS events or EventBridge partner events**. Creation method: **Custom pattern (JSON editor)**:
   ```json
   {
     "source": ["aws.identitystore"],
     "detail-type": ["GroupMembership Created"],
     "detail": { "group": { "id": ["<JIT_GROUP_ID>"] } }
   }
   ```
3. Target: **AWS service → Step Functions state machine →** `jit-admin-revoker`. Let the console **create a new role** for this target, or create `jit-admin-events-role` yourself with `states:StartExecution` on the state machine ARN only.

**C7. Workflow alert rule and topic policy**
1. EventBridge → **Rules → Create rule**, name `jit-admin-workflow-alert`, event bus **default**, custom pattern:
   ```json
   {
     "source": ["aws.states"],
     "detail-type": ["Step Functions Execution Status Change"],
     "detail": {
       "status": ["FAILED", "TIMED_OUT", "ABORTED"],
       "stateMachineArn": ["<STATE_MACHINE_ARN>"]
     }
   }
   ```
2. Target: **SNS topic** `jit-admin-notifications`. Under **Additional settings → Configure target input → Input transformer**:
   - Input path: `{"status":"$.detail.status","error":"$.detail.error","execution":"$.detail.executionArn","time":"$.time"}`
   - Template: `"JIT WORKFLOW <status> (error: <error>) at <time>: <execution>. If this execution was handling a real grant, the user may STILL be in the JIT group. Check the group and remove them by hand."`
3. The console normally adds an SNS access-policy statement for `events.amazonaws.com` when you pick the topic as a target. Check the topic's **Access policy** tab afterwards and confirm a statement allows `sns:Publish` from `events.amazonaws.com` with `aws:SourceArn` set to this rule's ARN.

**What the C6 pattern does:** `detail-type` must match exactly, including the space in `GroupMembership Created`. Including it also keeps the rule from matching the CloudTrail-delivered `aws.identitystore` API events that share the same source ([docs](https://docs.aws.amazon.com/singlesignon/latest/userguide/setup-event-notifications.html)). The `detail.group.id` filter is what keeps all other groups out.
