# Troubleshooting

Companion to the article *Admin access that removes itself*.

**No execution starts after adding a user**
- The rule might be in the wrong account or Region, or not on the default bus. **Fix:** deploy in the account and Region where Identity Center is enabled ([docs](https://docs.aws.amazon.com/singlesignon/latest/userguide/setup-event-notifications.html)).
- The `detail-type` might be misspelled. **Fix:** it must be exactly `GroupMembership Created`.
- `detail.group.id` might not match. **Fix:** compare the pattern with `$JIT_GROUP_ID`.
- The rule might have been created less than a minute ago. **Fix:** wait about a minute and retry.

**The execution fails at `VerifyMembership` or `RevokeMembership` with `AccessDenied`**
- **Cause:** a typo in the identity store ID in the role policy, a policy that hasn't propagated yet, or a customer-managed KMS key on the identity store.
- **Fix:** check the ARNs. If the identity store uses a customer-managed KMS key, add `kms:Decrypt` on that key (listed as a dependent action in the [service authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentitystore.html)).

**The rule shows `FailedInvocations` in CloudWatch metrics**
- **Cause:** the events role can't call `states:StartExecution`, or its trust condition has the wrong rule ARN.
- **Fix:** check `jit-admin-events-role`.

**Execution `SUCCEEDED` but no email arrives**
- **Cause:** the subscription isn't confirmed, or the message went to spam.
- **Fix:** `list-subscriptions-by-topic` must show a full ARN, not `PendingConfirmation`.

**Workflow alert or tripwire email never arrives**
- **Cause:** the topic policy doesn't allow the rule (check `aws sns get-topic-attributes --topic-arn "$TOPIC_ARN" --query Attributes.Policy`), or the topic is encrypted with `aws/sns`.
- **Fix:** the policy must allow `events.amazonaws.com` with `aws:SourceArn` equal to the rule ARN. The rule's `FailedInvocations` metric in CloudWatch shows delivery failures.

**Tripwire never sends anything**
- **Cause:** the topic is encrypted with the AWS-managed `aws/sns` key (EventBridge can't publish to it), the topic policy is missing, or the watched group ID is wrong.
- **Fix:** use an unencrypted topic in the lab or a customer-managed KMS key ([EventBridge + SNS permissions](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html)).

**`terraform apply` fails on `aws_ssoadmin_instances`, or the instance list is empty**
- **Cause:** you're not in the management account or home Region, or you're using an account instance.
- **Fix:** see Prerequisites.

**`CreateGroupMembership` is refused**
- **Cause:** the identity source is AD or an external IdP, so memberships are read-only in Identity Center.
- **Fix:** use the Identity Center directory, or do JIT in the IdP.

**Two executions start for one grant**
- **Cause:** EventBridge delivered the event twice (at-least-once delivery is possible).
- **Fix:** nothing needed. The second execution ends in "already removed".

**Execution fails with `MembershipNotVisible`, but the user is in the group**
- The Identity Store reports an IAM denial as `ResourceNotFoundException` ("Group membership not found for given pool and membershipId combination"). `DescribeGroupMembership` is checked against the identity store, membership, user **and** group ARNs. **Fix:** make sure the workflow role's policy includes all four. The user is still in the group, so remove them by hand.

**"ACTION NEEDED: JIT sessions not ended" (revoke_active_sessions on)**
- The user **is** out of the group, but sessions issued before the revoke may still work. The email shows the error. Common causes: the role is missing an `sso:` permission, or another provisioning of the same permission set was running. **Fix:** end the sessions by hand (IAM in the target account → Roles → `AWSReservedSSO_<permission set>_…` → **Revoke active sessions**), then check the role policy.

