# Self-expiring admin access for IAM Identity Center

Just-in-time (JIT) admin access on AWS that **removes itself**. Add a user to the IAM Identity Center group `JIT-Admins` and:

1. you get an email straight away: who was added, by whom, and when the access ends
2. when the time is up, a Step Functions workflow removes them from the group and emails you again
3. if the removal fails, or the workflow is stopped, you get an alert instead of silence

There's no Lambda function, no polling and no app to host. It runs on the Identity Store change events that AWS released on October 28, 2026.

> [!WARNING]
> **Untested draft.** This code has passed the offline checks below, but hasn't yet been deployed end to end. Use it in a lab account only.

The full step-by-step guide, including how to build the lab from an empty AWS account, is in the companion article: *Admin access that removes itself* (link coming when it's published).

## How it works
```mermaid
flowchart LR
  ADM["Admin adds user<br/>to JIT-Admins"] --> IDS["IAM Identity Center<br/>Identity Store"]
  IDS -->|"GroupMembership Created"| R1["EventBridge rule<br/>(JIT group only)"] --> SF
  subgraph SF["Step Functions: jit-admin-revoker"]
    direction TB
    V["Verify membership"] --> N1["Email: granted"] --> W["Wait TTL"] --> D["Remove membership"] --> N2["Email: revoked"]
  end
  SF -. "failed / stopped" .-> R3["Alert rule"] --> SNS["SNS topic → email"]
  N1 & N2 --> SNS
```

- The workflow **doesn't trust its input**. It re-reads the membership from the Identity Store and refuses to act on anything that isn't in `JIT-Admins`. If it can't read the membership at all, it fails and alerts you instead of assuming it's gone.
- **The removal always runs.** A failed name lookup or email can't block it. A failed removal sends an "ACTION NEEDED" email.
- **A second rule watches the workflow.** Any execution that fails, times out or is stopped sends an alert, because the user may still have access.
- **Optional tripwire:** a third rule emails you when anyone joins a standing admin group you list.

## What it creates
| Resource | Name |
|---|---|
| Identity Center group | `JIT-Admins` |
| Permission set (assigned to your target account) | `JIT-ReadOnly`, using `ReadOnlyAccess` and a 1-hour session |
| SNS topic + email subscription | `jit-admin-notifications` |
| Step Functions state machine (Standard) | `jit-admin-revoker` |
| EventBridge rules | `jit-admin-membership-created`, `jit-admin-workflow-alert`, optional `jit-admin-tripwire` |
| IAM roles | `jit-admin-sfn-role`, `jit-admin-events-role` |

**Cost:** about $0. One grant uses about 9 Step Functions state transitions (the free tier includes 4,000 a month), and the first 1,000 SNS emails a month are free.

## Before you start
- **AWS Organizations with an organization instance of IAM Identity Center**, using the Identity Center directory (not an external identity provider)
- **Deploy in the management account**, in the Identity Center home Region. That's where Identity Store events are delivered.
- **A member account** for JIT users to get access to. Don't use the management account for this.
- **AWS CLI v2**, signed in with a profile that has admin rights in the management account
- **Terraform 1.14 or later**, if you use Option A

## Get the code
```bash
git clone https://github.com/estebanpiero/AWS-Project-Self-Expiring-Admin-Access.git
cd AWS-Project-Self-Expiring-Admin-Access
```

## Set your values
Every option uses these values. Run this in the terminal you'll deploy from:
```bash
export AWS_PROFILE=<your profile>
export AWS_REGION=<Identity Center home Region>
export INSTANCE_ARN=$(aws sso-admin list-instances --query 'Instances[0].InstanceArn' --output text)
export IDENTITY_STORE_ID=$(aws sso-admin list-instances --query 'Instances[0].IdentityStoreId' --output text)
export TARGET_ACCOUNT_ID=<12-digit ID of the member account>
```

## Deploy: choose one option
Use a short TTL such as 5 minutes for your first test.

### Option A: Terraform
```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars   # set aws_region, notification_email, target_account_id, ttl_minutes (optional: revoke_active_sessions)
terraform init
terraform apply
export JIT_GROUP_ID=$(terraform output -raw jit_group_id)
export SM_ARN=$(terraform output -raw state_machine_arn)
```
Expected: `Resources: 16 added` (18 with the tripwire). Terraform finds the Identity Center instance by itself, so it doesn't need `INSTANCE_ARN`.

### Option B: CloudFormation
```bash
aws cloudformation deploy --stack-name jit-admin \
  --template-file cloudformation/jit-admin.yaml --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides IdentityStoreId="$IDENTITY_STORE_ID" InstanceArn="$INSTANCE_ARN" \
    TargetAccountId="$TARGET_ACCOUNT_ID" NotificationEmail=<YOUR_EMAIL> TtlMinutes=5 \
    RevokeActiveSessions=false   # true = also end active sessions at revoke time

export JIT_GROUP_ID=$(aws cloudformation describe-stacks --stack-name jit-admin \
  --query "Stacks[0].Outputs[?OutputKey=='JitGroupId'].OutputValue" --output text)
export SM_ARN=$(aws cloudformation describe-stacks --stack-name jit-admin \
  --query "Stacks[0].Outputs[?OutputKey=='StateMachineArn'].OutputValue" --output text)
```

### Option C: AWS console
[`docs/CONSOLE.md`](docs/CONSOLE.md) builds the same thing by hand, one piece at a time.

**After deploying, confirm the SNS subscription** from the email AWS sends you. No notifications arrive until you do.

## Try it
Wait about a minute after deploying, then add a user to `JIT-Admins`:
```bash
export TEST_USER_ID=$(aws identitystore list-users --identity-store-id "$IDENTITY_STORE_ID" \
  --query "Users[?UserName=='<user name>'].UserId" --output text)
aws identitystore create-group-membership --identity-store-id "$IDENTITY_STORE_ID" \
  --group-id "$JIT_GROUP_ID" --member-id UserId="$TEST_USER_ID"
```
You should get a "JIT admin access granted" email, see one running execution paused at `WaitForExpiry`, and after the TTL get a "JIT admin access revoked" email.

> [!IMPORTANT]
> Removing someone from the group stops **new** sessions. Credentials already issued stay valid until the permission set's session duration ends (1 hour here). Your real worst-case exposure is **TTL + session duration**, unless you turn on the option below.

### Optional: end active sessions at the same time
Set `revoke_active_sessions = true` (Terraform) or `RevokeActiveSessions=true` (CloudFormation). After removing the membership, the workflow then:
1. puts an inline policy on the JIT permission set that denies every credential issued before the revoke (`aws:TokenIssueTime`)
2. provisions the permission set to its accounts and waits until that finishes (a few seconds)
3. sends the "revoked" email, saying the sessions were ended

If any of this fails, the membership is still removed, and you get an **"ACTION NEEDED: JIT sessions not ended"** email plus a workflow alert.

Trade-offs:
- It ends **all** older sessions of the JIT permission set, not just the removed user's. Anyone still in `JIT-Admins` simply opens the tile again to get a new session.
- The workflow role gets `sso:PutInlinePolicyToPermissionSet`, `sso:ProvisionPermissionSet` and `sso:DescribePermissionSetProvisioningStatus`, limited to this permission set.
- Don't manage the JIT permission set's inline policy anywhere else (Terraform here only attaches the managed policy), or one will overwrite the other.

### Forged-event test
This checks that the workflow refuses to act on a fake event. Create a throwaway group `Not-JIT`, add the test user, and note the returned `MembershipId`. Then start the workflow with an event that *claims* to be about `JIT-Admins` but carries the `Not-JIT` membership:
```bash
cat > /tmp/forged-event.json <<JSON
{
  "detail-type": "GroupMembership Created",
  "source": "aws.identitystore",
  "detail": {
    "identity-store": { "id": "$IDENTITY_STORE_ID" },
    "group": { "id": "$JIT_GROUP_ID" },
    "member": { "user": { "id": "$TEST_USER_ID" } },
    "membership": { "id": "<NOT_JIT_MEMBERSHIP_ID>" }
  }
}
JSON
aws stepfunctions start-execution --state-machine-arn "$SM_ARN" --input file:///tmp/forged-event.json
```
Expected: the execution fails with `NotAJitMembership` at `IsJitMembership`, `Not-JIT` is left untouched, and you get one "JIT WORKFLOW FAILED" alert.

Variation: use a made-up membership ID. After about 75 seconds of retries, the execution should fail with `MembershipNotVisible`, with no "already removed" email and one "JIT WORKFLOW FAILED" alert.

Something not working? See [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md).

## Clean up
1. Remove anyone still in `JIT-Admins`.
2. Run `terraform destroy` (Option A) or `aws cloudformation delete-stack --stack-name jit-admin` (Option B).
3. Delete the `Not-JIT` group if you created it.

Stopping executions that are still running sends ABORTED alerts. That's expected.

## Repository layout
```
statemachine/jit-revoke.asl.json   Step Functions definition (JSONata), used by Terraform
terraform/                         Option A: Terraform (AWS provider ~> 6.0)
cloudformation/jit-admin.yaml      Option B: CloudFormation (same definition, inlined)
docs/CONSOLE.md                    Option C: build it in the AWS console
docs/TROUBLESHOOTING.md            common failures and fixes
tests/check-sync.py                state graph is valid and the CloudFormation copy matches
tests/jsonata-check.mjs            offline checks of the JSONata expressions
```
The CloudFormation template inlines the same state machine definition as `statemachine/jit-revoke.asl.json`. If you change one, change the other. `tests/check-sync.py` fails if they drift apart.

## Offline checks
These need no AWS account. They don't prove IAM permissions, event delivery or runtime behaviour; only a real deployment does that.
```bash
python3 tests/check-sync.py
(cd terraform && terraform fmt -check && terraform init -backend=false && terraform validate)
cfn-lint cloudformation/jit-admin.yaml
(cd tests && npm init -y >/dev/null && npm install jsonata@2.0.6 && node jsonata-check.mjs ../statemachine/jit-revoke.asl.json)
```
Last run (2026-11-28): all passed with Terraform 1.17.2, AWS provider 6.74.0, cfn-lint 1.61.0, jsonata 2.0.6.

## Limitations
- Works with the Identity Center directory only. With Okta or Entra ID, use their time-bound group membership instead.
- Grants are announced and expired, not approved. Whoever can add group members still decides who gets in.
- If an event is never delivered, no timer starts. A scheduled check of `JIT-Admins` would close that gap.
- The workflow's role can **read** any group membership (it needs to, to reject fake events), but it can only **delete** memberships of `JIT-Admins`. Its trust policy is pinned to this state machine. Still restrict who can start and stop the workflow.
- The Identity Store reports a permission denial as `ResourceNotFoundException`, and checks the store, membership, user **and** group ARNs on membership calls. If you change the role's policy and executions start failing with `MembershipNotVisible`, check the policy first.
