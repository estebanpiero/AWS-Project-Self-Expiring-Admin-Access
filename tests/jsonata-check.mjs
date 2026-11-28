// Offline check of the JSONata expressions in jit-revoke.asl.json against the
// documented sample "GroupMembership Created" event (jsonata 2.0.6, the version Step Functions implements).
// Exits non-zero if any assertion fails.
import jsonata from "jsonata";
import fs from "fs";
import assert from "assert/strict";

const JIT = "a1b2c3d4-5678-90ab-cdef-EXAMPLE22222";
const aslPath = process.argv[2];
const asl = JSON.parse(
  fs.readFileSync(aslPath, "utf8")
    .replaceAll("${JitGroupId}", JIT)
    .replaceAll("${TopicArn}", "arn:aws:sns:us-east-1:111122223333:jit-admin-notifications")
    .replaceAll("${TtlMinutes}", "5")
    .replaceAll("${RevokeSessions}", process.env.REVOKE_SESSIONS ?? "true")
    .replaceAll("${InstanceArn}", "arn:aws:sso:::instance/ssoins-1234567890abcdef")
    .replaceAll("${PermissionSetArn}", "arn:aws:sso:::permissionSet/ssoins-1234567890abcdef/ps-1234567890abcdef")
);

const event = {
  version: "0", id: "a1b2c3d4-5678-90ab-cdef-EXAMPLE44444", "detail-type": "GroupMembership Created",
  source: "aws.identitystore", account: "111122223333", time: "2026-10-30T17:22:25Z", region: "us-east-1",
  resources: [],
  detail: {
    "identity-store": { id: "d-1234567890", tenants: { "identity-center": ["arn:aws:sso:::instance/ssoins-1234567890abcdef"] } },
    group: { id: JIT },
    member: { user: { id: "a1b2c3d4-5678-90ab-cdef-EXAMPLE11111" } },
    membership: { id: "a1b2c3d4-5678-90ab-cdef-EXAMPLE33333" },
    "event-version": "0.1", "request-id": "a1b2c3d4-5678-90ab-cdef-EXAMPLE55555"
  }
};
const isExpr = (s) => typeof s === "string" && s.startsWith("{%");
const strip = (s) => s.replace(/^\{%\s*/, "").replace(/\s*%\}$/, "");
const ctx = { Execution: { StartTime: "2026-11-10T20:00:00.000Z", Id: "arn:aws:states:us-east-1:111122223333:execution:jit-admin-revoker:test" } };

let vars = {};
const ev = async (expr, extra = {}) =>
  isExpr(expr)
    ? jsonata(strip(expr)).evaluate({}, {
        states: { input: extra.input ?? event, context: ctx, result: extra.result, errorOutput: extra.errorOutput },
        ...vars,
      })
    : expr;
const assignAll = async (assign, extra) => {
  const out = {};
  for (const [k, e] of Object.entries(assign)) out[k] = await ev(e, extra);
  Object.assign(vars, out);
};
const S = asl.States;

// CaptureEvent
await assignAll(S.CaptureEvent.Assign);
assert.equal(vars.identityStoreId, "d-1234567890");
assert.equal(vars.groupId, JIT);
assert.equal(vars.membershipId, "a1b2c3d4-5678-90ab-cdef-EXAMPLE33333");
assert.equal(vars.ttlSeconds, 300);
assert.equal(vars.expiresAt, "2026-11-10T20:05:00.000Z");
assert.equal(vars.userName, "(unknown)");
console.log("ok  CaptureEvent", vars);

// VerifyMembership: CreatedBy present / absent
await assignAll(S.VerifyMembership.Assign, { result: { CreatedBy: "<ADMIN_PRINCIPAL>" } });
assert.equal(vars.createdBy, "<ADMIN_PRINCIPAL>");
const saved = vars.createdBy;
await assignAll(S.VerifyMembership.Assign, { result: {} });
assert.equal(vars.createdBy, "(not returned)");
vars.createdBy = saved;
console.log("ok  VerifyMembership.createdBy");

// IsJitMembership
const jitCond = S.IsJitMembership.Choices[0].Condition;
assert.equal(await ev(jitCond, { input: { GroupId: JIT, MemberId: { UserId: vars.userId } } }), true);
assert.equal(await ev(jitCond, { input: { GroupId: "other", MemberId: { UserId: vars.userId } } }), false);
assert.equal(await ev(jitCond, { input: { GroupId: JIT, MemberId: { UserId: "someone-else" } } }), false);
console.log("ok  IsJitMembership");

// Not found at verify fails closed (no "already removed" success path)
const nf = S.VerifyMembership.Catch.find((c) => c.ErrorEquals.includes("Identitystore.ResourceNotFoundException"));
assert.equal(nf.Next, "MembershipNotVisible");
assert.equal(S.MembershipNotVisible.Type, "Fail");
assert.ok(S.VerifyMembership.Retry.some((r) => r.ErrorEquals.includes("Identitystore.ResourceNotFoundException")));
console.log("ok  VerifyMembership not-found is retried, then fails closed");

// DescribeUser success and Catch fallback
await assignAll(S.DescribeUser.Assign, { result: { UserName: "alice" } });
assert.equal(vars.userName, "alice");
const catchUser = S.DescribeUser.Catch.find((c) => c.ErrorEquals.includes("States.ALL"));
assert.equal(catchUser.Next, "NotifyGranted");
console.log("ok  DescribeUser (+ catch goes to NotifyGranted)");

// Notify failures must not block the revoke
assert.equal(S.NotifyGranted.Catch.find((c) => c.ErrorEquals.includes("States.ALL")).Next, "WaitForExpiry");
console.log("ok  NotifyGranted catch goes to WaitForExpiry");

assert.equal(await ev(S.WaitForExpiry.Seconds), 300);
console.log("ok  WaitForExpiry 300 s");

// RevokeMembership generic failure path
const revCatch = S.RevokeMembership.Catch.find((c) => c.ErrorEquals.includes("States.ALL"));
await assignAll(revCatch.Assign, { errorOutput: { Error: "Identitystore.AccessDeniedException", Cause: "..." } });
assert.equal(vars.revokeError, "Identitystore.AccessDeniedException");
console.log("ok  RevokeMembership catch");

// Optional session revoke
assert.equal(S.RevokeMembership.Next, "CheckRevokeSessions");
await assignAll(S.RevokeMembership.Assign);
assert.match(vars.sessionsCutoff, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
assert.equal(await ev(S.CheckRevokeSessions.Choices[0].Condition), (process.env.REVOKE_SESSIONS ?? "true") === "true");
const pol = JSON.parse(await ev(S.PutRevokePolicy.Arguments.InlinePolicy));
assert.equal(pol.Statement[0].Effect, "Deny");
assert.equal(pol.Statement[0].Condition.DateLessThan["aws:TokenIssueTime"], vars.sessionsCutoff);
console.log("ok  PutRevokePolicy:", JSON.stringify(pol));
await assignAll(S.ProvisionPermissionSet.Assign, { result: { PermissionSetProvisioningStatus: { RequestId: "req-1", Status: "IN_PROGRESS" } } });
assert.equal(vars.provisioningRequestId, "req-1");
await assignAll(S.CheckProvisioning.Assign, { result: { PermissionSetProvisioningStatus: { Status: "IN_PROGRESS" } } });
const [done, again] = S.IsProvisioned.Choices;
assert.equal(await ev(done.Condition), false);
assert.equal(await ev(again.Condition), true);
vars.provisioningChecks = 24;
assert.equal(await ev(again.Condition), false, "polling must stop after 24 checks");
assert.equal(S.IsProvisioned.Default, "NotifySessionsNotRevoked");
vars.provisioningStatus = "SUCCEEDED";
assert.equal(await ev(done.Condition), true);
for (const st of ["PutRevokePolicy", "ProvisionPermissionSet", "CheckProvisioning"]) {
  assert.equal(S[st].Catch[0].Next, "NotifySessionsNotRevoked");
}
await assignAll(S.PutRevokePolicy.Catch[0].Assign, { errorOutput: { Error: "SSOAdmin.AccessDeniedException" } });
console.log("ok  provisioning poll, 24-check limit, failure paths");
const notRevoked = await ev(S.NotifySessionsNotRevoked.Arguments.Message);
assert.ok(!notRevoked.includes("undefined"));
console.log(`ok  NotifySessionsNotRevoked: ${notRevoked}`);
const before = await ev(S.NotifyRevoked.Arguments.Message);
assert.ok(before.includes("stay valid"));
await assignAll(done.Assign);
const after = await ev(S.NotifyRevoked.Arguments.Message);
assert.ok(after.includes("were ended"));
console.log(`ok  NotifyRevoked (sessions ended): ${after}`);
vars.sessionsRevokedBefore = "";

for (const s of ["NotifyGranted", "NotifyRevoked", "NotifyAlreadyRemoved", "NotifyRevokeFailed"]) {
  const msg = await ev(S[s].Arguments.Message);
  assert.equal(typeof msg, "string");
  assert.ok(!msg.includes("undefined"), `${s} message contains 'undefined'`);
  console.log(`ok  ${s}: ${msg}`);
}
console.log("\nALL JSONATA CHECKS PASSED");
