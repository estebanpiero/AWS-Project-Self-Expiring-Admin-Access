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

for (const s of ["NotifyGranted", "NotifyRevoked", "NotifyAlreadyRemoved", "NotifyRevokeFailed"]) {
  const msg = await ev(S[s].Arguments.Message);
  assert.equal(typeof msg, "string");
  assert.ok(!msg.includes("undefined"), `${s} message contains 'undefined'`);
  console.log(`ok  ${s}: ${msg}`);
}
console.log("\nALL JSONATA CHECKS PASSED");
