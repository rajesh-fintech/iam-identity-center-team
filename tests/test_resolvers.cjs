// Renders the request and session resolver templates with the AppSync
// simulator's VTL engine and checks what an end user (Cognito token) and a TEAM
// Lambda function (IAM) can and cannot do.
//
// The simulator is not a dependency of this project. To run:
//   mkdir /tmp/vtl && cd /tmp/vtl && npm i @aws-amplify/amplify-appsync-simulator
//   NODE_PATH=/tmp/vtl/node_modules node --test tests/test_resolvers.cjs
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {
  AmplifyAppSyncSimulatorAuthenticationType: AuthType,
  VelocityTemplate,
} = require("@aws-amplify/amplify-appsync-simulator");

const RESOLVERS = path.join(__dirname, "..", "amplify", "backend", "api", "team", "resolvers");
// The VTL engine only reads the default authentication type from the API configuration.
const simulator = { appSyncConfig: { defaultAuthenticationType: { authenticationType: AuthType.AMAZON_COGNITO_USER_POOLS } } };

const USER = { mode: AuthType.AMAZON_COGNITO_USER_POOLS, jwt: { "cognito:username": "idc_dev@example.com", username: "idc_dev@example.com", sub: "sub-1", iss: "https://cognito" } };
const AUDITOR = { mode: AuthType.AMAZON_COGNITO_USER_POOLS, jwt: { ...USER.jwt, "cognito:username": "idc_audit@example.com", username: "idc_audit@example.com", "cognito:groups": ["Auditors"] } };
const LAMBDA = { mode: AuthType.AWS_IAM, jwt: {} };

function render(file, input, caller = USER, stash = { conditions: [] }) {
  // The simulator runs patterns on JavaScript's RegExp, which has no
  // \p{IsAlphabetic}; AppSync itself uses Java. Swap the two existing
  // first-character checks for an ASCII class so the rest can be exercised.
  const content = fs
    .readFileSync(path.join(RESOLVERS, file), "utf8")
    .replaceAll("\\p{IsAlphabetic}\\p{Digit}", "A-Za-z0-9");
  const template = new VelocityTemplate({ path: file, content }, simulator);
  const out = template.render(
    { arguments: { input }, source: {}, stash, result: {}, prevResult: {} },
    { requestAuthorizationMode: caller.mode, jwt: caller.jwt, headers: {}, sourceIp: "127.0.0.1", iamToken: caller.mode === AuthType.AWS_IAM ? { username: "teamRouter", userArn: "arn:aws:sts::111111111111:assumed-role/teamRouter/x", accountId: "111111111111", cognitoIdentityPoolId: "", cognitoIdentityId: "", cognitoIdentityAuthType: "", cognitoIdentityAuthProvider: "" } : undefined },
    { fieldNodes: [], fragments: {}, path: { key: "x" } }
  );
  return { errors: out.errors, input: out.args.input, conditions: out.stash.conditions };
}
const ok = (r) => assert.deepEqual(r.errors, []);
const refused = (r) => assert.equal(r.errors.length > 0, true, "expected the resolver to refuse");

const UPDATE = "Mutation.updateRequests.init.1.req.vtl";
const CREATE = "Mutation.createRequests.init.1.req.vtl";
const SESSION = "Mutation.createSessions.init.1.req.vtl";

test("approve: approverId is the caller, only while pending, never own request", () => {
  const r = render(UPDATE, { id: "r1", status: "approved", comment: "ok" });
  ok(r);
  assert.equal(r.input.approverId, "idc_dev@example.com");
  assert.deepEqual(r.conditions, [
    { status: { eq: "pending" } },
    { username: { ne: "idc_dev@example.com" } },
  ]);
});

test("reject carries the same conditions as approve", () => {
  const r = render(UPDATE, { id: "r1", status: "rejected", comment: "no" });
  ok(r);
  assert.equal(r.input.approverId, "idc_dev@example.com");
  assert.equal(r.conditions.length, 2);
});

test("a user cannot supply approverId, with or without a status", () => {
  refused(render(UPDATE, { id: "r1", approverId: "idc_lead@example.com" }));
  refused(render(UPDATE, { id: "r1", status: "approved", approverId: "idc_lead@example.com" }));
});

test("a user cannot write backend-owned fields", () => {
  for (const field of ["approver", "approver_ids", "approvers", "email", "revokerId", "revoker", "username", "accountId", "roleId", "duration", "startTime", "endTime"]) {
    refused(render(UPDATE, { id: "r1", status: "revoked", [field]: "x" }));
  }
});

test("a user cannot move a request to a backend-only status", () => {
  for (const status of ["scheduled", "in progress", "pending", "ended", "error", "expired", "Approved", "approved "]) {
    refused(render(UPDATE, { id: "r1", status }));
  }
});

test("a user update is refused if the condition list is missing", () => {
  refused(render(UPDATE, { id: "r1", status: "approved" }, USER, {}));
  refused(render(UPDATE, { id: "r1", status: "cancelled" }, USER, {}));
});

test("a user update must carry a status", () => {
  refused(render(UPDATE, { id: "r1", comment: "just a comment" }));
});

test("revoke: revokerId is the caller, only for an approved, scheduled or running session", () => {
  const r = render(UPDATE, { id: "r1", status: "revoked", revokeComment: "done" });
  ok(r);
  assert.equal(r.input.revokerId, "idc_dev@example.com");
  assert.equal(r.input.approverId, undefined);
  assert.deepEqual(r.conditions, [
    { or: [{ status: { eq: "approved" } }, { status: { eq: "scheduled" } }, { status: { eq: "in progress" } }] },
  ]);
});

test("cancel only while pending", () => {
  const r = render(UPDATE, { id: "r1", status: "cancelled" });
  ok(r);
  assert.deepEqual(r.conditions, [{ status: { eq: "pending" } }]);
});

test("TEAM functions (IAM) are not restricted and keep their own approverId", () => {
  const auto = render(UPDATE, { id: "r1", status: "approved", approver: "TEAM auto-approval", approverId: "auto-approval", comment: "Auto-approved" }, LAMBDA);
  ok(auto);
  assert.equal(auto.input.approverId, "auto-approval");
  assert.deepEqual(auto.conditions, []);
  ok(render(UPDATE, { id: "r1", status: "scheduled" }, LAMBDA));
  ok(render(UPDATE, { id: "r1", email: "dev@example.com", approvers: [], approver_ids: [] }, LAMBDA));
});

const NEW_REQUEST = {
  accountId: "111111111111", accountName: "dev", role: "ReadOnly",
  roleId: "arn:aws:sso:::permissionSet/ssoins-1234567890abcdef/ps-1234567890abcdef",
  startTime: "2026-01-05T09:00:00.000Z", duration: "2", justification: "debug", ticketNo: "PROJ-42",
};

test("create: the form fields are accepted and status is forced to pending", () => {
  const r = render(CREATE, { ...NEW_REQUEST });
  ok(r);
  assert.equal(r.input.status, "pending");
  assert.equal(r.input.username, "idc_dev@example.com");
});

test("create: a user cannot choose the status or any backend-owned field", () => {
  for (const [field, value] of [["status", "approved"], ["status", "scheduled"], ["revoker", "x"], ["endTime", "2026-01-05T09:00:00.000Z"], ["session_duration", "PT12H"], ["username", "idc_lead@example.com"], ["owner", "idc_lead@example.com"], ["id", "chosen-id"], ["approver_ids", ["idc_dev@example.com"]]]) {
    refused(render(CREATE, { ...NEW_REQUEST, [field]: value }));
  }
});

const UPDATE_SESSION = "Mutation.updateSessions.init.1.req.vtl";

test("session: auditor flag and expiry come from the server, not the client", () => {
  const user = render(SESSION, { id: "r1" });
  ok(user);
  assert.equal(user.input.auditor, false);
  const fiveDays = Math.floor(Date.now() / 1000) + 432000;
  assert.equal(Math.abs(user.input.expireAt - fiveDays) < 60, true);
  const auditor = render(SESSION, { id: "r1" }, AUDITOR);
  ok(auditor);
  assert.equal(auditor.input.auditor, true);
});

test("session: the browser supplies the request id and nothing else", () => {
  refused(render(SESSION, {}));
  for (const [field, value] of [["auditor", true], ["queryId", "q-1"], ["queryStatus", "FINISHED"], ["complete", true], ["username", "idc_lead@example.com"], ["approver_ids", ["idc_dev@example.com"]], ["accountId", "111111111111"], ["role", "Admin"], ["startTime", "2026-01-05T09:00:00.000Z"], ["endTime", "2026-01-05T11:00:00.000Z"], ["expireAt", 4102444800], ["owner", "idc_lead@example.com"]]) {
    refused(render(SESSION, { id: "r1", [field]: value }));
  }
});

test("session: only the backend can change a row", () => {
  refused(render(UPDATE_SESSION, { id: "r1", queryId: "q-other" }));
  refused(render(UPDATE_SESSION, { id: "r1", queryId: "q-other" }, AUDITOR));
  ok(render(UPDATE_SESSION, { id: "r1", queryId: "q-1", queryStatus: "FINISHED", username: "idc_dev@example.com" }, LAMBDA));
});
