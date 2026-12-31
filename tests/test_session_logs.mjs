// Unit tests for session log authorization and CloudTrail Lake query
// construction (teamgetLogs/src/session.js). Run with: node --test tests/
import test from "node:test";
import assert from "node:assert/strict";
import {
  sessionCaller,
  isAuthorized,
  buildStatement,
  principals,
  queryWindow,
  sessionDurationMs,
} from "../amplify/backend/function/teamgetLogs/src/session.js";

const REQUEST = {
  id: "req-1",
  username: "idc_dev@example.com",
  accountId: "111111111111",
  role: "ReadOnly",
  startTime: "2026-01-05T09:00:00.000Z",
  endTime: "2026-01-05T11:00:00.000Z",
  session_duration: "PT1H",
  approver_ids: ["idc_lead@example.com"],
};

const image = (fields) =>
  Object.fromEntries(
    Object.entries(fields).map(([k, v]) => [k, typeof v === "boolean" ? { BOOL: v } : { S: v }])
  );

test("caller is the row owner, with or without the sub:: prefix", () => {
  assert.equal(sessionCaller(image({ owner: "idc_Dev@example.com" })), "idc_dev@example.com");
  assert.equal(sessionCaller(image({ owner: "1234-abcd::idc_dev@example.com" })), "idc_dev@example.com");
  assert.equal(sessionCaller({}), "");
});

test("requester may read their own session logs", () => {
  assert.equal(isAuthorized(image({ owner: "idc_dev@example.com" }), REQUEST), true);
});

test("an approver of the request may read its session logs", () => {
  assert.equal(isAuthorized(image({ owner: "idc_lead@example.com" }), REQUEST), true);
});

test("an auditor may read any session logs", () => {
  assert.equal(isAuthorized(image({ owner: "idc_audit@example.com", auditor: true }), REQUEST), true);
});

test("any other signed-in user is refused", () => {
  assert.equal(isAuthorized(image({ owner: "idc_other@example.com" }), REQUEST), false);
  assert.equal(isAuthorized(image({ owner: "idc_other@example.com", auditor: false }), REQUEST), false);
});

test("a row that names the victim as username does not authorize the caller", () => {
  const row = image({ owner: "idc_other@example.com", username: "idc_dev@example.com" });
  assert.equal(isAuthorized(row, REQUEST), false);
});

test("a row with no owner is refused", () => {
  assert.equal(isAuthorized({}, REQUEST), false);
});

test("auditor must be a real boolean set by the resolver", () => {
  const row = { owner: { S: "idc_other@example.com" }, auditor: { S: "true" } };
  assert.equal(isAuthorized(row, REQUEST), false);
});

// The statement as it should read, written out independently of the builder.
const expectedStatement = (principals) => {
  const who = principals.map((p) => `lower(useridentity.principalId) LIKE '%:${p}' ESCAPE '\\'`).join(" OR ");
  const window = "eventTime > '2026-01-05T09:00:00.000Z' AND eventTime < '2026-01-05T15:00:00.000Z'";
  const direct =
    "recipientAccountId = '111111111111' " +
    "AND useridentity.sessionContext.sessionIssuer.userName LIKE 'AWSReservedSSO\\_ReadOnly\\_________________' ESCAPE '\\' " +
    `AND (${who})`;
  const signIn =
    "recipientAccountId = '111111111111' AND eventSource = 'sts.amazonaws.com' AND eventName = 'AssumeRoleWithSAML' " +
    "AND element_at(requestParameters, 'roleArn') LIKE '%/AWSReservedSSO\\_ReadOnly\\_________________' ESCAPE '\\' " +
    `AND (${who})`;
  const issued = "json_extract_scalar(element_at(responseElements, 'credentials'), '$.accessKeyId')";
  const issuedBy = (caller) =>
    `SELECT ${issued} FROM eds-1 WHERE ${window} AND eventSource = 'sts.amazonaws.com' AND eventName = 'AssumeRole'` +
    ` AND errorCode IS NULL AND ${issued} IS NOT NULL AND (${caller})`;
  const hop1 = issuedBy(direct);
  const hop2 = issuedBy(`useridentity.accessKeyId IN (${hop1})`);
  const hop3 = issuedBy(`useridentity.accessKeyId IN (${hop2})`);
  return (
    "SELECT eventID, eventTime, eventName, eventSource, awsRegion, sourceIPAddress, userAgent, readOnly, " +
    "errorCode, errorMessage, eventType, requestID, requestParameters, resources, recipientAccountId, " +
    "useridentity.accessKeyId AS accessKeyId, useridentity.sessionContext.sessionIssuer.userName AS roleName, " +
    `CASE WHEN eventSource = 'sts.amazonaws.com' AND errorCode IS NULL THEN ${issued} END AS issuedAccessKeyId ` +
    `FROM eds-1 WHERE ${window} AND ((${direct}) OR (${signIn})` +
    ` OR useridentity.accessKeyId IN (${hop1}) OR useridentity.accessKeyId IN (${hop2})` +
    ` OR useridentity.accessKeyId IN (${hop3})) ORDER BY eventTime DESC`
  );
};

test("statement is built from the stored request", () => {
  assert.equal(buildStatement("eds-1", REQUEST), expectedStatement(["dev@example.com"]));
  assert.equal(
    buildStatement("eds-1", { ...REQUEST, username: "idc_dev", email: "Dev@Example.com" }),
    expectedStatement(["dev", "dev@example.com"])
  );
});

test("the view follows roles as deep as the query does", async () => {
  const { MAX_HOPS } = await import("../amplify/backend/function/teamgetLogs/src/session.js");
  const view = await import("../src/components/Shared/Activity.js");
  assert.equal(view.MAX_HOPS, MAX_HOPS);
  assert.equal(buildStatement("eds-1", REQUEST).split("useridentity.accessKeyId IN (").length - 1, MAX_HOPS * (MAX_HOPS + 1) / 2);
});

test("the statement never selects the response of a call, only the access key id it issued", () => {
  const sql = buildStatement("eds-1", REQUEST);
  const select = sql.slice(0, sql.indexOf(" FROM "));
  assert.equal(/responseElements(?!, 'credentials'\), '\$\.accessKeyId'\))/.test(select), false);
});

// What LIKE does with the pattern the statement carries, so the tests below
// check the query's behaviour rather than its text.
const likeToRegExp = (pattern) => {
  let out = "";
  for (let i = 0; i < pattern.length; i += 1) {
    const c = pattern[i];
    if (c === "\\") out += pattern[(i += 1)].replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    else if (c === "%") out += ".*";
    else if (c === "_") out += ".";
    else out += c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }
  return new RegExp(`^${out}$`);
};
const patterns = (sql) => [...sql.matchAll(/LIKE '([^']*)' ESCAPE/g)].map((m) => likeToRegExp(m[1]));

test("only the permission set's own reserved role matches", () => {
  const [role] = patterns(buildStatement("eds-1", { ...REQUEST, role: "Admin" }));
  assert.equal(role.test("AWSReservedSSO_Admin_0123456789abcdef"), true);
  assert.equal(role.test("AWSReservedSSO_AdminReadOnly_0123456789abcdef"), false);
  assert.equal(role.test("AWSReservedSSO_Admin_Extra_0123456789abcdef"), false);
  assert.equal(role.test("AWSReservedSSO_BillingAdmin_0123456789abcdef"), false);
  assert.equal(role.test("MyAdminRole"), false);
});

test("an underscore in a permission set name is not a wildcard", () => {
  const [role] = patterns(buildStatement("eds-1", { ...REQUEST, role: "Ops_Admin" }));
  assert.equal(role.test("AWSReservedSSO_Ops_Admin_0123456789abcdef"), true);
  assert.equal(role.test("AWSReservedSSO_OpsXAdmin_0123456789abcdef"), false);
});

test("only the requester's own role session matches", () => {
  const [, who] = patterns(buildStatement("eds-1", { ...REQUEST, username: "idc_ann_lee@example.com" }));
  assert.equal(who.test("aroaexample:ann_lee@example.com"), true);
  assert.equal(who.test("aroaexample:annxlee@example.com"), false);
  assert.equal(who.test("aroaexample:ann_lee@example.com.au"), false);
  assert.equal(who.test("aroaexample:joann_lee@example.com"), false);
});

test("the primary email is matched too when it differs from the username", () => {
  assert.deepEqual(principals({ username: "idc_dev", email: "Dev@Example.com" }), ["dev", "dev@example.com"]);
  assert.deepEqual(principals(REQUEST), ["dev@example.com"]);
  assert.deepEqual(principals({ username: "idc_dev", email: "x' OR '1'='1" }), ["dev"]);
  const sql = buildStatement("eds-1", { ...REQUEST, username: "idc_dev", email: "dev@example.com" });
  // The role, the role ARN and the two principals, wherever they are repeated.
  assert.equal(new Set(patterns(sql).map(String)).size, 4);
});

test("a session still in progress is queried up to now", () => {
  const now = new Date("2026-01-05T10:30:00.000Z");
  const sql = buildStatement("eds-1", { ...REQUEST, endTime: null }, now);
  assert.match(sql, /eventTime < '2026-01-05T10:30:00\.000Z'/);
});

test("the window runs past the end by the permission set session duration", () => {
  assert.equal(sessionDurationMs("PT12H"), 12 * 3600 * 1000);
  assert.equal(sessionDurationMs("PT1H30M"), 5400 * 1000);
  assert.equal(sessionDurationMs("PT15M"), 3600 * 1000);
  assert.equal(sessionDurationMs("PT99H"), 12 * 3600 * 1000);
  // Unknown: assume the longest session rather than miss activity.
  for (const missing of [undefined, null, "", "PT", "12h", "P1D"]) {
    assert.equal(sessionDurationMs(missing), 12 * 3600 * 1000);
  }
  const sql = buildStatement("eds-1", { ...REQUEST, session_duration: "PT8H" });
  // 11:00 + 8 hours + 3 hours for roles assumed with the session's credentials.
  assert.match(sql, /eventTime < '2026-01-05T22:00:00\.000Z'/);
});

test("a session is complete only after credentials expire and events are delivered", () => {
  const request = { ...REQUEST, session_duration: "PT2H" };
  const at = (iso) => queryWindow(request, new Date(iso)).complete;
  assert.equal(at("2026-01-05T11:30:00.000Z"), false);
  assert.equal(at("2026-01-05T16:10:00.000Z"), false);
  assert.equal(at("2026-01-05T16:15:00.000Z"), true);
  assert.equal(queryWindow({ ...request, endTime: null }, new Date("2026-02-01T00:00:00.000Z")).complete, false);
});

test("values that could change the statement are rejected", () => {
  const bad = [
    { accountId: "111111111111' OR '1'='1" },
    { accountId: "1234" },
    { role: "Admin%' OR recipientAccountId LIKE '%" },
    { role: "Admin\\" },
    { role: "" },
    { username: "idc_x' OR 'a'='a" },
    { username: "idc_x%" },
    { username: "" },
    { startTime: "2026-01-05' OR '1'='1" },
    { endTime: "not a date" },
  ];
  for (const override of bad) {
    assert.throws(() => buildStatement("eds-1", { ...REQUEST, ...override }), JSON.stringify(override));
  }
});

test("no quote can reach the statement from request data", () => {
  const sql = buildStatement("eds-1", { ...REQUEST, username: "idc_dev", email: "dev@example.com" });
  const literals = sql.match(/'[^']*'/g);
  for (const literal of literals) assert.match(literal, /^'[\w+=,.@:%\\/$-]*'$/);
  assert.equal(sql.replace(/'[^']*'/g, "").includes("'"), false);
});
