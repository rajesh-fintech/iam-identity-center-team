// Unit tests for session log authorization and CloudTrail Lake query
// construction (teamgetLogs/src/session.js). Run with: node --test tests/
import test from "node:test";
import assert from "node:assert/strict";
import {
  sessionCaller,
  isAuthorized,
  buildStatement,
} from "../amplify/backend/function/teamgetLogs/src/session.js";

const REQUEST = {
  id: "req-1",
  username: "idc_dev@example.com",
  accountId: "111111111111",
  role: "ReadOnly",
  startTime: "2026-01-05T09:00:00.000Z",
  endTime: "2026-01-05T11:00:00.000Z",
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

test("statement is built from the stored request", () => {
  const sql = buildStatement("eds-1", REQUEST);
  assert.equal(
    sql,
    "SELECT eventID, eventName, eventSource, eventTime FROM eds-1 " +
      "WHERE eventTime > '2026-01-05T09:00:00.000Z' AND eventTime < '2026-01-05T12:00:00.000Z' " +
      "AND lower(useridentity.principalId) LIKE '%:dev@example.com%' " +
      "AND useridentity.sessionContext.sessionIssuer.arn LIKE '%ReadOnly%' " +
      "AND recipientAccountId='111111111111'"
  );
});

test("a session still in progress is queried up to now", () => {
  const now = new Date("2026-01-05T10:30:00.000Z");
  const sql = buildStatement("eds-1", { ...REQUEST, endTime: null }, now);
  assert.match(sql, /eventTime < '2026-01-05T10:30:00\.000Z'/);
});

test("values that could change the statement are rejected", () => {
  const bad = [
    { accountId: "111111111111' OR '1'='1" },
    { accountId: "1234" },
    { role: "Admin%' OR recipientAccountId LIKE '%" },
    { role: "" },
    { username: "idc_x' OR 'a'='a" },
    { username: "" },
    { startTime: "2026-01-05' OR '1'='1" },
    { endTime: "not a date" },
  ];
  for (const override of bad) {
    assert.throws(() => buildStatement("eds-1", { ...REQUEST, ...override }), JSON.stringify(override));
  }
});

test("no quote can reach the statement from request data", () => {
  const sql = buildStatement("eds-1", REQUEST);
  assert.equal((sql.match(/'/g) || []).length, 10);
});
