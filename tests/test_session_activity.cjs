// Unit tests for who may read session activity and how CloudTrail Lake rows are
// shaped (teamqueryLogs/src/activity.js). Run with: node --test tests/test_session_activity.cjs
const test = require("node:test");
const assert = require("node:assert/strict");
const { callerOf, mayRead, toEvent, FIELDS } = require("../amplify/backend/function/teamqueryLogs/src/activity.js");

const REQUEST = {
  id: { S: "req-1" },
  username: { S: "idc_dev@example.com" },
  approver_ids: { L: [{ S: "idc_lead@example.com" }] },
};
const identity = (username, groups) => ({
  username,
  claims: { "cognito:username": username, ...(groups ? { "cognito:groups": groups } : {}) },
});

test("requester, approver and auditor may read; nobody else", () => {
  assert.equal(mayRead(callerOf(identity("idc_dev@example.com")), REQUEST), true);
  assert.equal(mayRead(callerOf(identity("idc_Lead@example.com")), REQUEST), true);
  assert.equal(mayRead(callerOf(identity("idc_audit@example.com", ["Auditors"])), REQUEST), true);
  assert.equal(mayRead(callerOf(identity("idc_other@example.com")), REQUEST), false);
  assert.equal(mayRead(callerOf(identity("idc_admin@example.com", ["Admin"])), REQUEST), false);
});

test("a missing request or identity is refused", () => {
  assert.equal(mayRead(callerOf(identity("idc_dev@example.com")), undefined), false);
  assert.equal(mayRead(callerOf(undefined), REQUEST), false);
  assert.equal(mayRead(callerOf({}), { ...REQUEST, username: { S: "" } }), false);
  assert.equal(mayRead(callerOf(identity("")), { id: { S: "req-2" } }), false);
});

test("groups are read from the token whether a list or a string", () => {
  assert.deepEqual(callerOf(identity("u", ["Auditors", "Admin"])).groups, ["Auditors", "Admin"]);
  assert.deepEqual(callerOf(identity("u", "Auditors,Admin")).groups, ["Auditors", "Admin"]);
  assert.deepEqual(callerOf(identity("u")).groups, []);
  // A group whose name merely contains "Auditors" is not the auditors group.
  assert.equal(mayRead(callerOf(identity("u", ["NotAuditors"])), REQUEST), false);
});

test("result rows become events whatever case the column names come back in", () => {
  const event = toEvent([
    { eventid: "e-1" },
    { EVENTNAME: "TerminateInstances" },
    { sourceIPAddress: "198.51.100.7" },
    { readonly: "false" },
    { errorCode: "" },
    { errorMessage: null },
    { requestParameters: "{instancesSet={items=[{instanceId=i-1}]}}" },
    { somethingElse: "dropped" },
  ]);
  assert.deepEqual(event, {
    eventID: "e-1",
    eventName: "TerminateInstances",
    sourceIPAddress: "198.51.100.7",
    readOnly: false,
    requestParameters: "{instancesSet={items=[{instanceId=i-1}]}}",
  });
  assert.equal(toEvent([{ readOnly: "true" }]).readOnly, true);
});

test("oversized values are cut", () => {
  const event = toEvent([{ requestParameters: "x".repeat(5000) }]);
  assert.equal(event.requestParameters.length, 2001);
});

test("the function returns every column the query selects", async () => {
  const { COLUMNS } = await import("../amplify/backend/function/teamgetLogs/src/session.js");
  assert.deepEqual(FIELDS, COLUMNS);
});
