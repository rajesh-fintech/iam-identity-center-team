// Handler-level tests for teamqueryLogs (the AppSync resolver behind
// getLogs(id, nextToken)). The AWS SDK is replaced by tests/helpers/sdk-stubs.mjs,
// so this needs no node_modules, no network and no flag.
// Run with: node --test "tests/*.mjs"
import test, { beforeEach } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { installStubs, makeState, quietly } from "./helpers/sdk-stubs.mjs";

process.env.REGION = "eu-west-1";
process.env.EVENT_DATA_STORE = "arn:aws:cloudtrail:eu-west-1:222222222222:eventdatastore/eds-1234";
process.env.REQUESTS_TABLE_NAME = "requests-table";
process.env.SESSIONS_TABLE_NAME = "sessions-table";

const state = installStubs();
const require = createRequire(import.meta.url);
const { handler } = require("../amplify/backend/function/teamqueryLogs/src/index.js");

const REQUEST = {
  id: { S: "req-1" },
  username: { S: "idc_dev@example.com" },
  approver_ids: { L: [{ S: "idc_lead@example.com" }] },
};
const SESSION = { id: { S: "req-1" }, queryId: { S: "query-from-row" }, queryStatus: { S: "FINISHED" } };
const ROWS = [
  [{ eventID: "e-1" }, { eventTime: "2026-01-05 09:30:00.000" }, { eventName: "PutObject" }, { readOnly: "false" }],
  [{ eventid: "e-2" }, { eventname: "GetObject" }, { readonly: "true" }, { errorCode: "" }, { sneaky: "x" }],
];

const identity = (username, groups) => ({
  username,
  claims: { "cognito:username": username, ...(groups ? { "cognito:groups": groups } : {}) },
});
const REQUESTER = identity("idc_dev@example.com");
const call = (args, ...who) =>
  quietly(() => handler({ arguments: args, identity: who.length ? who[0] : REQUESTER }));
const sent = (name) => state.sent.filter((s) => s.name === name);

let tables;
let page;
beforeEach(() => {
  Object.assign(state, makeState());
  tables = { "requests-table": { "req-1": REQUEST }, "sessions-table": { "req-1": SESSION } };
  page = { QueryResultRows: ROWS };
  state.onSend = (name, input) => {
    if (name === "GetItem") return { Item: tables[input.TableName]?.[input.Key.id.S] };
    if (name === "GetQueryResults") return page;
    throw new Error(`unexpected command ${name}`);
  };
});

test("a call without an id is refused before anything is read", async () => {
  for (const args of [{}, { id: "" }, { id: null }, { nextToken: "t" }, undefined]) {
    await assert.rejects(call(args), /Invalid input/);
  }
  assert.equal(state.sent.length, 0);
});

test("a request that does not exist is refused like one the caller may not read", async () => {
  await assert.rejects(call({ id: "no-such-request" }), /^Error: Not authorized$/);
  assert.deepEqual(sent("GetItem").map((s) => s.input.TableName), ["requests-table"]);
  assert.equal(sent("GetQueryResults").length, 0);
});

test("a caller who is not the requester, an approver or an auditor is refused", async () => {
  for (const who of [
    identity("idc_mallory@example.com"),
    identity("idc_admin@example.com", ["Admin"]),
    identity(""),
    {},
    null,
    undefined,
  ]) {
    await assert.rejects(call({ id: "req-1" }, who), /Not authorized/);
  }
  // The session row and CloudTrail are never touched for them.
  assert.ok(sent("GetItem").every((s) => s.input.TableName === "requests-table"));
  assert.equal(sent("GetQueryResults").length, 0);
});

test("the session row does not grant access: only the stored request does", async () => {
  tables["sessions-table"]["req-1"] = {
    ...SESSION,
    owner: { S: "idc_mallory@example.com" },
    username: { S: "idc_mallory@example.com" },
    approver_ids: { L: [{ S: "idc_mallory@example.com" }] },
  };
  await assert.rejects(call({ id: "req-1" }, identity("idc_mallory@example.com")), /Not authorized/);
  assert.equal(sent("GetQueryResults").length, 0);
});

test("the requester, an approver and an auditor each get the page", async () => {
  for (const who of [
    identity("idc_dev@example.com"),
    identity("IDC_Lead@example.com"),
    identity("idc_audit@example.com", ["Auditors"]),
    // AppSync also passes the username and groups outside the claims.
    { username: "idc_audit@example.com", groups: ["Auditors"] },
    { claims: { "cognito:username": "idc_dev@example.com" } },
  ]) {
    const result = await call({ id: "req-1" }, who);
    assert.equal(result.items.length, 2);
  }
  assert.equal(sent("GetQueryResults").length, 5);
});

test("both rows are read consistently by the id the caller named", async () => {
  await call({ id: "req-1" });
  assert.deepEqual(
    sent("GetItem").map((s) => s.input),
    [
      { TableName: "requests-table", Key: { id: { S: "req-1" } }, ConsistentRead: true },
      { TableName: "sessions-table", Key: { id: { S: "req-1" } }, ConsistentRead: true },
    ]
  );
});

test("no session row, or a row without a query id, gives an empty page", async () => {
  delete tables["sessions-table"]["req-1"];
  assert.deepEqual(await call({ id: "req-1" }), { items: [], nextToken: null });
  for (const row of [
    { id: { S: "req-1" } },
    { id: { S: "req-1" }, queryStatus: { S: "FAILED" } },
    { id: { S: "req-1" }, queryId: { S: "" } },
    { id: { S: "req-1" }, queryId: { NULL: true } },
  ]) {
    tables["sessions-table"]["req-1"] = row;
    assert.deepEqual(await call({ id: "req-1", nextToken: "token-1" }), { items: [], nextToken: null });
  }
  assert.equal(sent("GetQueryResults").length, 0);
});

test("the first page is asked for without a token", async () => {
  await call({ id: "req-1" });
  assert.deepEqual(
    sent("GetQueryResults").map((s) => s.input),
    [{ EventDataStore: "eds-1234", QueryId: "query-from-row", MaxQueryResults: 500 }]
  );
});

test("nextToken is passed through to GetQueryResults and the next one returned", async () => {
  page = { QueryResultRows: ROWS, NextToken: "token-2" };
  const result = await call({ id: "req-1", nextToken: "token-1" });
  assert.equal(sent("GetQueryResults")[0].input.NextToken, "token-1");
  assert.equal(result.nextToken, "token-2");

  page = { QueryResultRows: ROWS };
  assert.equal((await call({ id: "req-1", nextToken: "token-2" })).nextToken, null);
  page = { QueryResultRows: ROWS, NextToken: "" };
  assert.equal((await call({ id: "req-1" })).nextToken, null);
});

test("the query id always comes from the session row, whatever the caller sends", async () => {
  await call({ id: "req-1", queryId: "someone-elses-query", QueryId: "someone-elses-query", nextToken: "token-1" });
  await call({ id: "req-1", input: { queryId: "someone-elses-query" } }, identity("idc_audit@example.com", ["Auditors"]));
  assert.deepEqual(sent("GetQueryResults").map((s) => s.input.QueryId), ["query-from-row", "query-from-row"]);
});

test("rows are mapped to events", async () => {
  const result = await call({ id: "req-1" });
  assert.deepEqual(result, {
    items: [
      { eventID: "e-1", eventTime: "2026-01-05 09:30:00.000", eventName: "PutObject", readOnly: false },
      { eventID: "e-2", eventName: "GetObject", readOnly: true },
    ],
    nextToken: null,
  });
});

test("a page with no rows at all is an empty page", async () => {
  page = {};
  assert.deepEqual(await call({ id: "req-1" }), { items: [], nextToken: null });
});

test("a CloudTrail or DynamoDB error reaches the caller as an error, not as an empty page", async () => {
  const onSend = state.onSend;
  state.onSend = (name, input) => {
    if (name === "GetQueryResults") throw new Error("QueryIdNotFoundException");
    return onSend(name, input);
  };
  await assert.rejects(call({ id: "req-1" }), /QueryIdNotFoundException/);
  state.onSend = () => {
    throw new Error("ProvisionedThroughputExceededException");
  };
  await assert.rejects(call({ id: "req-1" }), /ProvisionedThroughputExceededException/);
});
