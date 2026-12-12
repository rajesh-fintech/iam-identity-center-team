// Handler-level tests for teamgetLogs (the DynamoDB-stream Lambda that runs the
// CloudTrail Lake query for a session row). AWS SDK, signing and fetch are
// replaced by tests/helpers/sdk-stubs.mjs, so this needs no node_modules, no
// network and no flag. Run with: node --test "tests/*.mjs"
import test, { beforeEach } from "node:test";
import assert from "node:assert/strict";
import { installStubs, makeState, quietly } from "./helpers/sdk-stubs.mjs";
import { buildStatement } from "../amplify/backend/function/teamgetLogs/src/session.js";

process.env.REGION = "eu-west-1";
process.env.EVENT_DATA_STORE = "arn:aws:cloudtrail:eu-west-1:222222222222:eventdatastore/eds-1234";
process.env.API_TEAM_GRAPHQLAPIENDPOINTOUTPUT = "https://appsync.test.invalid/graphql";

const state = installStubs();
const { handler } = await import("../amplify/backend/function/teamgetLogs/src/index.js");

const REQUEST = {
  id: "req-1",
  username: "idc_dev@example.com",
  email: "dev@example.com",
  accountId: "111111111111",
  role: "ReadOnly",
  startTime: "2026-01-05T09:00:00.000Z",
  endTime: "2026-01-05T11:00:00.000Z",
  session_duration: "PT2H",
  approver_ids: ["idc_lead@example.com"],
};
const EXPIRE_AT = 1767950000;

const record = (fields = {}) => ({
  eventName: "INSERT",
  dynamodb: {
    NewImage: {
      id: { S: "req-1" },
      owner: { S: "idc_dev@example.com" },
      auditor: { BOOL: false },
      expireAt: { N: String(EXPIRE_AT) },
      ...fields,
    },
  },
});
const context = (remainingMs = 240000) => ({ getRemainingTimeInMillis: () => remainingMs });
const run = (records, ctx = context()) => quietly(() => handler({ Records: records }, ctx));

const ops = (name) => state.graphql.filter((g) => g.op === name);
const sent = (name) => state.sent.filter((s) => s.name === name);

// Requests by id, and the status each CloudTrail query reports in turn.
let requests;
let statuses;
beforeEach(() => {
  Object.assign(state, makeState());
  requests = { "req-1": REQUEST };
  statuses = ["FINISHED"];
  let started = 0;
  state.onGraphql = (op, variables) => {
    if (op === "getRequests") return { getRequests: requests[variables.id] ?? null };
    return { [op]: { id: variables.input.id } };
  };
  state.onSend = (name) => {
    if (name === "StartQuery") return { QueryId: `query-${(started += 1)}` };
    if (name === "DescribeQuery") return { QueryStatus: statuses.length > 1 ? statuses.shift() : statuses[0] };
    return {};
  };
});

test("a creator who may not read the request has their row removed and no query is started", async () => {
  await run([record({ owner: { S: "idc_mallory@example.com" } })]);
  assert.equal(sent("StartQuery").length, 0);
  assert.equal(ops("updateSessions").length, 0);
  assert.deepEqual(
    ops("deleteSessions").map((g) => g.variables),
    [{ input: { id: "req-1" }, condition: { expireAt: { eq: EXPIRE_AT } } }]
  );
});

test("a row for a request that does not exist is removed the same way", async () => {
  await run([record({ id: { S: "no-such-request" } })]);
  assert.equal(sent("StartQuery").length, 0);
  assert.deepEqual(
    ops("deleteSessions").map((g) => g.variables),
    [{ input: { id: "no-such-request" }, condition: { expireAt: { eq: EXPIRE_AT } } }]
  );
});

test("what the row claims about itself does not authorize its creator", async () => {
  await run([
    record({
      owner: { S: "idc_mallory@example.com" },
      username: { S: "idc_mallory@example.com" },
      approver_ids: { L: [{ S: "idc_mallory@example.com" }] },
      auditor: { S: "true" },
    }),
  ]);
  assert.equal(sent("StartQuery").length, 0);
  assert.equal(ops("deleteSessions").length, 1);
});

test("a failed delete of an unauthorized row is swallowed and the batch goes on", async () => {
  const onGraphql = state.onGraphql;
  state.onGraphql = (op, variables) => {
    if (op === "deleteSessions") throw new Error("ConditionalCheckFailedException");
    return onGraphql(op, variables);
  };
  await run([record({ owner: { S: "idc_mallory@example.com" } }), record()]);
  assert.equal(ops("deleteSessions").length, 1);
  assert.equal(sent("StartQuery").length, 1);
  assert.equal(ops("updateSessions").length, 1);
});

test("the requester's row starts the query built from the stored request and records the result", async () => {
  await run([record({ accountId: { S: "999999999999" }, role: { S: "Admin" }, username: { S: "idc_victim@example.com" } })]);

  assert.deepEqual(
    sent("StartQuery").map((s) => s.input),
    [{ QueryStatement: buildStatement("eds-1234", REQUEST) }]
  );
  assert.deepEqual(
    sent("DescribeQuery").map((s) => s.input),
    [{ EventDataStore: "eds-1234", QueryId: "query-1" }]
  );
  assert.equal(sent("CancelQuery").length, 0);
  assert.equal(ops("deleteSessions").length, 0);
  assert.deepEqual(
    ops("updateSessions").map((g) => g.variables),
    [
      {
        input: {
          id: "req-1",
          username: "idc_dev@example.com",
          approver_ids: ["idc_lead@example.com"],
          accountId: "111111111111",
          role: "ReadOnly",
          startTime: "2026-01-05T09:00:00.000Z",
          // endTime plus the PT2H permission set session duration
          endTime: "2026-01-05T13:00:00.000Z",
          complete: true,
          queryId: "query-1",
          queryStatus: "FINISHED",
        },
      },
    ]
  );
});

test("every AppSync call is signed for appsync and sent to the configured endpoint", async () => {
  await run([record()]);
  assert.deepEqual(state.graphql.map((g) => g.op), ["getRequests", "updateSessions"]);
  for (const call of state.graphql) {
    assert.equal(call.url, "https://appsync.test.invalid/graphql");
    assert.equal(call.signed, true);
  }
});

test("an approver's row and an auditor's row are served too", async () => {
  await run([
    record({ owner: { S: "sub-123::idc_Lead@example.com" } }),
    record({ owner: { S: "idc_audit@example.com" }, auditor: { BOOL: true } }),
  ]);
  assert.equal(sent("StartQuery").length, 2);
  assert.deepEqual(ops("updateSessions").map((g) => g.variables.input.queryId), ["query-1", "query-2"]);
  assert.equal(ops("deleteSessions").length, 0);
});

test("a session still in progress is recorded as not complete", async () => {
  requests["req-1"] = { ...REQUEST, endTime: null };
  const before = Date.now();
  await run([record()]);
  const { input } = ops("updateSessions")[0].variables;
  assert.equal(input.complete, false);
  assert.ok(Date.parse(input.endTime) >= before && Date.parse(input.endTime) <= Date.now());
});

for (const status of ["FAILED", "CANCELLED", "TIMED_OUT"]) {
  test(`a query that ends ${status} is recorded without a query id`, async () => {
    statuses = [status];
    await run([record()]);
    const [{ variables }] = ops("updateSessions");
    assert.equal(variables.input.queryStatus, status);
    assert.equal("queryId" in variables.input, false);
    assert.equal(variables.input.username, "idc_dev@example.com");
  });
}

test("StartQuery throwing still records FAILED", async () => {
  const onSend = state.onSend;
  state.onSend = (name, input) => {
    if (name === "StartQuery") throw new Error("InsufficientEncryptionPolicyException");
    return onSend(name, input);
  };
  await run([record()]);
  assert.equal(sent("DescribeQuery").length, 0);
  const [{ variables }] = ops("updateSessions");
  assert.equal(variables.input.queryStatus, "FAILED");
  assert.equal("queryId" in variables.input, false);
});

test("a request the statement cannot be built for records FAILED and starts nothing", async () => {
  requests["req-1"] = { ...REQUEST, role: "x' OR '1'='1" };
  await run([record()]);
  assert.equal(sent("StartQuery").length, 0);
  assert.equal(ops("updateSessions")[0].variables.input.queryStatus, "FAILED");
});

test("one bad record does not stop the next record in the batch", async () => {
  requests["req-2"] = { ...REQUEST, id: "req-2", role: "Admin" };
  const onGraphql = state.onGraphql;
  state.onGraphql = (op, variables) => {
    if (op === "getRequests" && variables.id === "req-1") throw new Error("AppSync is unavailable");
    return onGraphql(op, variables);
  };
  await run([
    record(),
    { eventName: "REMOVE", dynamodb: {} },
    { eventName: "INSERT", dynamodb: { NewImage: {} } },
    record({ id: { S: "req-2" } }),
  ]);
  assert.deepEqual(
    sent("StartQuery").map((s) => s.input.QueryStatement),
    [buildStatement("eds-1234", requests["req-2"])]
  );
  assert.deepEqual(
    ops("updateSessions").map((g) => [g.variables.input.id, g.variables.input.queryStatus]),
    [["req-2", "FINISHED"]]
  );
});

test("a query that is polled until it finishes is recorded as finished", async () => {
  statuses = ["QUEUED", "FINISHED"];
  await run([record()]);
  assert.equal(sent("DescribeQuery").length, 2);
  assert.equal(sent("CancelQuery").length, 0);
  assert.equal(ops("updateSessions")[0].variables.input.queryStatus, "FINISHED");
});

test("a query still running at the deadline is cancelled and recorded as TIMED_OUT", async () => {
  statuses = ["RUNNING"];
  // 5 s are held back for the write, so this leaves no time to wait.
  await run([record()], context(5000));
  assert.deepEqual(
    sent("CancelQuery").map((s) => s.input),
    [{ EventDataStore: "eds-1234", QueryId: "query-1" }]
  );
  assert.equal(sent("DescribeQuery").length, 1);
  const [{ variables }] = ops("updateSessions");
  assert.equal(variables.input.queryStatus, "TIMED_OUT");
  assert.equal("queryId" in variables.input, false);
});

test("a query that finishes on the first check is kept even when the deadline has passed", async () => {
  await run([record()], context(0));
  assert.equal(sent("CancelQuery").length, 0);
  assert.equal(ops("updateSessions")[0].variables.input.queryId, "query-1");
});

test("without a Lambda context the handler still runs", async () => {
  await quietly(() => handler({ Records: [record()] }));
  assert.equal(ops("updateSessions")[0].variables.input.queryStatus, "FINISHED");
});

// --- Defects. Each test states the behaviour expected; it fails today. ---

test(
  "a query is not started once the invocation has no time left to wait for it",
  { todo: "index.js:129 - StartQuery runs before the deadline is looked at: with BatchSize 100 every row after the time is spent starts a billed query that is cancelled at once and shown as TIMED_OUT" },
  async () => {
    statuses = ["RUNNING"];
    await run([record(), record(), record()], context(0));
    assert.equal(sent("StartQuery").length, 0);
  }
);

test(
  "a query whose status check throws is cancelled, not left running",
  { todo: "index.js:132 - DescribeQuery throwing (throttling) is caught at index.js:175 and recorded as FAILED, but the started query keeps running and its id is dropped" },
  async () => {
    const onSend = state.onSend;
    state.onSend = (name, input) => {
      if (name === "DescribeQuery") throw new Error("ThrottlingException");
      return onSend(name, input);
    };
    await run([record()]);
    assert.equal(ops("updateSessions")[0].variables.input.queryStatus, "FAILED");
    assert.deepEqual(sent("CancelQuery").map((s) => s.input.QueryId), ["query-1"]);
  }
);

test(
  "a request whose time range cannot be read still gets a FAILED status on its row",
  { todo: "index.js:172 - queryWindow() is called outside the try: it throws, nothing is written to the row, and the browser polls for 3 minutes before giving up" },
  async () => {
    requests["req-1"] = { ...REQUEST, endTime: "2026-01-05T11:00:00+01:00:30" };
    await run([record()]);
    assert.deepEqual(ops("updateSessions").map((g) => g.variables.input.queryStatus), ["FAILED"]);
  }
);

test(
  "an unauthorized row without expireAt is not deleted on a null condition",
  { todo: "index.js:163 - Number(undefined) is NaN, which JSON turns into { expireAt: { eq: null } }" },
  async () => {
    await run([record({ owner: { S: "idc_mallory@example.com" }, expireAt: undefined })]);
    const [{ variables }] = ops("deleteSessions");
    assert.notDeepEqual(variables.condition, { expireAt: { eq: null } });
  }
);
