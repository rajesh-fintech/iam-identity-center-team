// Hostile and odd inputs for the pure helpers behind the session activity view:
// teamgetLogs/src/session.js, teamqueryLogs/src/activity.js and
// src/components/Shared/Activity.js. Tests marked todo state the behaviour
// expected and fail today. Run with: node --test "tests/*.mjs"
import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import {
  isAuthorized,
  buildStatement,
  principals,
  queryWindow,
  sessionDurationMs,
} from "../amplify/backend/function/teamgetLogs/src/session.js";
import { summarize, needsRefresh, isWrite } from "../src/components/Shared/Activity.js";

const require = createRequire(import.meta.url);
const { callerOf, mayRead, toEvent } = require("../amplify/backend/function/teamqueryLogs/src/activity.js");

const HOUR = 60 * 60 * 1000;
const MINUTE = 60 * 1000;
const REQUEST = {
  id: "req-1",
  username: "idc_dev@example.com",
  accountId: "111111111111",
  role: "ReadOnly",
  startTime: "2026-01-05T09:00:00.000Z",
  endTime: "2026-01-05T11:00:00.000Z",
  approver_ids: ["idc_lead@example.com"],
};
const NOW = new Date("2026-01-06T00:00:00.000Z");

// The only shape a statement may have: every literal is a quoted run of
// characters that cannot close the quote.
const STATEMENT = new RegExp(
  "^SELECT [A-Za-z, ]+ FROM eds-1234" +
    " WHERE eventTime > '\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d\\.\\d{3}Z' AND eventTime < '\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d\\.\\d{3}Z'" +
    " AND recipientAccountId = '\\d{12}'" +
    " AND useridentity\\.sessionContext\\.sessionIssuer\\.userName LIKE 'AWSReservedSSO\\\\_[\\w+=,.@\\\\-]+\\\\__{16}' ESCAPE '\\\\'" +
    " AND \\(lower\\(useridentity\\.principalId\\) LIKE '%:[\\w+=,.@\\\\-]+' ESCAPE '\\\\'" +
    "( OR lower\\(useridentity\\.principalId\\) LIKE '%:[\\w+=,.@\\\\-]+' ESCAPE '\\\\')?\\)" +
    " ORDER BY eventTime DESC$"
);

// ---------------------------------------------------------------- session.js

test("every statement that is produced has the one expected shape", () => {
  const variants = [
    {},
    { endTime: null },
    { endTime: undefined },
    { email: "Dev.Other+tag@example.com" },
    { email: "o'brien@example.com" },
    { username: "IDC_Dev_User@Example.com", role: "Read_Only+=,.@-" },
    { username: "dev", email: "dev" },
    { session_duration: "PT12H" },
    { startTime: "2026-01-05T09:00:00+02:00" },
    // Ended before it started: an empty range, but still a well-formed one.
    { endTime: "2026-01-04T00:00:00.000Z" },
  ];
  for (const variant of variants) {
    assert.match(buildStatement("eds-1234", { ...REQUEST, ...variant }, NOW), STATEMENT);
  }
});

test("hostile request values never reach a statement", () => {
  const hostile = [
    { accountId: "111111111111\n" },
    { accountId: "111111111111 OR 1=1" },
    { accountId: 111111111111.5 },
    { role: "ReadOnly\n" },
    { role: "Read Only" },
    { role: "ReadOnly'--" },
    { role: "a".repeat(33) },
    { role: "Read\\Only" },
    { role: "Read%Only" },
    { username: "idc_dev'@example.com" },
    { username: "idc_dev example.com" },
    { username: "idc_dev%" },
    { username: "idc_dev\\" },
    { username: "idc_dev\n" },
    { username: "idc_" },
    { username: "IDC_" },
    { username: "" },
    { username: null },
    { username: `idc_${"a".repeat(129)}` },
    { startTime: "yesterday" },
    { startTime: "2026-01-05T09:00:00.000Z' OR '1'='1" },
    { startTime: undefined },
    { endTime: "2026-01-05T11:00:00.000Z'; --" },
    { endTime: "soon" },
  ];
  for (const variant of hostile) {
    assert.throws(() => buildStatement("eds-1234", { ...REQUEST, ...variant }, NOW), Error, JSON.stringify(variant));
  }
});

test("the username is matched without its idc_ prefix, whatever its case", () => {
  assert.deepEqual(principals({ username: "idc_Dev@Example.com" }), ["dev@example.com"]);
  assert.deepEqual(principals({ username: "IDC_Dev@Example.com" }), ["dev@example.com"]);
  // Only one leading prefix is removed, and only at the start.
  assert.deepEqual(principals({ username: "idc_idc_dev" }), ["idc_dev"]);
  assert.deepEqual(principals({ username: "dev_idc_x" }), ["dev_idc_x"]);
  // A username that never had the prefix is used as it is.
  assert.deepEqual(principals({ username: "dev@example.com" }), ["dev@example.com"]);
});

test("the email is a second principal only when it is usable and different", () => {
  const p = (email) => principals({ username: "idc_dev@example.com", email });
  assert.deepEqual(p("dev@example.com"), ["dev@example.com"]);
  assert.deepEqual(p("DEV@EXAMPLE.COM"), ["dev@example.com"]);
  assert.deepEqual(p("d.other@example.com"), ["dev@example.com", "d.other@example.com"]);
  assert.deepEqual(p(null), ["dev@example.com"]);
  assert.deepEqual(p(""), ["dev@example.com"]);
  assert.deepEqual(p("o'brien@example.com"), ["dev@example.com"]);
  assert.deepEqual(p("dev@example.com' OR '1'='1"), ["dev@example.com"]);
  assert.deepEqual(p("%"), ["dev@example.com"]);
  // The email equal to the username with its prefix is a different, harmless principal.
  assert.deepEqual(p("idc_dev@example.com"), ["dev@example.com", "idc_dev@example.com"]);
});

test("wildcards in a principal are escaped in the statement", () => {
  const statement = buildStatement("eds-1234", { ...REQUEST, username: "idc_dev_user", email: "dev_user@example.com" }, NOW);
  assert.ok(statement.includes("LIKE '%:dev\\_user' ESCAPE '\\'"));
  assert.ok(statement.includes("LIKE '%:dev\\_user@example.com' ESCAPE '\\'"));
});

test("approver lists that are missing, empty or hold nulls authorize nobody extra", () => {
  const image = { owner: { S: "idc_lead@example.com" } };
  for (const approver_ids of [null, undefined, [], [null], [null, ""], [undefined]]) {
    assert.equal(isAuthorized(image, { ...REQUEST, approver_ids }), false);
  }
  assert.equal(isAuthorized(image, { ...REQUEST, approver_ids: [null, "IDC_Lead@example.com"] }), true);
  // An empty owner must not match an empty requester or a null approver.
  for (const owner of ["", "::", "sub-1::"]) {
    assert.equal(isAuthorized({ owner: { S: owner } }, { username: "", approver_ids: [null, ""] }), false);
    assert.equal(isAuthorized({ owner: { S: owner } }, { username: null }), false);
  }
});

test("the session duration falls back or is clamped for anything unusual", () => {
  assert.equal(sessionDurationMs("PT1H30M"), 1.5 * HOUR);
  assert.equal(sessionDurationMs("PT90M"), 1.5 * HOUR);
  assert.equal(sessionDurationMs("PT0S"), HOUR);
  assert.equal(sessionDurationMs("PT5M"), HOUR);
  assert.equal(sessionDurationMs("PT13H"), 12 * HOUR);
  assert.equal(sessionDurationMs("PT99999999999999999999999H"), 12 * HOUR);
  assert.equal(sessionDurationMs("PT4H\n"), HOUR);
  assert.equal(sessionDurationMs(4), HOUR);
  assert.equal(sessionDurationMs({}), HOUR);
});

test("a window is never reported complete while the session is open", () => {
  for (const endTime of [null, undefined, ""]) {
    const window = queryWindow({ ...REQUEST, endTime }, NOW);
    assert.equal(window.complete, false);
    assert.equal(window.end.getTime(), NOW.getTime());
  }
  // A request scheduled for later has an empty window, not an inverted complete one.
  const future = queryWindow({ ...REQUEST, startTime: "2026-02-01T00:00:00.000Z", endTime: null }, NOW);
  assert.equal(future.complete, false);
  assert.ok(future.start > future.end);
});

test("an end time before the start time gives an empty, complete window", () => {
  const window = queryWindow({ ...REQUEST, endTime: "2026-01-04T00:00:00.000Z" }, NOW);
  assert.ok(window.end < window.start);
  assert.equal(window.complete, true);
});

test(
  "a request without a start time is rejected rather than queried from 1970",
  { todo: "session.js:54 - new Date(null) is the epoch, so startTime null/0/false builds a statement that scans the whole event data store (billed by data scanned)" },
  () => {
    for (const startTime of [null, 0, false]) {
      assert.throws(() => queryWindow({ ...REQUEST, startTime }, NOW), /Invalid time range/, String(startTime));
    }
  }
);

test(
  "an unknown session duration assumes the longest session, not the shortest",
  { todo: "session.js:43 - a missing or unparseable session_duration is taken as 1 hour: credentials of a 12-hour permission set stay valid for 11 hours the query never covers, and the session is marked complete so it is never queried again" },
  () => {
    for (const duration of [null, undefined, "", "PT1.5H", "pt4h", "P1D", "4"]) {
      assert.equal(sessionDurationMs(duration), 12 * HOUR, String(duration));
    }
  }
);

// --------------------------------------------------------------- activity.js

test("the caller is read from the claims when identity.username is absent", () => {
  assert.deepEqual(callerOf({ claims: { "cognito:username": "IDC_Dev@example.com" } }), {
    username: "idc_dev@example.com",
    groups: [],
  });
  assert.deepEqual(callerOf({ username: "", claims: { "cognito:username": "idc_dev@example.com" } }).username, "idc_dev@example.com");
  // identity.username wins over the claim when both are present.
  assert.equal(callerOf({ username: "a", claims: { "cognito:username": "b" } }).username, "a");
  for (const identity of [null, undefined, {}, { claims: null }, { claims: {} }]) {
    assert.deepEqual(callerOf(identity), { username: "", groups: [] });
  }
});

test("only a group named exactly Auditors makes an auditor", () => {
  const request = { username: { S: "idc_dev@example.com" } };
  const auditor = (groups) => mayRead(callerOf({ username: "idc_x", claims: { "cognito:groups": groups } }), request);
  assert.equal(auditor(["Auditors"]), true);
  assert.equal(auditor("Auditors"), true);
  assert.equal(auditor("Admin,Auditors"), true);
  // A string claim is split on commas only; anything else fails closed.
  assert.equal(auditor("Admin, Auditors"), false);
  for (const groups of [
    '["Auditors"]',
    "[Auditors]",
    "auditors",
    ["auditors"],
    ["Auditors "],
    ["NotAuditors", "AuditorsX"],
    [["Auditors"]],
    { Auditors: true },
    "",
    null,
    0,
  ]) {
    assert.equal(auditor(groups), false, JSON.stringify(groups));
  }
});

test("approver lists that are missing, empty or oddly typed let no one in", () => {
  const caller = callerOf({ username: "idc_lead@example.com" });
  const request = (approver_ids) => ({ username: { S: "idc_dev@example.com" }, approver_ids });
  for (const approver_ids of [
    undefined,
    { NULL: true },
    { L: [] },
    { L: [{ NULL: true }, { S: "" }, {}] },
    { SS: ["idc_lead@example.com"] },
    { S: "idc_lead@example.com" },
  ]) {
    assert.equal(mayRead(caller, request(approver_ids)), false, JSON.stringify(approver_ids));
  }
  assert.equal(mayRead(caller, request({ L: [{ NULL: true }, { S: "IDC_Lead@example.com" }] })), true);
  // A caller with no name matches neither an empty requester nor an empty approver.
  const nobody = callerOf({});
  assert.equal(mayRead(nobody, { username: { S: "" }, approver_ids: { L: [{ S: "" }, {}] } }), false);
  assert.equal(mayRead(nobody, {}), false);
});

test("the last non-empty value wins when a row repeats a column", () => {
  assert.deepEqual(toEvent([{ eventName: "First" }, { EVENTNAME: "Second" }, { eventname: "" }, { eventName: null }]), {
    eventName: "Second",
  });
  assert.deepEqual(toEvent([{ eventName: "A", eventname: "B" }]), { eventName: "B" });
  assert.deepEqual(toEvent([{ readOnly: "true" }, { readonly: "false" }]), { readOnly: false });
});

test("readOnly is true only for the word true, in any case", () => {
  const readOnly = (value) => toEvent([{ readOnly: value }]).readOnly;
  for (const value of ["true", "TRUE", "True", true]) assert.equal(readOnly(value), true);
  // Anything else that is present reads as a write, the cautious direction.
  for (const value of ["false", "FALSE", false, "1", "yes", " true", 0]) assert.equal(readOnly(value), false);
  for (const value of ["", null, undefined]) assert.equal(readOnly(value), undefined);
});

test("empty rows and non-string values do not break the page", () => {
  assert.deepEqual(toEvent([]), {});
  assert.deepEqual(toEvent([{}]), {});
  assert.deepEqual(toEvent([{ eventName: 42 }, { resources: ["a", "b"] }]), { eventName: "42", resources: "a,b" });
});

test(
  "a column named like an Object.prototype member is ignored like any unknown column",
  { todo: "activity.js:63 - FIELD_BY_LOWER is a plain object, so 'constructor', 'toString', '__proto__'... are found on its prototype and the value is stored under a junk key" },
  () => {
    const row = JSON.parse('[{"constructor":"a"},{"toString":"b"},{"__proto__":"c"},{"hasOwnProperty":"d"},{"eventName":"Kept"}]');
    assert.deepEqual(toEvent(row), { eventName: "Kept" });
  }
);

test(
  "a malformed row is skipped instead of failing the whole page",
  { todo: "activity.js:61 - a null row or null cell throws a TypeError, which fails getLogs for every event of the session" },
  () => {
    assert.deepEqual(toEvent(null), {});
    assert.deepEqual(toEvent([null, { eventName: "Kept" }]), { eventName: "Kept" });
  }
);

test(
  "a value is not cut in the middle of a character",
  { todo: "activity.js:66 - slice(0, 2000) can split a surrogate pair and return a lone surrogate" },
  () => {
    const value = "a".repeat(1999) + "\u{1F600}" + "tail";
    assert.equal(toEvent([{ requestParameters: value }]).requestParameters.isWellFormed(), true);
  }
);

// --------------------------------------------------------------- Activity.js

test("readOnly must be the boolean false to count as a write", () => {
  for (const readOnly of ["false", "FALSE", "TRUE", 0, null, undefined, ""]) {
    assert.equal(isWrite({ readOnly }), false, String(readOnly));
  }
  assert.deepEqual(summarize([{ readOnly: "false" }, { readOnly: "TRUE" }, {}]).writes, 0);
});

test("the summary copes with empty and sparse events", () => {
  assert.deepEqual(summarize([]), {
    total: 0,
    writes: 0,
    failed: 0,
    denied: 0,
    services: 0,
    regions: 0,
    sourceIps: 0,
    roleAssumptions: 0,
  });
  const summary = summarize([{}, { errorCode: "" }, { eventSource: "sts.amazonaws.com" }, { eventSource: "sts.amazonaws.com", eventName: null }]);
  assert.equal(summary.total, 4);
  assert.equal(summary.failed, 0);
  assert.equal(summary.roleAssumptions, 0);
  assert.equal(summary.services, 1);
});

test(
  "a null event in the page does not break the summary",
  { todo: "Activity.js:19 - LogsPage.items is [Logs] with nullable members; summarize([null]) throws during render and takes the whole view down" },
  () => {
    assert.equal(summarize([null, { readOnly: false }]).writes, 1);
  }
);

test("refresh decisions for the ordinary cases at their boundaries", () => {
  const now = Date.parse("2026-01-06T00:00:00.000Z");
  const at = (ms) => new Date(now - ms).toISOString();
  const finished = { queryStatus: "FINISHED", complete: false };
  assert.equal(needsRefresh({ ...finished, updatedAt: at(5 * MINUTE) }, now), false);
  assert.equal(needsRefresh({ ...finished, updatedAt: at(5 * MINUTE + 1) }, now), true);
  assert.equal(needsRefresh({ ...finished, updatedAt: at(MINUTE) }, now, true), false);
  assert.equal(needsRefresh({ ...finished, updatedAt: at(MINUTE + 1) }, now, true), true);
  // Only the boolean true marks a session complete.
  assert.equal(needsRefresh({ queryStatus: "FINISHED", complete: "true", updatedAt: at(HOUR) }, now), true);
  assert.equal(needsRefresh({ queryStatus: "FINISHED", complete: true, updatedAt: at(HOUR) }, now), false);
  // No status yet: left alone for five minutes from createdAt, then taken as stuck.
  assert.equal(needsRefresh({ createdAt: at(5 * MINUTE) }, now), false);
  assert.equal(needsRefresh({ createdAt: at(5 * MINUTE + 1) }, now), true);
  assert.equal(needsRefresh({}, now), true);
  for (const queryStatus of ["FAILED", "CANCELLED", "TIMED_OUT", "RUNNING", "finished"]) {
    assert.equal(needsRefresh({ queryStatus, updatedAt: at(0) }, now), true);
    assert.equal(needsRefresh({ queryStatus, updatedAt: at(0) }, now, true), true);
  }
});

test(
  "a forced refresh of a finished row with no readable updatedAt runs the query",
  { todo: "Activity.js:53 - Date.parse(undefined) is NaN and NaN > 60000 is false, so the refresh button does nothing, for ever" },
  () => {
    const now = Date.parse("2026-01-06T00:00:00.000Z");
    for (const updatedAt of [undefined, null, "", "not a date"]) {
      assert.equal(needsRefresh({ queryStatus: "FINISHED", complete: false, updatedAt }, now, true), true, String(updatedAt));
    }
  }
);

test(
  "a row with an unreadable timestamp is treated as stale, not as fresh for ever",
  { todo: "Activity.js:55 - an unparseable updatedAt makes age NaN: a row with no status is never taken as stuck and an incomplete session is never refreshed" },
  () => {
    const now = Date.parse("2026-01-06T00:00:00.000Z");
    assert.equal(needsRefresh({ updatedAt: "not a date" }, now), true);
    assert.equal(needsRefresh({ queryStatus: "FINISHED", complete: false, updatedAt: "not a date" }, now), true);
  }
);

test(
  "a row stamped later than the browser's clock can still be refreshed by hand",
  { todo: "Activity.js:53 - with the browser clock behind the server, now - updatedAt is negative and a forced refresh is ignored until the clock catches up plus a minute" },
  () => {
    const now = Date.parse("2026-01-06T00:00:00.000Z");
    const row = { queryStatus: "FINISHED", complete: false, updatedAt: new Date(now + 10 * MINUTE).toISOString() };
    assert.equal(needsRefresh(row, now, true), true);
  }
);
