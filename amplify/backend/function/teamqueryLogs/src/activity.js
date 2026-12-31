//  © 2023 Amazon Web Services, Inc. or its affiliates. All Rights Reserved.
//  This AWS Content is provided subject to the terms of the AWS Customer Agreement available at
//  http: // aws.amazon.com/agreement or other written agreement between Customer and either
//  Amazon Web Services, Inc. or Amazon Web Services EMEA SARL or both.

// Authorization and result shaping for session activity. Kept free of AWS SDK
// imports so it can be unit tested on its own (tests/test_session_activity.cjs).

const lower = (value) => (value || "").toLowerCase();

/** The signed-in user AppSync passes to the function. */
const callerOf = (identity) => {
  const claims = identity?.claims || {};
  const groups = claims["cognito:groups"] || identity?.groups || [];
  return {
    username: lower(identity?.username || claims["cognito:username"]),
    groups: Array.isArray(groups) ? groups : String(groups).split(","),
  };
};

/**
 * Activity for a request may be read by its requester, its approvers and
 * auditors. "request" is the DynamoDB item, so nothing the browser sent is
 * part of the decision.
 */
const mayRead = (caller, request) => {
  if (!request) return false;
  if (caller.groups.includes("Auditors")) return true;
  if (!caller.username) return false;
  if (caller.username === lower(request.username?.S)) return true;
  return (request.approver_ids?.L || []).some((a) => lower(a.S) === caller.username);
};

const FIELDS = [
  "eventID",
  "eventTime",
  "eventName",
  "eventSource",
  "awsRegion",
  "sourceIPAddress",
  "userAgent",
  "readOnly",
  "errorCode",
  "errorMessage",
  "eventType",
  "requestID",
  "requestParameters",
  "resources",
  "recipientAccountId",
  "accessKeyId",
  "roleName",
  "issuedAccessKeyId",
];
const FIELD_BY_LOWER = new Map(FIELDS.map((f) => [f.toLowerCase(), f]));
// Request parameters can be large (inline policies, user data); the table only
// needs enough to see what was targeted.
const MAX_VALUE_LENGTH = 2000;

const cut = (text) => {
  if (text.length <= MAX_VALUE_LENGTH) return text;
  // Do not end on the first half of a surrogate pair.
  const last = text.charCodeAt(MAX_VALUE_LENGTH - 1);
  const end = last >= 0xd800 && last <= 0xdbff ? MAX_VALUE_LENGTH - 1 : MAX_VALUE_LENGTH;
  return `${text.slice(0, end)}…`;
};

/**
 * One CloudTrail Lake result row (a list of single-key maps) as a Logs object.
 * Column names are matched without regard to case.
 */
const toEvent = (row) => {
  const event = {};
  for (const cell of row || []) {
    for (const [key, value] of Object.entries(cell || {})) {
      const field = FIELD_BY_LOWER.get(key.toLowerCase());
      if (!field || value === null || value === undefined || value === "") continue;
      if (field === "readOnly") event.readOnly = String(value).toLowerCase() === "true";
      else event[field] = cut(String(value));
    }
  }
  return event;
};

module.exports = { callerOf, mayRead, toEvent, FIELDS };
