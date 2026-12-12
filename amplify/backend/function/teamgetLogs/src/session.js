//  © 2023 Amazon Web Services, Inc. or its affiliates. All Rights Reserved.
//  This AWS Content is provided subject to the terms of the AWS Customer Agreement available at
//  http: // aws.amazon.com/agreement or other written agreement between Customer and either
//  Amazon Web Services, Inc. or Amazon Web Services EMEA SARL or both.

// Authorization and query construction for session activity. Kept free of AWS
// SDK imports so it can be unit tested on its own (tests/test_session_logs.mjs).

const lower = (value) => (value || "").toLowerCase();

/**
 * Who created the session row. Amplify stores the owner as the Cognito
 * username, or as "sub::username" on newer transformer versions.
 */
export const sessionCaller = (image) => lower(image.owner?.S).split("::").pop();

/**
 * The caller may read a request's session activity if they are its requester,
 * one of its approvers, or an auditor. "auditor" is stamped by the
 * createSessions resolver from the caller's token.
 */
export const isAuthorized = (image, request) => {
  if (image.auditor?.BOOL === true) return true;
  const caller = sessionCaller(image);
  if (!caller) return false;
  if (caller === lower(request.username)) return true;
  return (request.approver_ids || []).map(lower).includes(caller);
};

const HOUR_MS = 60 * 60 * 1000;
// Identity Center allows a permission set session of 1 to 12 hours.
const MAX_SESSION_MS = 12 * HOUR_MS;
// CloudTrail delivers management events a few minutes after the call.
const INGESTION_DELAY_MS = 15 * 60 * 1000;

/**
 * Permission set session duration (ISO 8601, e.g. "PT4H") in milliseconds.
 * Credentials issued just before the assignment is removed stay valid for this
 * long, so the query has to look this far past the end of the request.
 */
export const sessionDurationMs = (duration) => {
  const match = /^PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?$/.exec(duration || "");
  // Unknown: assume the longest session, so nothing the credentials could
  // still do falls outside the query.
  if (!match || !(match[1] || match[2] || match[3])) return MAX_SESSION_MS;
  const ms = ((+match[1] || 0) * 3600 + (+match[2] || 0) * 60 + (+match[3] || 0)) * 1000;
  return Math.min(Math.max(ms, HOUR_MS), MAX_SESSION_MS);
};

/**
 * The time range to query, and whether it can still gain events. A session is
 * complete once the last credentials it could have issued have expired and
 * CloudTrail has had time to deliver their events.
 */
export const queryWindow = (request, now = new Date()) => {
  // new Date(null) is 1970, which would scan the whole event data store.
  if (typeof request.startTime !== "string" || !request.startTime) throw new Error("Invalid time range");
  const start = new Date(request.startTime);
  const ended = request.endTime ? new Date(request.endTime) : null;
  const end = ended ? new Date(ended.getTime() + sessionDurationMs(request.session_duration)) : now;
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) throw new Error("Invalid time range");
  const complete = Boolean(ended) && now.getTime() >= end.getTime() + INGESTION_DELAY_MS;
  return { start, end, complete };
};

const ACCOUNT_ID = /^\d{12}$/;
const ROLE = /^[\w+=,.@-]{1,32}$/;
// The characters AWS allows in a role session name.
const PRINCIPAL = /^[\w+=,.@-]{1,128}$/;

// "_" and "%" are wildcards in LIKE; the statement declares "\" as the escape.
const likeEscape = (value) => value.replace(/[\\%_]/g, (c) => `\\${c}`);

/**
 * Role session names the user's Identity Center credentials can carry: the
 * Identity Center username, which is the Cognito username without its "idc_"
 * prefix, or the primary email when the two differ.
 */
export const principals = (request) => {
  const username = lower(request.username).replace(/^idc_/, "");
  if (!PRINCIPAL.test(username)) throw new Error("Invalid username");
  const email = lower(request.email);
  return [...new Set([username, email])].filter((p) => PRINCIPAL.test(p));
};

export const COLUMNS = [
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
];

/**
 * Build the CloudTrail Lake statement from the stored request only. Every
 * value is validated against a strict pattern before it is placed in the
 * statement; anything else throws. Nothing from the session row is used.
 *
 * The role is matched on the exact reserved role name Identity Center creates
 * for the permission set (AWSReservedSSO_<name>_<16 hex characters>) and the
 * user on the exact role session name, so a permission set or user whose name
 * merely contains another's is not picked up.
 */
export const buildStatement = (eventDataStore, request, now = new Date()) => {
  if (!ACCOUNT_ID.test(request.accountId || "")) throw new Error("Invalid account id");
  if (!ROLE.test(request.role || "")) throw new Error("Invalid role");
  const { start, end } = queryWindow(request, now);
  const role = `AWSReservedSSO\\_${likeEscape(request.role)}\\_${"_".repeat(16)}`;
  const who = principals(request)
    .map((p) => `lower(useridentity.principalId) LIKE '%:${likeEscape(p)}' ESCAPE '\\'`)
    .join(" OR ");
  return (
    `SELECT ${COLUMNS.join(", ")} FROM ${eventDataStore}` +
    ` WHERE eventTime > '${start.toISOString()}' AND eventTime < '${end.toISOString()}'` +
    ` AND recipientAccountId = '${request.accountId}'` +
    ` AND useridentity.sessionContext.sessionIssuer.userName LIKE '${role}' ESCAPE '\\'` +
    ` AND (${who})` +
    ` ORDER BY eventTime DESC`
  );
};
