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
// A role assumed with the session's credentials lasts at most an hour, and so
// does each role assumed from that one (see MAX_HOPS).
const CHAINED_SESSION_MS = 3 * HOUR_MS;

/**
 * Permission set session duration (ISO 8601, e.g. "PT4H") in milliseconds.
 * Credentials issued just before the assignment is removed stay valid for this
 * long, so the query has to look this far past the end of the request, plus
 * the time roles assumed with them can last.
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
  const end = ended ? new Date(ended.getTime() + sessionDurationMs(request.session_duration) + CHAINED_SESSION_MS) : now;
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

// Role chaining: a session's credentials can assume another role, and that
// role another. AWS limits a chained session to one hour, so each hop followed
// can add at most an hour of activity after the session's own credentials end.
export const MAX_HOPS = 3;

// The access key a successful sts:AssumeRole* call handed out. responseElements
// is a map of JSON text; only the key id is read from it, never the rest of
// the credentials.
const ISSUED_KEY = "json_extract_scalar(element_at(responseElements, 'credentials'), '$.accessKeyId')";

// [select expression, result column]. The result columns are the fields of the
// Logs GraphQL type.
const SELECTED = [
  ["eventID"],
  ["eventTime"],
  ["eventName"],
  ["eventSource"],
  ["awsRegion"],
  ["sourceIPAddress"],
  ["userAgent"],
  ["readOnly"],
  ["errorCode"],
  ["errorMessage"],
  ["eventType"],
  ["requestID"],
  ["requestParameters"],
  ["resources"],
  ["recipientAccountId"],
  ["useridentity.accessKeyId", "accessKeyId"],
  ["useridentity.sessionContext.sessionIssuer.userName", "roleName"],
  [`CASE WHEN eventSource = 'sts.amazonaws.com' AND errorCode IS NULL THEN ${ISSUED_KEY} END`, "issuedAccessKeyId"],
];

export const COLUMNS = SELECTED.map(([expression, name]) => name || expression);

/**
 * Build the CloudTrail Lake statement from the stored request only. Every
 * value is validated against a strict pattern before it is placed in the
 * statement; anything else throws. Nothing from the session row is used.
 *
 * Three kinds of event belong to a request:
 *  - sign-ins: the AssumeRoleWithSAML call Identity Center makes for the user
 *    into the permission set's role. Its response names the access key issued.
 *  - direct: calls made by that role session. The role is matched on the exact
 *    reserved role name Identity Center creates for the permission set
 *    (AWSReservedSSO_<name>_<16 hex characters>) and the user on the exact role
 *    session name, so a permission set or user whose name merely contains
 *    another's is not picked up.
 *  - chained: calls made with credentials the session obtained by assuming
 *    another role, followed by access key for up to MAX_HOPS roles. These can
 *    be recorded in another account, so they are not limited to the request's.
 */
export const buildStatement = (eventDataStore, request, now = new Date()) => {
  if (!ACCOUNT_ID.test(request.accountId || "")) throw new Error("Invalid account id");
  if (!ROLE.test(request.role || "")) throw new Error("Invalid role");
  const { start, end } = queryWindow(request, now);
  const role = `AWSReservedSSO\\_${likeEscape(request.role)}\\_${"_".repeat(16)}`;
  const who = principals(request)
    .map((p) => `lower(useridentity.principalId) LIKE '%:${likeEscape(p)}' ESCAPE '\\'`)
    .join(" OR ");
  const inWindow = `eventTime > '${start.toISOString()}' AND eventTime < '${end.toISOString()}'`;
  const inAccount = `recipientAccountId = '${request.accountId}'`;
  const direct =
    `${inAccount} AND useridentity.sessionContext.sessionIssuer.userName LIKE '${role}' ESCAPE '\\' AND (${who})`;
  const signIn =
    `${inAccount} AND eventSource = 'sts.amazonaws.com' AND eventName = 'AssumeRoleWithSAML'` +
    ` AND element_at(requestParameters, 'roleArn') LIKE '%/${role}' ESCAPE '\\' AND (${who})`;
  // Keys handed out by AssumeRole calls made by "caller".
  const issuedBy = (caller) =>
    `SELECT ${ISSUED_KEY} FROM ${eventDataStore} WHERE ${inWindow}` +
    ` AND eventSource = 'sts.amazonaws.com' AND eventName = 'AssumeRole' AND errorCode IS NULL` +
    ` AND ${ISSUED_KEY} IS NOT NULL AND (${caller})`;
  const chained = [];
  let keys = issuedBy(direct);
  for (let hop = 1; hop <= MAX_HOPS; hop += 1) {
    chained.push(`useridentity.accessKeyId IN (${keys})`);
    keys = issuedBy(`useridentity.accessKeyId IN (${keys})`);
  }
  const select = SELECTED.map(([expression, name]) => (name ? `${expression} AS ${name}` : expression)).join(", ");
  return (
    `SELECT ${select} FROM ${eventDataStore}` +
    ` WHERE ${inWindow} AND ((${direct}) OR (${signIn}) OR ${chained.join(" OR ")})` +
    ` ORDER BY eventTime DESC`
  );
};
