//  © 2023 Amazon Web Services, Inc. or its affiliates. All Rights Reserved.
//  This AWS Content is provided subject to the terms of the AWS Customer Agreement available at
//  http: // aws.amazon.com/agreement or other written agreement between Customer and either
//  Amazon Web Services, Inc. or Amazon Web Services EMEA SARL or both.

// Authorization and query construction for session logs. Kept free of AWS SDK
// imports so it can be unit tested on its own (tests/test_session_logs.mjs).

const lower = (value) => (value || "").toLowerCase();

/**
 * Who created the session row. Amplify stores the owner as the Cognito
 * username, or as "sub::username" on newer transformer versions.
 */
export const sessionCaller = (image) => lower(image.owner?.S).split("::").pop();

/**
 * The caller may read a request's session logs if they are its requester, one
 * of its approvers, or an auditor. "auditor" is stamped by the createSessions
 * resolver from the caller's token.
 */
export const isAuthorized = (image, request) => {
  if (image.auditor?.BOOL === true) return true;
  const caller = sessionCaller(image);
  if (!caller) return false;
  if (caller === lower(request.username)) return true;
  return (request.approver_ids || []).map(lower).includes(caller);
};

const ACCOUNT_ID = /^\d{12}$/;
const ROLE = /^[\w+=,.@-]{1,64}$/;
const PRINCIPAL = /^[\w.@+-]{1,128}$/;

/**
 * Build the CloudTrail Lake statement from the stored request only. Every
 * value is validated against a strict pattern before it is placed in the
 * statement; anything else throws. Nothing from the session row is used.
 */
export const buildStatement = (eventDataStore, request, now = new Date()) => {
  const principal = (request.username || "").replace(/^idc_/i, "").toLowerCase();
  if (!ACCOUNT_ID.test(request.accountId || "")) throw new Error("Invalid account id");
  if (!ROLE.test(request.role || "")) throw new Error("Invalid role");
  if (!PRINCIPAL.test(principal)) throw new Error("Invalid username");
  const start = new Date(request.startTime);
  // Add an hour to the end time to cover the permission set session duration.
  const end = request.endTime ? new Date(Date.parse(request.endTime) + 60 * 60 * 1000) : now;
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) throw new Error("Invalid time range");
  return `SELECT eventID, eventName, eventSource, eventTime FROM ${eventDataStore} WHERE eventTime > '${start.toISOString()}' AND eventTime < '${end.toISOString()}' AND lower(useridentity.principalId) LIKE '%:${principal}%' AND useridentity.sessionContext.sessionIssuer.arn LIKE '%${request.role}%' AND recipientAccountId='${request.accountId}'`;
};
