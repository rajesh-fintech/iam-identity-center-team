// © 2023 Amazon Web Services, Inc. or its affiliates. All Rights Reserved.
// This AWS Content is provided subject to the terms of the AWS Customer Agreement available at
// http: // aws.amazon.com/agreement or other written agreement between Customer and either
// Amazon Web Services, Inc. or Amazon Web Services EMEA SARL or both.

// Helpers for the session activity view: what a row means and what the whole
// session adds up to.

export const isWrite = (event) => event.readOnly === false;
export const isFailed = (event) => Boolean(event.errorCode);
const DENIED = /AccessDenied|UnauthorizedOperation|Unauthorized|Forbidden/i;
export const isDenied = (event) => DENIED.test(event.errorCode || "");
// Once the user assumes another role, what they do with it is recorded under
// that role and is not part of this session's results.
export const isRoleAssumption = (event) =>
  event.eventSource === "sts.amazonaws.com" && /^AssumeRole/.test(event.eventName || "") && !isFailed(event);

export function summarize(allEvents) {
  const events = (allEvents || []).filter(Boolean);
  const distinct = (field) => new Set(events.map((e) => e[field]).filter(Boolean)).size;
  return {
    total: events.length,
    writes: events.filter(isWrite).length,
    failed: events.filter(isFailed).length,
    denied: events.filter(isDenied).length,
    services: distinct("eventSource"),
    regions: distinct("awsRegion"),
    sourceIps: distinct("sourceIPAddress"),
    roleAssumptions: events.filter(isRoleAssumption).length,
  };
}

// The retention of the event data store as deployed by TEAM. Past it, an empty
// result means the events are gone, not that nothing was done.
const RETENTION_MS = 7 * 24 * 60 * 60 * 1000;
export const pastRetention = (startTime, now = Date.now()) =>
  now - Date.parse(startTime) > RETENTION_MS;

export const VIEWS = {
  all: () => true,
  write: isWrite,
  failed: isFailed,
};

const STALE_AFTER_MS = 5 * 60 * 1000;
const STUCK_AFTER_MS = 5 * 60 * 1000;

/**
 * Whether the cached query for a session should be run again: it failed, it
 * never reported back, or the session could still gain events and the result
 * is more than a few minutes old.
 */
// A forced refresh inside this time reuses the result: every query is billed
// by the data it scans.
const MIN_REFRESH_INTERVAL_MS = 60 * 1000;

export function needsRefresh(session, now = Date.now(), force = false) {
  const age = now - Date.parse(session.updatedAt || session.createdAt || 0);
  // A timestamp that cannot be read, or one ahead of this clock, says nothing
  // about how fresh the result is: run the query again.
  if (!Number.isFinite(age) || age < 0) return true;
  if (force) {
    return session.queryStatus !== "FINISHED" || age > MIN_REFRESH_INTERVAL_MS;
  }
  if (!session.queryStatus) return age > STUCK_AFTER_MS;
  if (session.queryStatus !== "FINISHED") return true;
  return session.complete !== true && age > STALE_AFTER_MS;
}
