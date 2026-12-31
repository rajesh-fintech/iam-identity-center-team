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
const isSts = (event) => event.eventSource === "sts.amazonaws.com";
// Identity Center signing the user in to the permission set's role.
export const isSignIn = (event) => isSts(event) && event.eventName === "AssumeRoleWithSAML";
// The user assuming another role with the session's credentials. What they do
// with that role is followed by the access key the call issued.
export const isRoleAssumption = (event) =>
  isSts(event) && event.eventName === "AssumeRole" && !isFailed(event);

// Role chaining is followed this many roles deep (MAX_HOPS in teamgetLogs).
export const MAX_HOPS = 3;

/**
 * How each event is tied to the request. Sign-ins issue the session's access
 * keys; a key issued by an AssumeRole call made with a known key is one hop
 * further from the session. Returns a function giving, for an event,
 * { kind: "signin" | "direct" | "chained" | "unknown", hops }.
 */
export function traceCredentials(allEvents) {
  const events = (allEvents || []).filter(Boolean);
  const hopsOfKey = new Map();
  for (const e of events) {
    if (isSignIn(e) && !isFailed(e) && e.issuedAccessKeyId) hopsOfKey.set(e.issuedAccessKeyId, 0);
  }
  const reserved = (e) => /^AWSReservedSSO_/.test(e.roleName || "");
  const hopsOf = (e) => {
    if (hopsOfKey.has(e.accessKeyId)) return hopsOfKey.get(e.accessKeyId);
    // A sign-in can fall outside the loaded events; the permission set's own
    // role still marks the call as the session's.
    // An event with no role comes from a result that predates this tracing.
    return reserved(e) || !e.roleName ? 0 : undefined;
  };
  // Events arrive newest first, so a chain is resolved over repeated passes.
  for (let pass = 0; pass < MAX_HOPS; pass += 1) {
    for (const e of events) {
      if (!isRoleAssumption(e) || !e.issuedAccessKeyId || hopsOfKey.has(e.issuedAccessKeyId)) continue;
      const hops = hopsOf(e);
      if (hops !== undefined) hopsOfKey.set(e.issuedAccessKeyId, hops + 1);
    }
  }
  return (event) => {
    if (isSignIn(event)) return { kind: "signin", hops: 0 };
    const hops = hopsOf(event);
    if (hops === undefined) return { kind: "unknown" };
    return { kind: hops === 0 ? "direct" : "chained", hops };
  };
}

export const originLabel = (origin) =>
  ({
    signin: "Sign-in",
    direct: "Session",
    chained: `Assumed role (hop ${origin.hops})`,
    unknown: "Assumed role",
  })[origin.kind];

export function summarize(allEvents) {
  const events = (allEvents || []).filter(Boolean);
  const distinct = (field) => new Set(events.map((e) => e[field]).filter(Boolean)).size;
  const origin = traceCredentials(events);
  return {
    total: events.length,
    writes: events.filter(isWrite).length,
    failed: events.filter(isFailed).length,
    denied: events.filter(isDenied).length,
    services: distinct("eventSource"),
    regions: distinct("awsRegion"),
    sourceIps: distinct("sourceIPAddress"),
    roleAssumptions: events.filter(isRoleAssumption).length,
    signIns: events.filter((e) => isSignIn(e) && !isFailed(e)).length,
    chained: events.filter((e) => ["chained", "unknown"].includes(origin(e).kind)).length,
    // Roles assumed at the last hop that is followed: what was done with them
    // is not in the results.
    unfollowed: events.filter((e) => isRoleAssumption(e) && origin(e).hops === MAX_HOPS).length,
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
  // Sign-ins and everything done under a role other than the permission set's.
  roles: (event) =>
    isSignIn(event) || isRoleAssumption(event) || Boolean(event.roleName && !/^AWSReservedSSO_/.test(event.roleName)),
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
