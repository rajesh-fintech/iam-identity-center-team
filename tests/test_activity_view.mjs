// Unit tests for the session activity view helpers
// (src/components/Shared/Activity.js). Run with: node --test "tests/*.mjs"
import test from "node:test";
import assert from "node:assert/strict";
import { summarize, needsRefresh, isRoleAssumption, pastRetention, VIEWS } from "../src/components/Shared/Activity.js";

const EVENTS = [
  { eventName: "DescribeInstances", eventSource: "ec2.amazonaws.com", awsRegion: "eu-west-1", sourceIPAddress: "198.51.100.7", readOnly: true },
  { eventName: "TerminateInstances", eventSource: "ec2.amazonaws.com", awsRegion: "eu-west-1", sourceIPAddress: "198.51.100.7", readOnly: false },
  { eventName: "PutBucketPolicy", eventSource: "s3.amazonaws.com", awsRegion: "us-east-1", sourceIPAddress: "198.51.100.9", readOnly: false, errorCode: "AccessDenied" },
  { eventName: "CreateUser", eventSource: "iam.amazonaws.com", awsRegion: "us-east-1", sourceIPAddress: "198.51.100.9", readOnly: false, errorCode: "EntityAlreadyExists" },
  { eventName: "AssumeRole", eventSource: "sts.amazonaws.com", awsRegion: "us-east-1", sourceIPAddress: "198.51.100.9", readOnly: true },
  { eventName: "AssumeRole", eventSource: "sts.amazonaws.com", awsRegion: "us-east-1", sourceIPAddress: "198.51.100.9", readOnly: true, errorCode: "AccessDenied" },
];

test("summary counts writes, failures, denials and spread", () => {
  assert.deepEqual(summarize(EVENTS), {
    total: 6,
    writes: 3,
    failed: 3,
    denied: 2,
    services: 4,
    regions: 2,
    sourceIps: 2,
    roleAssumptions: 1,
  });
  assert.equal(summarize([]).total, 0);
});

test("only a successful AssumeRole counts as role chaining", () => {
  assert.equal(isRoleAssumption(EVENTS[4]), true);
  assert.equal(isRoleAssumption(EVENTS[5]), false);
  assert.equal(isRoleAssumption({ eventName: "AssumeRoleWithSAML", eventSource: "sts.amazonaws.com" }), true);
  assert.equal(isRoleAssumption({ eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com" }), false);
});

test("views narrow to write actions or failures", () => {
  assert.equal(EVENTS.filter(VIEWS.all).length, 6);
  assert.deepEqual(EVENTS.filter(VIEWS.write).map((e) => e.eventName), ["TerminateInstances", "PutBucketPolicy", "CreateUser"]);
  assert.equal(EVENTS.filter(VIEWS.failed).length, 3);
  // An event with no readOnly value is not claimed to be a write.
  assert.equal(VIEWS.write({ eventName: "X" }), false);
});

test("a cached query is reused only while it is still right", () => {
  const now = Date.parse("2026-01-05T12:00:00.000Z");
  const ago = (minutes) => new Date(now - minutes * 60000).toISOString();
  assert.equal(needsRefresh({ queryStatus: "FINISHED", complete: true, updatedAt: ago(3000) }, now), false);
  assert.equal(needsRefresh({ queryStatus: "FINISHED", complete: false, updatedAt: ago(2) }, now), false);
  assert.equal(needsRefresh({ queryStatus: "FINISHED", complete: false, updatedAt: ago(10) }, now), true);
  assert.equal(needsRefresh({ queryStatus: "FINISHED", updatedAt: ago(10) }, now), true);
  assert.equal(needsRefresh({ queryStatus: "FAILED", updatedAt: ago(0) }, now), true);
  assert.equal(needsRefresh({ queryStatus: "TIMED_OUT", updatedAt: ago(0) }, now), true);
  // The refresh button runs the query again, but not within a minute of the last one.
  assert.equal(needsRefresh({ queryStatus: "FINISHED", complete: true, updatedAt: ago(5) }, now, true), true);
  assert.equal(needsRefresh({ queryStatus: "FINISHED", complete: true, updatedAt: ago(0.5) }, now, true), false);
  assert.equal(needsRefresh({ queryStatus: "FAILED", updatedAt: ago(0.5) }, now, true), true);
  // Still waiting for teamgetLogs: leave it alone unless it is clearly stuck.
  assert.equal(needsRefresh({ createdAt: ago(1), updatedAt: ago(1) }, now), false);
  assert.equal(needsRefresh({ createdAt: ago(9), updatedAt: ago(9) }, now), true);
});

test("a session older than the event store retention is flagged", () => {
  const now = Date.parse("2026-01-20T12:00:00.000Z");
  assert.equal(pastRetention("2026-01-10T12:00:00.000Z", now), true);
  assert.equal(pastRetention("2026-01-14T12:00:00.000Z", now), false);
});
