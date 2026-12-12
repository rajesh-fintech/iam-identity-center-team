// Unit tests for the duration limit the request form offers
// (src/components/Shared/Eligibility.js). Run with: node --test "tests/*.mjs"
import test from "node:test";
import assert from "node:assert/strict";
import { maxDurationFor } from "../src/components/Shared/Eligibility.js";

const POLICIES = [
  { accounts: [{ id: "dev" }], permissions: [{ id: "admin" }, { id: "read" }], duration: "8" },
  { accounts: [{ id: "prod" }], permissions: [{ id: "admin" }], duration: "1" },
  { accounts: [{ id: "prod" }], permissions: [{ id: "read" }], duration: "4" },
];

test("the limit comes from the policies that cover the account and role", () => {
  assert.equal(maxDurationFor(POLICIES, 9, "dev", "admin"), 8);
  assert.equal(maxDurationFor(POLICIES, 9, "prod", "admin"), 1);
  assert.equal(maxDurationFor(POLICIES, 9, "prod", "read"), 4);
});

test("before a role is chosen the account's largest limit is offered", () => {
  assert.equal(maxDurationFor(POLICIES, 9, "prod"), 4);
});

test("the global setting caps every policy", () => {
  assert.equal(maxDurationFor(POLICIES, 2, "dev", "admin"), 2);
  assert.equal(maxDurationFor(POLICIES, 2, "prod", "admin"), 1);
});

test("with no covering policy the global setting applies", () => {
  assert.equal(maxDurationFor(POLICIES, 9, "other", "admin"), 9);
  assert.equal(maxDurationFor([], 9, "dev"), 9);
  assert.equal(maxDurationFor(undefined, 9, "dev"), 9);
});

test("approval is skipped only within a no-approval policy's own duration", async () => {
  const { approvalNotRequired } = await import("../src/components/Shared/Eligibility.js");
  const policies = [
    { accounts: [{ id: "prod" }], permissions: [{ id: "admin" }], duration: "1", approvalRequired: false },
    { accounts: [{ id: "prod" }], permissions: [{ id: "admin" }], duration: "8", approvalRequired: true },
  ];
  assert.equal(approvalNotRequired(policies, "prod", "admin", "1"), true);
  assert.equal(approvalNotRequired(policies, "prod", "admin", "8"), false);
  assert.equal(approvalNotRequired(policies, "dev", "admin", "1"), false);
  assert.equal(approvalNotRequired(policies, "prod", "read", "1"), false);
  assert.equal(approvalNotRequired(undefined, "prod", "admin", "1"), false);
});
