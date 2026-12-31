// Unit tests for the status a request moves to (teamStatus/src/status.js).
// Run with: node --test "tests/*.mjs"
import test from "node:test";
import assert from "node:assert/strict";
import { nextStatus } from "../amplify/backend/function/teamStatus/src/status.js";

const GRANT = { AccountAssignmentCreationStatus: { Status: "IN_PROGRESS" } };
const REVOKE = { AccountAssignmentDeletionStatus: { Status: "IN_PROGRESS" } };

test("a session that ends while another holds the assignment still ends", () => {
  // The Revoke machine skips the delete, so there is a grant result and no
  // revoke result. This used to be written as "in progress".
  assert.equal(nextStatus({ status: "approved", approvalRequired: true, grant: GRANT, targetStatus: "ended" }), "ended");
});

test("a failed grant or revoke is an error whatever else is present", () => {
  assert.equal(nextStatus({ status: "approved", grant: GRANT, statusError: {} }), "error");
  assert.equal(nextStatus({ status: "approved", grant: GRANT, targetStatus: "ended", statusError: {} }), "error");
});

test("the normal lifecycle is unchanged", () => {
  assert.equal(nextStatus({ status: "approved", approvalRequired: true }), "scheduled");
  assert.equal(nextStatus({ status: "pending", approvalRequired: false }), "scheduled");
  assert.equal(nextStatus({ status: "pending", approvalRequired: true }), "expired");
  assert.equal(nextStatus({ status: "approved", approvalRequired: true, grant: GRANT }), "in progress");
  assert.equal(nextStatus({ status: "approved", approvalRequired: true, grant: GRANT, revoke: REVOKE }), "ended");
});
