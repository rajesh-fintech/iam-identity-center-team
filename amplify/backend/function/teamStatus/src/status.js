//  © 2023 Amazon Web Services, Inc. or its affiliates. All Rights Reserved.
//  This AWS Content is provided subject to the terms of the AWS Customer Agreement available at
//  http: // aws.amazon.com/agreement or other written agreement between Customer and either
//  Amazon Web Services, Inc. or Amazon Web Services EMEA SARL or both.

/**
 * The status a request moves to, from the state machine payload. Kept free of
 * AWS SDK imports so it can be unit tested (tests/test_status.mjs).
 *
 * A failed grant or revoke always wins. A state machine can name the status
 * outright with targetStatus; the Revoke machine does, because a session that
 * ends while another session holds the same assignment has no revoke result
 * and must still end.
 */
export const nextStatus = (event) => {
  if ("statusError" in event) return "error";
  if (event.targetStatus) return event.targetStatus;
  if ("revoke" in event) return "ended";
  if ("grant" in event) return "in progress";
  if (event.status === "approved") return "scheduled";
  if (!event.approvalRequired) return "scheduled";
  if (event.status === "pending") return "expired";
  return event.status;
};
