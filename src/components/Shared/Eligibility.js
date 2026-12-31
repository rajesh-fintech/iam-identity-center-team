// © 2023 Amazon Web Services, Inc. or its affiliates. All Rights Reserved.
// This AWS Content is provided subject to the terms of the AWS Customer Agreement available at
// http: // aws.amazon.com/agreement or other written agreement between Customer and either
// Amazon Web Services, Inc. or Amazon Web Services EMEA SARL or both.

/**
 * The longest duration the user may request for an account, and for a
 * permission set once one is chosen: the largest limit among the eligibility
 * policies that cover that choice, capped by the global setting. The router
 * enforces the same rule; this keeps the form from offering a duration that
 * would be refused.
 */
export function maxDurationFor(policies, settingsMax, accountId, roleId) {
  const limits = (policies || [])
    .filter((policy) => (policy.accounts || []).some((account) => account.id === accountId))
    .filter((policy) => !roleId || (policy.permissions || []).some((permission) => permission.id === roleId))
    .map((policy) => Number(policy.duration))
    .filter((limit) => Number.isFinite(limit));
  const cap = Number(settingsMax);
  if (limits.length === 0) return Number.isFinite(cap) ? cap : 1;
  return Math.min(Math.max(...limits), Number.isFinite(cap) ? cap : Infinity);
}

/**
 * Whether a request needs no approval: some policy covering the account and
 * permission set needs none and allows the requested duration. Same rule as
 * the router, so the form checks for approvers exactly when the router will
 * ask for one.
 */
export function approvalNotRequired(policies, accountId, roleId, duration) {
  return (policies || []).some(
    (policy) =>
      !policy.approvalRequired &&
      (policy.accounts || []).some((account) => account.id === accountId) &&
      (policy.permissions || []).some((permission) => permission.id === roleId) &&
      Number(duration) <= Number(policy.duration)
  );
}
