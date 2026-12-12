---
layout: default
title: Ticket-validated auto-approval
nav_order: 8
parent: Configuration
grand_parent: Solution deployment
---
# Ticket-validated auto-approval
{: .no_toc}

TEAM can approve a request without a human when it is covered by an **auto-approval policy** and its ticket checks out in Jira. Every other request goes to the approvers exactly as before. Auto-approval only ever applies to requests that would otherwise need approval; eligibility policies with approval turned off are unaffected.

## When a request is auto-approved

All of the following must hold. The first failure sends the request to the approvers.

1. **Auto-approval** is turned on in **Settings**.
2. The requester is a member of an Identity Center group that has an **enabled** auto-approval policy.
3. That policy lists the account (directly, or through an OU) and the permission set.
4. The duration is no longer than the policy's **maximum duration**.
5. The start time is no more than the policy's **maximum start ahead** away. Requests scheduled further out go to a human, because the ticket is checked at request time, not at start time.
6. The ticket number field contains **exactly one** key matching the **ticket key pattern** (a full Jira URL works).
7. The Jira issue exists under that same key (a moved issue does not count), is not in a *Done* status category, and is **assigned to the requester**. The requester's TEAM email must exactly match the assignee's Jira email, so the assignee's email must be visible to the Jira account TEAM uses.

Any error (Jira unreachable, secret missing, unexpected response) is treated as a failed check.

## What TEAM records

- The request's approver is **TEAM auto-approval**, and the approval comment names the policy and the ticket result. Both appear in the audit views and notifications like a human approval.
- A comment is added to the Jira issue with the requester, account, permission set, start, duration, justification and TEAM request ID.
- If **ticket approval label** is set in Settings, that label is added to the issue, so auditors can list every auto-approved ticket with a JQL query such as `labels = team-approved`.

If the comment or label cannot be written, the approval still stands and the failure is logged in the teamRouter function's CloudWatch logs.

## Setup

### 1. Jira credentials

Create a Jira account (or use an existing service account) that can browse the projects whose tickets will be used, read users (so it can see email addresses), add comments and edit labels. With Jira Cloud scoped API tokens these scopes are enough:

`read:jira-work`, `read:jira-user`, `write:comment:jira`, `write:issue:jira`

Store the credentials in AWS Secrets Manager, in the TEAM account and region, as a secret named exactly `TEAM-ticket-validation`:

```sh
aws secretsmanager create-secret \
  --name TEAM-ticket-validation \
  --secret-string '{"baseUrl":"https://your-site.atlassian.net","email":"team-bot@example.com","apiToken":"<token>"}'
```

For a scoped token, `baseUrl` is `https://api.atlassian.com/ex/jira/<cloud-id>`. The teamRouter function can read only this secret.

### 2. Settings

In **Administration > Settings**:

| Setting | Meaning |
|---|---|
| Auto-approval | Master switch. Off means every request follows the normal approval flow. |
| Ticket key pattern | Regular expression for one ticket key, e.g. `PROJ-[1-9][0-9]*` or `(OPS\|SEC)-[0-9]+`. Defaults to any Jira-style key. |
| Ticket approval label | Optional label added to the issue on auto-approval. |

### 3. Policies

In **Administration > Auto-approval policies**, create one policy per Identity Center group, choosing accounts or OUs, permission sets, the maximum duration and the maximum start ahead, and enable it. Keep these narrower than the matching eligibility policies: they define what can be granted with no human involved.

## Operational notes

- Turning **Auto-approval** off in Settings takes effect for the next request; no deployment is needed.
- Auditors can read auto-approval policies; only admins can change them.
- Requesters can't approve their own requests, and auto-approval doesn't change that: the ticket must be assigned to the requester, and the approver recorded is TEAM itself.
