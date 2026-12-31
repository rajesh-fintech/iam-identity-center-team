---
layout: default
title: Auditor guide
nav_order: 6
parent: Guides
---

# Auditor Guide
{: .no_toc}

<details open markdown="block">
  <summary>
    Table of contents
  </summary>
  {: .text-delta }
- TOC
{:toc}
</details>

As an auditor, you have access to inspect the request approval/rejection history, as well as the session activity logs for in-progress and ended elevated access sessions.

## Inspect approval history
  1. Log into the application
  2. In the left-hand menu go to *Audit* &rarr; *Approval history*.
  3. Tick the approval you are interested in and click *View details*.
  4. Review the details of the approval request.
  5. If required, click on *Download* to download a CSV file with the details of all approved and rejected requests.

## Inspect session activity log
  1. Log into the application
  2. In the left-hand menu go to *Audit* &rarr; *Elevated access*.
  3. Tick the session you are interested in and click *View details*.
  4. Review the details of the session.
  5. Click on *Session Logs* to review what was done with the elevated access.
  6. If required click *Download* to download a CSV file with every action of the session.

### What the session activity shows

TEAM queries the CloudTrail Lake event data store for management events made in the session's account by the requester's Identity Center role session for the requested permission set. For every action you see the time, action, service, Region, whether it was a read or a write, whether it succeeded (and the error code if it did not), the source IP address, the affected resources and the request parameters. More columns (user agent, error message, event and request IDs) can be switched on under *Preferences*.

Above the table a summary counts the actions, the write actions, the failed and denied actions, and the number of services, Regions and source IP addresses involved. Use the selector next to the search bar to show only write actions or only failed and denied actions.

Members of the **Auditors** group can open the activity of any session. A requester can open their own sessions and an approver the sessions of requests they were an approver for. Membership of the Admin group alone does not give access to session activity; add the people who need it to the auditor group configured at deployment.

### Limits to be aware of

- **Window.** The query runs from the start of the session until the permission set's session duration after access ended, plus three hours for roles assumed with the session's credentials, because credentials issued just before access was removed stay valid for that long. Until that time has passed (plus about 15 minutes for CloudTrail delivery) the view says the session can still gain activity; use the refresh button to query again.
- **How events are tied to the request.** The **Origin** column says how each event belongs to the session. *Sign-in* is Identity Center signing the user in to the permission set's role (`AssumeRoleWithSAML`); the event shows the access key that was issued. *Session* is a call made with one of those keys. *Assumed role* is a call made with credentials the user obtained by assuming another IAM role during the session; TEAM follows the access key each `AssumeRole` call issued, up to three roles deep, and warns when a chain goes further. The role, account and access key of every event are available as columns and in the CSV.
- **Other accounts.** Actions under an assumed role in another account are listed only if the event data store collects that account's events, which requires an organization event data store.
- **Standing access.** If the user also holds the same permission set on the same account outside TEAM, sign-ins and actions made with it during the window are listed too; Identity Center gives no way to tell the two apart.
- **Resources the user created.** Actions taken by something the user created or started (a Lambda function, an EC2 instance profile, a CloudFormation stack role) are recorded under that resource's role.
- **Event types.** Only management events are collected, and only read or write events if the event data store was deployed with one of them. Data events (S3 object access, Lambda invocations) are not collected.
- **Retention.** Events are available for the retention period of the event data store (7 days by default). After that the session shows no activity. Export the CSV within that time if a record must be kept.
- **Overlapping sessions.** Two sessions of the same user for the same account and permission set whose windows overlap show the same events.
- **Size.** The 20,000 most recent events of a session are loaded. Request parameters, resources and other long values are cut at 2,000 characters, in the table and in the CSV; the full event is in CloudTrail under its event ID.

### Audit approvals and session logs demo
{: .no_toc}
<video width="750" height="420" frameborder="0" allowfullscreen controls>
<source src="https://d3f99z5n3ls8r1.cloudfront.net/videos/auditor_guides/auditor_inspect.mov">
</video>