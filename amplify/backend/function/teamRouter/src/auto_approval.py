"""Conditional auto-approval for TEAM requests.

A pending request that needs approval is approved without a human only when
every check below passes. Any failure, missing setting or error returns a
"not auto-approved" decision and the request goes to the approvers as usual.

Checks, in order:
  * the requester is a member of an Identity Center group that has an enabled
    AutoApprovalPolicy item;
  * that policy lists the account (directly or through an OU) and the
    permission set;
  * the duration is above zero and within the policy's maxDuration;
  * the start time is readable and no more than maxStartAhead hours away;
  * the ticket field contains exactly one key matching ticketKeyPattern;
  * the ticket exists in Jira under that same key, is not in a Done status
    category, and is assigned to the requester (exact email match).

The evaluation is pure apart from the injected callables, so it can be unit
tested without AWS or Jira.
"""
import base64
import json
import re
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import requests

DEFAULT_TICKET_KEY_PATTERN = r"[A-Z][A-Z0-9]+-[1-9][0-9]*"
APPROVER_NAME = "TEAM auto-approval"
APPROVER_ID = "auto-approval"


@dataclass(frozen=True)
class Decision:
    auto: bool
    reason: str
    policy_name: str = ""
    ticket_key: str = ""


class TicketError(RuntimeError):
    pass


def _hours(value, default):
    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)


def _parse_time(value):
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else None


def policy_covers(policy, request, accounts_for_ou):
    """True if the policy lists the request's account (or one of its OUs) and permission set."""
    if request["roleId"] not in {p.get("id") for p in policy.get("permissions") or []}:
        return False
    if request["accountId"] in {a.get("id") for a in policy.get("accounts") or []}:
        return True
    for ou in policy.get("ous") or []:
        if request["accountId"] in {a.get("id") for a in accounts_for_ou(ou.get("id")) or []}:
            return True
    return False


def find_ticket_key(pattern, ticket_field):
    """The single ticket key in the field, or None if there is not exactly one."""
    keys = set(re.findall(rf"\b({pattern})\b", ticket_field or ""))
    return keys.pop() if len(keys) == 1 else None


def evaluate(request, settings, policies, accounts_for_ou, check_ticket, now=None):
    """Decide whether `request` may be auto-approved.

    policies: AutoApprovalPolicy items for the requester's groups.
    accounts_for_ou(ou_id) -> [{"id": ...}]
    check_ticket(key, requester_email) -> (ok: bool, reason: str); may raise.
    """
    if not settings.get("autoApprovalEnabled"):
        return Decision(False, "auto-approval is turned off")
    email = (request.get("email") or "").lower()
    if not email:
        return Decision(False, "requester email is not known yet")

    duration = _hours(request.get("time"), 0)
    start = _parse_time(request.get("startTime"))
    now = now or datetime.now(timezone.utc)

    matched = None
    reasons = []
    for policy in policies:
        name = policy.get("name") or policy.get("id")
        if not policy.get("enabled"):
            reasons.append(f"policy '{name}' is disabled")
            continue
        if not policy_covers(policy, request, accounts_for_ou):
            reasons.append(f"policy '{name}' does not cover this account and permission set")
            continue
        max_duration = _hours(policy.get("maxDuration"), 0)
        if not 0 < duration <= max_duration:
            reasons.append(f"policy '{name}': duration {duration:g}h is outside 0-{max_duration:g}h")
            continue
        if start is None:
            reasons.append(f"start time '{request.get('startTime')}' is not readable")
            continue
        max_ahead = _hours(policy.get("maxStartAhead"), 0)
        if start - now > timedelta(hours=max_ahead):
            reasons.append(f"policy '{name}': starts more than {max_ahead:g}h from now")
            continue
        matched = policy
        break
    if matched is None:
        return Decision(False, "; ".join(reasons) or "no auto-approval policy for the requester's groups")
    policy_name = matched.get("name") or matched.get("id")

    pattern = settings.get("ticketKeyPattern") or DEFAULT_TICKET_KEY_PATTERN
    try:
        key = find_ticket_key(pattern, request.get("ticketNo"))
    except re.error:
        return Decision(False, "ticket key pattern in Settings is not a valid regular expression")
    if key is None:
        return Decision(False, "ticket field does not contain exactly one ticket key", policy_name)

    try:
        ok, reason = check_ticket(key, email)
    except Exception as error:  # fail closed on any ticket-system error
        return Decision(False, f"ticket check failed: {error}", policy_name, key)
    if not ok:
        return Decision(False, reason, policy_name, key)
    return Decision(True, f"policy '{policy_name}'; {reason}", policy_name, key)


class JiraClient:
    """Minimal Jira Cloud REST client: issue lookup, user lookup, comment, label."""

    def __init__(self, base_url, email, api_token, timeout=10, session=None):
        if not (base_url and email and api_token):
            raise TicketError("Jira credentials are incomplete")
        self._base = base_url.rstrip("/")
        auth = base64.b64encode(f"{email}:{api_token}".encode()).decode()
        self._headers = {"Authorization": f"Basic {auth}", "Accept": "application/json"}
        self._timeout = timeout
        self._http = session or requests

    @classmethod
    def from_secret(cls, secret_string, **kwargs):
        data = json.loads(secret_string)
        return cls(data.get("baseUrl"), data.get("email"), data.get("apiToken"), **kwargs)

    def _request(self, method, path, params=None, body=None):
        response = self._http.request(
            method, f"{self._base}{path}", params=params, json=body,
            headers=self._headers, timeout=self._timeout,
        )
        if response.status_code == 404 and method == "GET":
            return None
        if response.status_code >= 400:
            raise TicketError(f"Jira returned HTTP {response.status_code} for {method} {path}")
        return response.json() if response.content else None

    def account_id(self, email):
        users = self._request("GET", "/rest/api/3/user/search", {"query": email}) or []
        # The search is fuzzy; only an exact, visible email counts.
        matches = [u.get("accountId") for u in users if (u.get("emailAddress") or "").lower() == email]
        return matches[0] if len(matches) == 1 else None

    def check(self, key, requester_email):
        issue = self._request(
            "GET", f"/rest/api/3/issue/{urllib.parse.quote(key)}", {"fields": "status,assignee"}
        )
        if issue is None:
            return False, f"{key} was not found"
        if issue.get("key") != key:
            # Jira follows moved issues; a different key is a different ticket.
            return False, f"{key} now resolves to {issue.get('key')}"
        try:
            status = issue["fields"]["status"]
            category = status["statusCategory"]["key"]
        except (KeyError, TypeError):
            raise TicketError(f"unexpected Jira response for {key}") from None
        if category == "done":
            return False, f"{key} is {status.get('name')}"
        assignee = issue["fields"].get("assignee")
        if not assignee:
            return False, f"{key} is unassigned"
        requester = self.account_id(requester_email)
        if requester is None:
            return False, f"no unique Jira user for {requester_email}"
        if assignee.get("accountId") != requester:
            return False, f"{key} is assigned to someone else"
        return True, f"{key} is {status.get('name')} and assigned to the requester"

    def comment(self, key, lines):
        doc = {"type": "doc", "version": 1, "content": [
            {"type": "paragraph", "content": [{"type": "text", "text": line}]} for line in lines if line
        ]}
        self._request("POST", f"/rest/api/3/issue/{urllib.parse.quote(key)}/comment", body={"body": doc})

    def add_label(self, key, label):
        self._request(
            "PUT", f"/rest/api/3/issue/{urllib.parse.quote(key)}",
            params={"notifyUsers": "false"}, body={"update": {"labels": [{"add": label}]}},
        )


def approval_comment(request, decision):
    return [
        f"AWS access approved by {APPROVER_NAME} ({decision.reason}).",
        f"Requester: {request.get('email')}",
        f"Account: {request.get('accountName')} ({request.get('accountId')})",
        f"Permission set: {request.get('role')}",
        f"Start: {request.get('startTime')}, duration: {request.get('time')}h",
        f"Justification: {request.get('justification')}",
        f"TEAM request: {request.get('id')}",
    ]
