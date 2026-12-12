"""Unit tests for conditional auto-approval (teamRouter/src/auto_approval.py)
and its wiring in the router (try_auto_approve)."""
import importlib.util
import json
import os
import sys
import types
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

SRC = os.path.join(os.path.dirname(__file__), "..", "amplify", "backend", "function", "teamRouter", "src")
sys.path.insert(0, SRC)
import auto_approval as aa  # noqa: E402

NOW = datetime(2026, 1, 5, 9, 0, tzinfo=timezone.utc)
SETTINGS = {"autoApprovalEnabled": True, "ticketKeyPattern": "PROJ-[1-9][0-9]*"}
POLICY = {
    "id": "group-1",
    "name": "platform-oncall",
    "enabled": True,
    "accounts": [{"id": "111111111111", "name": "dev"}],
    "ous": [{"id": "ou-abc", "name": "sandbox"}],
    "permissions": [{"id": "arn:ps/read", "name": "ReadOnly"}],
    "maxDuration": "4",
    "maxStartAhead": "12",
}


def request(**overrides):
    r = {
        "id": "req-1",
        "email": "dev@example.com",
        "accountId": "111111111111",
        "accountName": "dev",
        "roleId": "arn:ps/read",
        "role": "ReadOnly",
        "time": "2",
        "startTime": (NOW + timedelta(minutes=5)).isoformat(),
        "ticketNo": "PROJ-42",
        "justification": "debug",
    }
    r.update(overrides)
    return r


def ou_accounts(ou_id):
    return [{"id": "222222222222"}] if ou_id == "ou-abc" else []


def ticket_ok(key, email):
    return True, f"{key} is In Progress and assigned to the requester"


def decide(req=None, settings=SETTINGS, policies=(POLICY,), check=ticket_ok, prior=None):
    return aa.evaluate(req or request(), settings, list(policies), ou_accounts, check, now=NOW,
                       prior_approvals=prior)


class EvaluateTests(unittest.TestCase):
    def test_approves_when_everything_matches(self):
        d = decide()
        self.assertTrue(d.auto)
        self.assertEqual(d.ticket_key, "PROJ-42")
        self.assertEqual(d.policy_name, "platform-oncall")

    def test_account_through_ou(self):
        self.assertTrue(decide(request(accountId="222222222222")).auto)

    def test_turned_off(self):
        self.assertFalse(decide(settings={**SETTINGS, "autoApprovalEnabled": False}).auto)

    def test_no_policy(self):
        self.assertFalse(decide(policies=()).auto)

    def test_disabled_policy(self):
        self.assertFalse(decide(policies=({**POLICY, "enabled": False},)).auto)

    def test_unlisted_account(self):
        self.assertFalse(decide(request(accountId="333333333333")).auto)

    def test_unlisted_permission_set(self):
        self.assertFalse(decide(request(roleId="arn:ps/admin")).auto)

    def test_duration_over_limit(self):
        self.assertFalse(decide(request(time="5")).auto)

    def test_zero_or_bad_duration(self):
        self.assertFalse(decide(request(time="0")).auto)
        self.assertFalse(decide(request(time="abc")).auto)

    def test_starts_too_far_ahead(self):
        self.assertFalse(decide(request(startTime=(NOW + timedelta(hours=13)).isoformat())).auto)

    def test_unreadable_or_naive_start(self):
        self.assertFalse(decide(request(startTime="tomorrow")).auto)
        self.assertFalse(decide(request(startTime="2026-01-05T09:05:00")).auto)

    def test_second_policy_can_match(self):
        narrow = {**POLICY, "id": "group-0", "name": "narrow", "permissions": []}
        self.assertTrue(decide(policies=(narrow, POLICY)).auto)

    def test_ticket_key_required_once(self):
        self.assertFalse(decide(request(ticketNo="")).auto)
        self.assertFalse(decide(request(ticketNo="PROJ-1 and PROJ-2")).auto)
        self.assertFalse(decide(request(ticketNo="OTHER-1")).auto)

    def test_ticket_key_in_url(self):
        d = decide(request(ticketNo="https://jira.example.com/browse/PROJ-42"))
        self.assertTrue(d.auto)
        self.assertEqual(d.ticket_key, "PROJ-42")

    def test_default_pattern(self):
        self.assertTrue(decide(settings={"autoApprovalEnabled": True}).auto)

    def test_invalid_pattern_fails_closed(self):
        self.assertFalse(decide(settings={**SETTINGS, "ticketKeyPattern": "PROJ-["}).auto)

    def test_ticket_rejected(self):
        d = decide(check=lambda k, e: (False, f"{k} is Done"))
        self.assertFalse(d.auto)
        self.assertIn("Done", d.reason)

    def test_ticket_error_fails_closed(self):
        def boom(k, e):
            raise aa.TicketError("timeout")
        self.assertFalse(decide(check=boom).auto)

    def test_pattern_with_its_own_group(self):
        settings = {**SETTINGS, "ticketKeyPattern": "(OPS|SEC)-[0-9]+"}
        seen = []
        d = decide(request(ticketNo="see SEC-7"), settings=settings,
                   check=lambda key, email: (seen.append(key) or True, "ok"))
        self.assertTrue(d.auto)
        self.assertEqual(seen, ["SEC-7"])

    def test_ticket_already_used(self):
        d = decide(prior=lambda key: 1)
        self.assertFalse(d.auto)
        self.assertIn("already been used", d.reason)

    def test_ticket_reuse_limit_from_settings(self):
        settings = {**SETTINGS, "ticketMaxAutoApprovals": "3"}
        self.assertTrue(decide(settings=settings, prior=lambda key: 2).auto)
        self.assertFalse(decide(settings=settings, prior=lambda key: 3).auto)

    def test_bad_reuse_limit_means_one(self):
        for bad in ("0", "-4", "many", None):
            settings = {**SETTINGS, "ticketMaxAutoApprovals": bad}
            self.assertFalse(decide(settings=settings, prior=lambda key: 1).auto, bad)

    def test_history_error_fails_closed(self):
        def boom(key):
            raise RuntimeError("AppSync down")
        d = decide(prior=boom)
        self.assertFalse(d.auto)
        self.assertIn("ticket history check failed", d.reason)

    def test_used_ticket_is_not_looked_up_in_jira(self):
        calls = []
        decide(check=lambda key, email: (calls.append(key) or True, "ok"), prior=lambda key: 1)
        self.assertEqual(calls, [])

    def test_required_statuses_setting(self):
        self.assertEqual(aa.required_statuses({"ticketRequiredStatuses": " Approved , In Progress,"}),
                         {"approved", "in progress"})
        self.assertEqual(aa.required_statuses({}), set())

    def test_missing_email(self):
        self.assertFalse(decide(request(email=None)).auto)


class FakeResponse:
    def __init__(self, status, body=None):
        self.status_code = status
        self._body = body
        self.content = b"" if body is None else json.dumps(body).encode()

    def json(self):
        return self._body


class FakeSession:
    def __init__(self, issue, users, status=200):
        self.issue, self.users, self.status, self.calls = issue, users, status, []

    def request(self, method, url, **kw):
        self.calls.append((method, url, kw))
        if "/user/search" in url:
            return FakeResponse(200, self.users)
        if method == "GET":
            return FakeResponse(self.status, self.issue)
        return FakeResponse(204)


def issue(key="PROJ-42", category="indeterminate", assignee="acc-1", reporter="acc-7", status="In Progress"):
    return {"key": key, "fields": {
        "status": {"name": status, "statusCategory": {"key": category}},
        "assignee": {"accountId": assignee} if assignee else None,
        "reporter": {"accountId": reporter} if reporter else None,
    }}


USERS = [{"accountId": "acc-1", "emailAddress": "dev@example.com"},
         {"accountId": "acc-2", "emailAddress": "dev@example.com.au"}]


def jira(session):
    return aa.JiraClient("https://jira.example.com", "bot@example.com", "t", session=session)


class JiraTests(unittest.TestCase):
    def test_valid_ticket(self):
        ok, _ = jira(FakeSession(issue(), USERS)).check("PROJ-42", "dev@example.com")
        self.assertTrue(ok)

    def test_not_found(self):
        ok, _ = jira(FakeSession(None, USERS, status=404)).check("PROJ-42", "dev@example.com")
        self.assertFalse(ok)

    def test_moved(self):
        ok, _ = jira(FakeSession(issue(key="NEW-7"), USERS)).check("PROJ-42", "dev@example.com")
        self.assertFalse(ok)

    def test_done(self):
        ok, _ = jira(FakeSession(issue(category="done"), USERS)).check("PROJ-42", "dev@example.com")
        self.assertFalse(ok)

    def test_unassigned(self):
        ok, _ = jira(FakeSession(issue(assignee=None), USERS)).check("PROJ-42", "dev@example.com")
        self.assertFalse(ok)

    def test_assigned_to_someone_else(self):
        ok, _ = jira(FakeSession(issue(assignee="acc-9"), USERS)).check("PROJ-42", "dev@example.com")
        self.assertFalse(ok)

    def test_raised_by_requester_is_rejected(self):
        ok, reason = jira(FakeSession(issue(reporter="acc-1"), USERS)).check("PROJ-42", "dev@example.com")
        self.assertFalse(ok)
        self.assertIn("raised by the requester", reason)

    def test_no_reporter_is_rejected(self):
        ok, _ = jira(FakeSession(issue(reporter=None), USERS)).check("PROJ-42", "dev@example.com")
        self.assertFalse(ok)

    def test_raised_by_requester_allowed_by_setting(self):
        ok, _ = jira(FakeSession(issue(reporter="acc-1"), USERS)).check(
            "PROJ-42", "dev@example.com", allow_self_reported=True)
        self.assertTrue(ok)

    def test_required_status(self):
        client = jira(FakeSession(issue(status="In Progress"), USERS))
        ok, reason = client.check("PROJ-42", "dev@example.com", required_statuses={"approved"})
        self.assertFalse(ok)
        self.assertIn("not a status that allows auto-approval", reason)
        ok, _ = jira(FakeSession(issue(status="Approved"), USERS)).check(
            "PROJ-42", "dev@example.com", required_statuses={"approved"})
        self.assertTrue(ok)

    def test_reporter_is_requested_from_jira(self):
        s = FakeSession(issue(), USERS)
        jira(s).check("PROJ-42", "dev@example.com")
        self.assertEqual(s.calls[0][2]["params"], {"fields": "status,assignee,reporter"})

    def test_hidden_email_means_no_match(self):
        ok, _ = jira(FakeSession(issue(), [{"accountId": "acc-1"}])).check("PROJ-42", "dev@example.com")
        self.assertFalse(ok)

    def test_http_error_raises(self):
        with self.assertRaises(aa.TicketError):
            jira(FakeSession(issue(), USERS, status=500)).check("PROJ-42", "dev@example.com")

    def test_incomplete_secret(self):
        with self.assertRaises(aa.TicketError):
            aa.JiraClient.from_secret(json.dumps({"baseUrl": "https://jira.example.com"}))

    def test_comment_and_label(self):
        s = FakeSession(issue(), USERS)
        c = jira(s)
        c.comment("PROJ-42", ["a", "", "b"])
        c.add_label("PROJ-42", "team-approved")
        (m1, u1, k1), (m2, u2, k2) = s.calls
        self.assertEqual((m1, m2), ("POST", "PUT"))
        self.assertEqual(len(k1["json"]["body"]["content"]), 2)
        self.assertEqual(k2["json"], {"update": {"labels": [{"add": "team-approved"}]}})
        self.assertEqual(k2["params"], {"notifyUsers": "false"})


def load_router():
    os.environ.update({
        "POLICY_TABLE_NAME": "p", "SETTINGS_TABLE_NAME": "s", "APPROVER_TABLE_NAME": "a",
        "REQUESTS_TABLE_NAME": "r", "AUTO_APPROVAL_TABLE_NAME": "aa",
    })
    sys.modules.setdefault("requests_aws_sign", types.SimpleNamespace(AWSV4Sign=object))
    with mock.patch("boto3.client"), mock.patch("boto3.resource"):
        spec = importlib.util.spec_from_file_location("router_index", os.path.join(SRC, "index.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return module


router = load_router()


class TryAutoApproveTests(unittest.TestCase):
    def setUp(self):
        self.client = mock.Mock()
        self.client.check.return_value = (True, "PROJ-42 is In Progress and assigned to the requester")
        patches = [
            mock.patch.object(router, "list_idc_group_membership", return_value=[{"GroupId": "group-1"}]),
            mock.patch.object(router, "get_auto_approval_policies", return_value=[POLICY]),
            mock.patch.object(router, "list_account_for_ou", side_effect=ou_accounts),
            mock.patch.object(router, "ticket_client", return_value=self.client),
            mock.patch.object(router, "count_auto_approvals", return_value=0),
            mock.patch.object(aa, "datetime", wraps=datetime, **{"now.return_value": NOW}),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def run_it(self, settings=None, update_result=None):
        settings = settings or {**SETTINGS, "ticketApprovalLabel": "team-approved"}
        with mock.patch.object(router, "updateRequest", return_value=update_result) as update:
            done = router.try_auto_approve(request(), "user-1", settings)
        return done, update

    def test_approves_comments_and_labels(self):
        done, update = self.run_it(update_result={"data": {}})
        self.assertTrue(done)
        args, kwargs = update.call_args
        self.assertEqual(args[0]["status"], "approved")
        self.assertEqual(args[0]["approverId"], aa.APPROVER_ID)
        self.assertEqual(kwargs["condition"], {"status": {"eq": "pending"}})
        self.client.comment.assert_called_once()
        self.client.add_label.assert_called_once_with("PROJ-42", "team-approved")

    def test_no_label_when_unset(self):
        done, _ = self.run_it(settings=SETTINGS, update_result={"data": {}})
        self.assertTrue(done)
        self.client.add_label.assert_not_called()

    def test_conditional_update_lost(self):
        done, _ = self.run_it(update_result=None)
        self.assertFalse(done)
        self.client.comment.assert_not_called()

    def test_ticket_writeback_failure_keeps_approval(self):
        self.client.comment.side_effect = aa.TicketError("HTTP 403")
        done, _ = self.run_it(update_result={"data": {}})
        self.assertTrue(done)

    def test_ticket_rules_from_settings_reach_jira(self):
        settings = {**SETTINGS, "ticketRequiredStatuses": "Approved", "ticketAllowSelfReported": True}
        self.run_it(settings=settings, update_result={"data": {}})
        self.client.check.assert_called_once_with(
            "PROJ-42", "dev@example.com", required_statuses={"approved"}, allow_self_reported=True)

    def test_self_reported_tickets_refused_by_default(self):
        self.run_it(update_result={"data": {}})
        self.assertFalse(self.client.check.call_args.kwargs["allow_self_reported"])

    def test_used_ticket_goes_to_humans(self):
        router.count_auto_approvals.return_value = 1
        done, update = self.run_it()
        self.assertFalse(done)
        update.assert_not_called()

    def test_history_failure_goes_to_humans(self):
        router.count_auto_approvals.side_effect = RuntimeError("AppSync returned errors")
        done, update = self.run_it()
        self.assertFalse(done)
        update.assert_not_called()

    def test_off_does_nothing(self):
        done, update = self.run_it(settings={"autoApprovalEnabled": False})
        self.assertFalse(done)
        update.assert_not_called()

    def test_secret_failure_goes_to_humans(self):
        router.ticket_client.side_effect = Exception("AccessDenied")
        done, update = self.run_it()
        self.assertFalse(done)
        update.assert_not_called()


class CountAutoApprovalsTests(unittest.TestCase):
    def test_counts_exact_key_on_other_requests_across_pages(self):
        pages = [
            {"requestByApproverAndStatus": {"items": [
                {"id": "req-1", "ticketNo": "PROJ-42"},          # the request being decided
                {"id": "req-2", "ticketNo": "see PROJ-42"},      # counts
                {"id": "req-3", "ticketNo": "PROJ-421"},         # longer key, not this ticket
            ], "nextToken": "t1"}},
            {"requestByApproverAndStatus": {"items": [
                {"id": "req-4", "ticketNo": "https://jira/browse/PROJ-42"},  # counts
                {"id": "req-5", "ticketNo": None},
            ], "nextToken": None}},
        ]
        with mock.patch.object(router, "query_appsync", side_effect=pages) as query:
            self.assertEqual(router.count_auto_approvals("PROJ-42", "PROJ-[1-9][0-9]*", "req-1"), 2)
        first = query.call_args_list[0].args[1]
        self.assertEqual(first["approverId"], aa.APPROVER_ID)
        self.assertEqual(first["filter"], {"ticketNo": {"contains": "PROJ-42"}})
        self.assertEqual(query.call_args_list[1].args[1]["nextToken"], "t1")


if __name__ == "__main__":
    unittest.main()
