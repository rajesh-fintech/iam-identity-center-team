"""Unit tests for escaping of requester-typed text in TEAM notifications
(teamNotifications/src/index.py)."""
import importlib.util
import os
import sys
import types
import unittest
from unittest import mock

SRC = os.path.join(os.path.dirname(__file__), "..", "amplify", "backend", "function", "teamNotifications", "src")


def load():
    # The function's third-party imports are not needed to render a message.
    sys.modules.setdefault("slack_sdk", types.SimpleNamespace(WebClient=mock.Mock()))
    sys.modules.setdefault("slack_sdk.errors", types.SimpleNamespace(SlackApiError=Exception))
    if "dateutil" not in sys.modules:
        try:
            import dateutil  # noqa: F401
        except ImportError:
            sys.modules["dateutil"] = types.SimpleNamespace(parser=mock.Mock(), tz=mock.Mock())
    with mock.patch("boto3.Session"):
        spec = importlib.util.spec_from_file_location("notifications_index", os.path.join(SRC, "index.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return module


notifications = load()

PAYLOAD = '<a href="https://evil.example/login">Sign in to approve</a><script>x()</script>'


def event(**overrides):
    e = {
        "ses_notifications_enabled": True, "ses_source_email": "team@example.com",
        "approvalRequired": True, "status": "pending", "email": "dev@example.com",
        "approvers": ["lead@example.com"], "accountName": "dev", "accountId": "111111111111",
        "role": "ReadOnly", "startTime": "2026-01-05T09:00:00.000Z", "time": "2",
        "justification": PAYLOAD, "ticketNo": PAYLOAD, "sso_login_url": "https://sso.example.com/start",
    }
    e.update(overrides)
    return e


IN_PROGRESS_GRANT = {"AccountAssignmentCreationStatus": {"Status": "IN_PROGRESS"}}
IN_PROGRESS_REVOKE = {"AccountAssignmentDeletionStatus": {"Status": "IN_PROGRESS"}}


class ResolveStatusTests(unittest.TestCase):
    def status(self, **fields):
        return notifications.resolve_status({"approvalRequired": True, "status": "approved", **fields})

    def test_failed_revoke_is_an_error_not_a_started_session(self):
        self.assertEqual(self.status(grant=IN_PROGRESS_GRANT, statusError={"Error": "AccessDenied"}), "error")

    def test_failed_manual_revoke_is_an_error(self):
        self.assertEqual(self.status(status="revoked", statusError={"Error": "AccessDenied"}), "error")

    def test_failed_grant_is_an_error_not_an_approval(self):
        self.assertEqual(self.status(statusError={"Error": "AccessDenied"}), "error")
        self.assertEqual(self.status(approvalRequired=False, status="pending", statusError={"Error": "x"}), "error")

    def test_session_that_ends_without_a_delete_is_ended(self):
        # Another session still holds the assignment, so there is no revoke result.
        self.assertEqual(self.status(grant=IN_PROGRESS_GRANT, targetStatus="ended"), "ended")

    def test_revoke_without_approval_is_ended_not_scheduled(self):
        self.assertEqual(self.status(approvalRequired=False, status="revoked", revoke=IN_PROGRESS_REVOKE), "ended")

    def test_normal_lifecycle(self):
        self.assertEqual(self.status(status="pending"), "pending")
        self.assertEqual(self.status(), "approved")
        self.assertEqual(self.status(approvalRequired=False, status="pending"), "scheduled")
        self.assertEqual(self.status(grant=IN_PROGRESS_GRANT), "granted")
        self.assertEqual(self.status(approvalRequired=False, status="pending", grant=IN_PROGRESS_GRANT), "granted")
        self.assertEqual(self.status(grant=IN_PROGRESS_GRANT, revoke=IN_PROGRESS_REVOKE), "ended")
        for status in ("rejected", "cancelled", "expired"):
            self.assertEqual(self.status(status=status), status)

    def test_error_notification_is_sent_for_a_failed_revoke(self):
        with mock.patch.object(notifications, "send_ses_notification") as ses:
            notifications.lambda_handler(event(status="approved", grant=IN_PROGRESS_GRANT, statusError={"Error": "AccessDenied"}), None)
        self.assertIn("rror", ses.call_args.kwargs["subject"])


class EmailEscapingTests(unittest.TestCase):
    def render(self, **overrides):
        with mock.patch.object(notifications, "send_ses_notification") as ses:
            notifications.lambda_handler(event(**overrides), None)
        return ses.call_args.kwargs["message_html"] if ses.called else None

    def test_justification_and_ticket_are_escaped_for_approvers(self):
        body = self.render()
        self.assertNotIn("<script>", body)
        self.assertNotIn('href="https://evil.example/login"', body)
        self.assertIn("&lt;script&gt;x()&lt;/script&gt;", body)
        # The one real link is the TEAM sign-in URL.
        self.assertEqual(body.count("<a href="), 1)

    def test_every_status_escapes_request_text(self):
        rendered = []
        for status in ("pending", "approved", "rejected", "cancelled", "expired", "scheduled", "error"):
            body = self.render(status=status, approver="lead@example.com", accountName="<b>x</b>", role="<i>r</i>")
            if body is None:  # this status sends nothing for an approval-required request
                continue
            rendered.append(status)
            self.assertNotIn("<script>", body, status)
            self.assertNotIn("<b>x</b>", body, status)
            self.assertNotIn("<i>r</i>", body, status)
        self.assertGreaterEqual(len(rendered), 5, rendered)


class SlackEscapingTests(unittest.TestCase):
    def test_slack_control_characters_are_escaped(self):
        self.assertEqual(notifications.slack_escape("<!channel> a & b <https://evil|ok>"),
                         "&lt;!channel&gt; a &amp; b &lt;https://evil|ok&gt;")


if __name__ == "__main__":
    unittest.main()
