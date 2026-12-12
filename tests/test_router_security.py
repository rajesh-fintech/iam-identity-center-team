"""Unit tests for the router's identity and self-approval checks
(teamRouter/src/index.py)."""
import importlib.util
import os
import sys
import types
import unittest
from unittest import mock

SRC = os.path.join(os.path.dirname(__file__), "..", "amplify", "backend", "function", "teamRouter", "src")
sys.path.insert(0, SRC)


def load_router():
    os.environ.update({
        "POLICY_TABLE_NAME": "p", "SETTINGS_TABLE_NAME": "s", "APPROVER_TABLE_NAME": "a",
        "REQUESTS_TABLE_NAME": "r", "AUTO_APPROVAL_TABLE_NAME": "aa",
    })
    sys.modules.setdefault("requests_aws_sign", types.SimpleNamespace(AWSV4Sign=object))
    with mock.patch("boto3.client"), mock.patch("boto3.resource"):
        spec = importlib.util.spec_from_file_location("router_security_index", os.path.join(SRC, "index.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    module.sso_instance = {"IdentityStoreId": "d-123", "InstanceArn": "arn:instance"}
    module.approval, module.schedule, module.reject, module.revoke = (
        "arn:approval", "arn:schedule", "arn:reject", "arn:revoke")
    return module


router = load_router()


def request(**overrides):
    r = {
        "id": "req-1", "status": "approved", "username": "idc_dev@example.com",
        "email": "dev@example.com", "approverId": "idc_lead@example.com", "approver": "lead@example.com",
    }
    r.update(overrides)
    return r


class SelfActionedTests(unittest.TestCase):
    def test_different_approver(self):
        self.assertFalse(router.is_self_actioned(request()))

    def test_same_username(self):
        self.assertTrue(router.is_self_actioned(request(approverId="idc_dev@example.com")))

    def test_same_username_different_case(self):
        self.assertTrue(router.is_self_actioned(request(approverId="IDC_Dev@Example.com")))

    def test_same_email_under_another_approver_id(self):
        # The approver email is derived by the router; a mismatch between the two
        # identifiers must never let a self-approval through.
        self.assertTrue(router.is_self_actioned(request(approver="Dev@Example.com")))

    def test_missing_approver_id(self):
        self.assertTrue(router.is_self_actioned(request(approverId=None)))

    def test_auto_approval_is_not_self(self):
        self.assertFalse(router.is_self_actioned(
            request(approverId="auto-approval", approver="TEAM auto-approval")))


class InvokeWorkflowTests(unittest.TestCase):
    def run_it(self, req, approval_required=True):
        with mock.patch.object(router, "invoke_approval_sm") as start, \
                mock.patch.object(router, "updateRequest") as update:
            router.invoke_workflow(req, approval_required, {}, {})
        return start, update

    def test_approved_by_someone_else_is_scheduled(self):
        start, update = self.run_it(request())
        self.assertEqual(start.call_args.args[1], router.schedule)
        update.assert_not_called()

    def test_self_approved_is_an_error_and_starts_nothing(self):
        start, update = self.run_it(request(approverId="idc_dev@example.com", approver="other@example.com"))
        start.assert_not_called()
        update.assert_called_once_with({"id": "req-1", "status": "error"})

    def test_self_rejected_is_an_error(self):
        start, update = self.run_it(request(status="rejected", approverId="idc_dev@example.com"))
        start.assert_not_called()
        update.assert_called_once_with({"id": "req-1", "status": "error"})

    def test_revoked_is_not_treated_as_an_approval(self):
        start, _ = self.run_it(request(status="revoked", approverId=None))
        self.assertEqual(start.call_args.args[1], router.revoke)


class RequestIsUpdatedTests(unittest.TestCase):
    def image(self, **fields):
        return {k: {"S": v} for k, v in fields.items()}

    def test_approved_without_approver_id_is_an_error(self):
        with mock.patch.object(router, "updateRequest") as update, \
                mock.patch.object(router, "updateApproverDetails") as details:
            done = router.request_is_updated("approved", self.image(status="approved"), "idc_dev", "req-1")
        self.assertFalse(done)
        details.assert_not_called()
        update.assert_called_once_with({"id": "req-1", "status": "error"})

    def test_revoked_without_revoker_id_is_an_error(self):
        with mock.patch.object(router, "updateRequest") as update:
            done = router.request_is_updated("revoked", self.image(status="revoked"), "idc_dev", "req-1")
        self.assertFalse(done)
        update.assert_called_once_with({"id": "req-1", "status": "error"})

    def test_approver_email_is_derived_from_the_stamped_id(self):
        image = self.image(status="approved", approverId="idc_lead@example.com")
        with mock.patch.object(router, "updateApproverDetails") as details:
            router.request_is_updated("approved", image, "idc_dev", "req-1")
        details.assert_called_once_with("req-1", "idc_lead@example.com")


class ProcessRecordTests(unittest.TestCase):
    def test_requester_without_identity_center_email_becomes_an_error(self):
        image = {"status": {"S": "pending"}, "username": {"S": "idc_ghost@example.com"},
                 "id": {"S": "req-1"}, "accountId": {"S": "111111111111"}, "roleId": {"S": "arn:ps"}}
        with mock.patch.object(router, "get_email", side_effect=ValueError("No email")), \
                mock.patch.object(router, "updateRequest") as update, \
                mock.patch.object(router, "invoke_approval_sm") as start:
            router.process_record(image)
        update.assert_called_once_with({"id": "req-1", "status": "error"})
        start.assert_not_called()


def full_image(**overrides):
    image = {
        "id": "req-1", "status": "revoked", "username": "idc_dev@example.com", "email": "dev@example.com",
        "duration": "8", "accountId": "111111111111", "accountName": "dev", "role": "Admin",
        "roleId": "arn:ps", "startTime": "2026-01-05T09:00:00.000Z", "justification": "fix",
        "revoker": "lead@example.com", "revokerId": "idc_lead@example.com",
    }
    image.update(overrides)
    return {k: {"S": v} for k, v in image.items()}


SETTINGS = {"item": {}, "approval_required": True, "expiry": 3600, "max_duration": "1", "notification_config": {}}


class RevokeIsNeverBlockedTests(unittest.TestCase):
    def process(self, image, **patches):
        with mock.patch.object(router, "check_settings", return_value=SETTINGS), \
                mock.patch.object(router, "get_user", return_value="user-1"), \
                mock.patch.object(router, "get_eligibility", **patches.get("eligibility", {"return_value": None})) as eligibility, \
                mock.patch.object(router, "updateRequest") as update, \
                mock.patch.object(router, "invoke_approval_sm") as start:
            router.process_record(image)
        return eligibility, update, start

    def test_revoke_starts_even_when_no_longer_eligible_or_over_the_duration_limit(self):
        # Duration 8 against a limit of 1, and eligibility that would fail.
        eligibility, update, start = self.process(full_image())
        self.assertEqual(start.call_args.args[1], router.revoke)
        self.assertEqual(start.call_args.args[0]["userId"], "user-1")
        eligibility.assert_not_called()
        update.assert_not_called()

    def test_a_pending_request_over_the_limit_is_still_refused(self):
        _, update, start = self.process(full_image(status="pending"))
        start.assert_not_called()
        update.assert_called_once_with({"id": "req-1", "status": "error"})

    def test_statuses_written_by_the_state_machines_are_left_alone(self):
        for status in ("in progress", "scheduled", "expired"):
            eligibility, update, start = self.process(full_image(status=status))
            eligibility.assert_not_called()
            update.assert_not_called()
            start.assert_not_called()


class FailLoudlyTests(unittest.TestCase):
    def client_error(self, code):
        from botocore.exceptions import ClientError
        return ClientError({"Error": {"Code": code, "Message": code}}, "StartExecution")

    def start(self, error):
        sfn = mock.Mock()
        sfn.start_execution.side_effect = error
        with mock.patch.object(router.boto3, "client", return_value=sfn):
            return router.invoke_approval_sm({"id": "req-1"}, "arn:revoke", {}, {})

    def test_a_workflow_that_does_not_start_is_raised(self):
        with self.assertRaises(Exception):
            self.start(self.client_error("ThrottlingException"))

    def test_a_record_delivered_twice_is_not_an_error(self):
        self.assertIsNone(self.start(self.client_error("ExecutionAlreadyExists")))

    def update(self, response, condition=None):
        post = mock.Mock()
        post.return_value.json.return_value = response
        with mock.patch.object(router, "requests", mock.Mock(post=post)), \
                mock.patch.object(router, "AWSV4Sign"), \
                mock.patch.object(router.boto3.session, "Session"):
            return router.updateRequest({"id": "req-1", "status": "error"}, condition)

    def test_a_failed_write_is_raised(self):
        with self.assertRaises(RuntimeError):
            self.update({"errors": [{"message": "boom"}]})

    def test_a_lost_conditional_write_is_not(self):
        self.assertIsNone(self.update({"errors": [{"errorType": "ConditionalCheckFailed"}]}, {"status": {"eq": "pending"}}))

    def test_a_successful_write_is_returned(self):
        self.assertEqual(self.update({"data": {"updateRequests": {"id": "req-1"}}})["data"]["updateRequests"]["id"], "req-1")

    def lookup(self, code):
        identitystore = mock.Mock()
        identitystore.get_user_id.side_effect = self.client_error(code)
        with mock.patch.object(router.boto3, "client", return_value=identitystore):
            return router.get_user("dev@example.com")

    def test_a_failed_user_lookup_is_raised_but_an_unknown_user_is_an_answer(self):
        with self.assertRaises(Exception):
            self.lookup("ThrottlingException")
        self.assertIsNone(self.lookup("ResourceNotFoundException"))

    def test_a_revoke_is_recorded_even_when_the_revoker_has_no_email(self):
        with mock.patch.object(router, "get_email", side_effect=ValueError("No email")), \
                mock.patch.object(router, "updateRequest") as update:
            router.updateRevokerDetails("req-1", "idc_lead@example.com")
        update.assert_called_once_with({"id": "req-1", "revoker": "idc_lead@example.com"})

    def test_a_failed_group_lookup_is_raised_not_read_as_no_groups(self):
        identitystore = mock.Mock()
        identitystore.get_paginator.return_value.paginate.side_effect = self.client_error("ThrottlingException")
        with mock.patch.object(router.boto3, "client", return_value=identitystore):
            with self.assertRaises(Exception):
                router.list_idc_group_membership("user-1")


class EligibilityTests(unittest.TestCase):
    DEV_8H = {"accounts": [{"id": "dev"}], "permissions": [{"id": "admin"}], "approvalRequired": True, "duration": "8"}
    PROD_1H = {"accounts": [{"id": "prod"}], "permissions": [{"id": "admin"}], "approvalRequired": True, "duration": "1"}
    PROD_1H_NO_APPROVAL = {**PROD_1H, "approvalRequired": False}
    PROD_8H = {**PROD_1H, "duration": "8"}

    def decide(self, policies, account="prod", hours="8"):
        return router.evaluate_eligibility({"accountId": account, "roleId": "admin", "time": hours}, policies)

    def test_a_longer_limit_on_another_account_does_not_carry_over(self):
        self.assertIsNone(self.decide([self.DEV_8H, self.PROD_1H]))
        self.assertEqual(self.decide([self.DEV_8H, self.PROD_1H], hours="1"), {"approval": True})
        self.assertEqual(self.decide([self.DEV_8H, self.PROD_1H], account="dev"), {"approval": True})

    def test_a_short_no_approval_policy_does_not_free_a_long_request_from_approval(self):
        policies = [self.PROD_1H_NO_APPROVAL, self.PROD_8H]
        self.assertEqual(self.decide(policies, hours="8"), {"approval": True})
        self.assertEqual(self.decide(policies, hours="1"), {"approval": False})

    def test_the_order_of_policies_does_not_matter(self):
        for policies in ([self.DEV_8H, self.PROD_1H], [self.PROD_1H, self.DEV_8H]):
            self.assertIsNone(self.decide(policies))

    def test_not_covered_at_all(self):
        self.assertIsNone(self.decide([self.DEV_8H]))
        self.assertIsNone(self.decide([]))

    def test_a_duration_below_one_hour_is_refused(self):
        self.assertIsNone(self.decide([self.PROD_8H], hours="0"))
        self.assertIsNone(self.decide([self.PROD_8H], hours="-1"))

    def test_each_policy_reports_its_own_limit(self):
        items = {"u": {"Item": {"duration": "8", "accounts": [{"id": "dev"}], "ous": [], "permissions": [], "approvalRequired": True}},
                 "g": {"Item": {"duration": "1", "accounts": [{"id": "prod"}], "ous": [], "permissions": [], "approvalRequired": True}}}
        with mock.patch.object(router, "get_entitlements", side_effect=lambda i: items[i]):
            self.assertEqual([p["duration"] for p in router.getEntitlements("u", ["g"])], ["8", "1"])


class GetEmailTests(unittest.TestCase):
    def identitystore(self, emails):
        client = mock.Mock()
        client.describe_user.return_value = {"UserName": "dev@example.com", "Emails": emails}
        return client

    def test_reads_primary_email_from_identity_center(self):
        client = self.identitystore([
            {"Value": "alias@example.com", "Primary": False},
            {"Value": "dev@example.com", "Primary": True},
        ])
        with mock.patch.object(router, "get_user", return_value="user-1") as get_user, \
                mock.patch.object(router.boto3, "client", return_value=client) as boto_client:
            self.assertEqual(router.get_email("idc_dev@example.com"), "dev@example.com")
        get_user.assert_called_once_with("dev@example.com")
        boto_client.assert_called_once_with("identitystore")
        client.describe_user.assert_called_once_with(IdentityStoreId="d-123", UserId="user-1")

    def test_cognito_is_never_consulted(self):
        client = self.identitystore([{"Value": "dev@example.com", "Primary": True}])
        with mock.patch.object(router, "get_user", return_value="user-1"), \
                mock.patch.object(router.boto3, "client", return_value=client) as boto_client:
            router.get_email("idc_dev@example.com")
        self.assertNotIn("cognito-idp", [c.args[0] for c in boto_client.call_args_list])

    def test_falls_back_to_first_email_when_none_is_primary(self):
        client = self.identitystore([{"Value": "dev@example.com"}])
        with mock.patch.object(router, "get_user", return_value="user-1"), \
                mock.patch.object(router.boto3, "client", return_value=client):
            self.assertEqual(router.get_email("idc_dev@example.com"), "dev@example.com")

    def test_unknown_user_raises(self):
        with mock.patch.object(router, "get_user", return_value=None):
            with self.assertRaises(ValueError):
                router.get_email("idc_ghost@example.com")

    def test_user_without_email_raises(self):
        client = self.identitystore([])
        with mock.patch.object(router, "get_user", return_value="user-1"), \
                mock.patch.object(router.boto3, "client", return_value=client):
            with self.assertRaises(ValueError):
                router.get_email("idc_dev@example.com")


if __name__ == "__main__":
    unittest.main()
