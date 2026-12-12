"""Structural checks on the Step Functions definitions
(amplify/backend/custom/stepfunctions). They cannot run the machines, but they
pin the paths that decide whether access is removed and whether anyone is told."""
import json
import os
import unittest

TEMPLATE = os.path.join(os.path.dirname(__file__), "..", "amplify", "backend", "custom", "stepfunctions",
                        "stepfunctions-cloudformation-template.json")


def machines():
    with open(TEMPLATE) as f:
        resources = json.load(f)["Resources"]
    return {name: r["Properties"]["Definition"] for name, r in resources.items()
            if r["Type"] == "AWS::StepFunctions::StateMachine"}


MACHINES = machines()


def targets(state):
    out = [state.get("Next"), state.get("Default")]
    out += [c.get("Next") for c in state.get("Choices", [])]
    out += [c.get("Next") for c in state.get("Catch", [])]
    return [t for t in out if t]


def paths(value):
    """Every JSONPath used as a Choice variable, however deeply nested."""
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "Variable":
                yield item
            else:
                yield from paths(item)
    elif isinstance(value, list):
        for item in value:
            yield from paths(item)


class StateMachineTests(unittest.TestCase):
    def test_every_transition_names_a_state_that_exists(self):
        for name, definition in MACHINES.items():
            states = definition["States"]
            self.assertIn(definition["StartAt"], states, name)
            for state_name, state in states.items():
                for target in targets(state):
                    self.assertIn(target, states, f"{name}: {state_name} -> {target}")

    def test_choice_variables_have_no_stray_whitespace(self):
        for name, definition in MACHINES.items():
            for path in paths(definition):
                self.assertEqual(path, path.strip(), f"{name}: {path!r}")

    def test_revoke_marks_the_session_ended_with_or_without_a_delete(self):
        states = MACHINES["RevokeStateMachine"]["States"]
        self.assertEqual(states["Overlap?"]["Choices"][0]["Next"], "Mark Ended")
        self.assertEqual(states["Revoke Permission"]["Next"], "Mark Ended")
        self.assertEqual(states["Mark Ended"]["Result"], "ended")
        self.assertEqual(states["Mark Ended"]["ResultPath"], "$.targetStatus")
        self.assertEqual(states["Mark Ended"]["Next"], "Notify Requester Session Ended")

    def test_a_failed_delete_is_not_marked_ended_and_is_notified(self):
        states = MACHINES["RevokeStateMachine"]["States"]
        catch = states["Revoke Permission"]["Catch"][0]
        self.assertEqual((catch["Next"], catch["ResultPath"]), ("Update Request Status", "$.statusError"))
        self.assertEqual(states["Update Request Status"]["Next"], "Revoke Error?")
        self.assertEqual(states["Revoke Error?"]["Choices"][0]["Next"], "Notify Error")
        # If the status cannot be written either, people are still told.
        self.assertEqual(states["Update Request Status"]["Catch"][0]["Next"], "Notify Error")

    def test_steps_that_lead_to_removing_access_are_retried(self):
        for machine, state in (("GrantStateMachine", "Revoke Permission"),
                               ("RevokeStateMachine", "DynamoDB GetStatus"),
                               ("ScheduleStateMachine", "Grant Permission")):
            retry = MACHINES[machine]["States"][state].get("Retry")
            self.assertTrue(retry, f"{machine}: {state} has no Retry")

    def test_identity_center_server_errors_are_retried(self):
        for machine in ("GrantStateMachine", "RevokeStateMachine"):
            state = next(s for s in MACHINES[machine]["States"].values()
                         if "ssoadmin" in s.get("Resource", ""))
            self.assertIn("SsoAdmin.InternalServerException", state["Retry"][0]["ErrorEquals"])

    def test_specific_retriers_come_before_the_catch_all(self):
        # States.TaskFailed matches almost everything; listed first it would
        # shadow the longer retry meant for Lambda service errors.
        for name, definition in MACHINES.items():
            for state_name, state in definition["States"].items():
                firsts = [r["ErrorEquals"][0] for r in state.get("Retry", [])]
                if "States.TaskFailed" in firsts:
                    self.assertEqual(firsts[-1], "States.TaskFailed", f"{name}: {state_name}")

    def test_a_status_that_cannot_be_written_is_notified_in_every_machine(self):
        for name, definition in MACHINES.items():
            for state_name, state in definition["States"].items():
                if state.get("Parameters", {}).get("FunctionName.$") == "$.fn_teamstatus_arn":
                    self.assertTrue(state.get("Catch"), f"{name}: {state_name} has no Catch")
        for name in ("ScheduleStateMachine", "ApprovalStateMachine"):
            states = MACHINES[name]["States"]
            self.assertEqual(states["Notify Status Error"]["Next"], "Status Update Failed")
            self.assertEqual(states["Status Update Failed"]["Type"], "Fail")

    def test_a_failed_status_write_is_retried(self):
        for name, definition in MACHINES.items():
            for state_name, state in definition["States"].items():
                if state.get("Parameters", {}).get("FunctionName.$") == "$.fn_teamstatus_arn":
                    errors = [e for r in state["Retry"] for e in r["ErrorEquals"]]
                    self.assertIn("States.TaskFailed", errors, f"{name}: {state_name}")


if __name__ == "__main__":
    unittest.main()
