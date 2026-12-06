from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from information_metrics import summarize  # noqa: E402
from verify_security_state_machine import check_model  # noqa: E402


class InformationMetricsTests(unittest.TestCase):
    def test_perfectly_correlated_balanced_fields(self) -> None:
        rows = [
            {"event": "allow", "result": "allow"},
            {"event": "allow", "result": "allow"},
            {"event": "deny", "result": "deny"},
            {"event": "deny", "result": "deny"},
        ]
        report = summarize(rows, "event", "result")
        self.assertEqual(report["records"], 4)
        self.assertEqual(report["bits"]["entropy_x"], 1.0)
        self.assertEqual(report["bits"]["mutual_information_xy"], 1.0)
        self.assertEqual(report["bits"]["conditional_entropy_y_given_x"], 0.0)

    def test_independent_fields_have_zero_empirical_mutual_information(self) -> None:
        rows = [
            {"x": "a", "y": "0"},
            {"x": "a", "y": "1"},
            {"x": "b", "y": "0"},
            {"x": "b", "y": "1"},
        ]
        report = summarize(rows, "x", "y")
        self.assertEqual(report["bits"]["mutual_information_xy"], 0.0)

    def test_missing_selected_field_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "missing selected field"):
            summarize([{"x": "a"}], "x", "y")

    def test_empty_dataset_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "no records"):
            summarize([], "x", "y")

    def test_record_limit_is_enforced(self) -> None:
        rows = [{"x": "a", "y": "0"}, {"x": "b", "y": "1"}]
        with self.assertRaisesRegex(ValueError, "record limit"):
            summarize(rows, "x", "y", max_records=1)

    def test_non_finite_numeric_category_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "must be finite"):
            summarize([{"x": float("nan"), "y": "allow"}], "x", "y")


class FiniteStateModelTests(unittest.TestCase):
    def test_reference_model_exhaustively_satisfies_invariants(self) -> None:
        result = check_model()
        self.assertEqual(result["result"], "all_reachable_states_satisfy_invariants")
        self.assertGreater(result["checked_states"], 0)
        self.assertGreater(result["transition_attempts"], 0)

    def test_deliberate_dispatch_bypass_is_detected(self) -> None:
        result = check_model(unsafe_dispatch=True)
        self.assertEqual(result["result"], "counterexample_found")
        self.assertIn(
            "dispatch_requires_valid_identity_policy_and_required_approval",
            result["violations"],
        )
        actions = [entry["action"] for entry in result["counterexample_trace"]]
        self.assertIn("dispatch_action", actions)


if __name__ == "__main__":
    unittest.main()
