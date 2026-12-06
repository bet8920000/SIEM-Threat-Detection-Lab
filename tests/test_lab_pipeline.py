from __future__ import annotations

import json
import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from lab_pipeline import analyze, read_events  # noqa: E402


class LabPipelineTests(unittest.TestCase):
    def test_synthetic_fixture_generates_expected_review_candidates(self) -> None:
        events = read_events(ROOT / "sample-logs" / "lab-pipeline-events.jsonl")
        report = analyze(events)
        rules = {finding["rule_id"] for finding in report["findings"]}
        self.assertEqual(report["records_processed"], 8)
        self.assertEqual(
            rules,
            {
                "AUTH-FAILURE-BURST-01",
                "POLICY-DECISION-MISMATCH-01",
                "PRIVILEGE-CHANGE-UNVERIFIED-01",
                "INTEGRITY-CHANGE-REVIEW-01",
            },
        )
        self.assertEqual(report["mode"], "report_only")
        self.assertFalse(report["actions_executed"])

    def test_pipeline_fails_closed_on_unapproved_fields(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "event.jsonl"
            event = {
                "event_id": "e1", "timestamp": "2026-12-01T10:00:00Z",
                "source": "test", "host_id": "h1", "event_type": "auth_success",
                "outcome": "allow", "raw_token": "must-not-be-accepted",
            }
            path.write_text(json.dumps(event) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unapproved fields"):
                list(read_events(path))

    def test_non_scalar_policy_decision_is_rejected_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "event.jsonl"
            event = {
                "event_id": "e1", "timestamp": "2026-12-01T10:00:00Z",
                "source": "test", "host_id": "h1", "event_type": "agent_tool_allowed",
                "outcome": "allow", "policy_decision": ["allow"],
            }
            path.write_text(json.dumps(event) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "policy_decision must be allow or deny"):
                list(read_events(path))

    def test_duplicate_event_id_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            event = {
                "event_id": "same", "timestamp": "2026-12-01T10:00:00Z",
                "source": "test", "host_id": "h1", "event_type": "auth_success",
                "outcome": "allow",
            }
            row = json.dumps(event)
            path.write_text(row + "\n" + row + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate event_id"):
                list(read_events(path))

    def test_out_of_order_timestamps_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            events = [
                {"event_id": "e2", "timestamp": "2026-12-01T10:01:00Z", "source": "test", "host_id": "h1", "event_type": "auth_success", "outcome": "allow"},
                {"event_id": "e1", "timestamp": "2026-12-01T10:00:00Z", "source": "test", "host_id": "h1", "event_type": "auth_success", "outcome": "allow"},
            ]
            path.write_text("".join(json.dumps(row) + "\n" for row in events), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "sorted by timestamp"):
                list(read_events(path))

    def test_record_limit_is_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            events = [
                {"event_id": f"e{i}", "timestamp": f"2026-12-01T10:00:0{i}Z", "source": "test", "host_id": "h1", "event_type": "auth_success", "outcome": "allow"}
                for i in (0, 1)
            ]
            path.write_text("".join(json.dumps(row) + "\n" for row in events), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "record limit"):
                list(read_events(path, max_records=1))

    def test_line_byte_limit_is_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "oversized.jsonl"
            path.write_bytes(b"{" + b"a" * 4096 + b"}\n")
            with self.assertRaisesRegex(ValueError, "exceeds 4096 bytes"):
                list(read_events(path))

    def test_streaming_digest_matches_exact_input_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "event.jsonl"
            raw = (json.dumps({
                "event_id": "e1", "timestamp": "2026-12-01T10:00:00Z",
                "source": "test", "host_id": "h1", "event_type": "auth_success",
                "outcome": "allow",
            }) + "\n\n").encode("utf-8")
            path.write_bytes(raw)
            digest = hashlib.sha256()
            self.assertEqual(len(list(read_events(path, digest=digest))), 1)
            self.assertEqual(digest.hexdigest(), hashlib.sha256(raw).hexdigest())

    def test_auth_failure_threshold_is_configurable_and_bounded(self) -> None:
        events = list(read_events(ROOT / "sample-logs" / "lab-pipeline-events.jsonl"))
        report = analyze(iter(events), auth_failure_threshold=4)
        burst = next(f for f in report["findings"] if f["rule_id"] == "AUTH-FAILURE-BURST-01")
        self.assertEqual(len(burst["event_refs"]), 4)
        with self.assertRaisesRegex(ValueError, "between 2 and 100"):
            analyze(iter(events), auth_failure_threshold=1)


if __name__ == "__main__":
    unittest.main()
