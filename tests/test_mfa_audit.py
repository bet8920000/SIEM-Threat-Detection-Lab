import json
import unittest
from pathlib import Path

from audits.mfa_audit import audit


class MfaAuditTests(unittest.TestCase):
    def test_synthetic_fixture_reports_gaps_without_network(self):
        fixture = Path(__file__).parents[1] / "audits" / "fixtures" / "mfa-lab.json"
        result = audit(json.loads(fixture.read_text(encoding="utf-8")))
        self.assertEqual(result["mode"], "OFFLINE_AUTHORIZED_POSTURE_AUDIT")
        self.assertEqual(result["authorization_ref"], "LAB-AUTH-2026-12-06")
        self.assertGreater(result["mfa_posture_score"], 0)
        self.assertLess(result["mfa_posture_score"], 100)
        self.assertTrue(any(item["control"] == "recovery_protected" for item in result["findings"]))
        self.assertIn("No network connections", result["scope_boundary"][0])

    def test_scope_reference_is_required(self):
        with self.assertRaisesRegex(ValueError, "authorization_ref"):
            audit({"system": "x", "environment": "lab", "controls": {}})


if __name__ == "__main__":
    unittest.main()
