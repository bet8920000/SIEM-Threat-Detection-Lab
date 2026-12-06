import json
import tempfile
import unittest
from pathlib import Path

from scripts.resource_guardrails import GuardrailError, load_profile, parse_key_values


ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "config/resource-guardrail-profile.example.json"


class ProfileValidationTests(unittest.TestCase):
    def test_example_profile_is_valid_and_requires_three_runs(self):
        profile = load_profile(PROFILE)
        self.assertEqual(profile["repetitions"], 3)
        self.assertEqual(profile["pids_max"], 4)
        self.assertLess(profile["cpu_quota_us"], profile["cpu_period_us"])

    def test_rejects_too_few_repetitions(self):
        data = json.loads(PROFILE.read_text(encoding="utf-8"))
        data["repetitions"] = 2
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / "profile.json"
            candidate.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(GuardrailError):
                load_profile(candidate)

    def test_rejects_memory_profile_that_cannot_fit_worker(self):
        data = json.loads(PROFILE.read_text(encoding="utf-8"))
        data["memory_max_bytes"] = 64 * 1024 * 1024
        data["memory_below_bytes"] = 48 * 1024 * 1024
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / "profile.json"
            candidate.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(GuardrailError):
                load_profile(candidate)

    def test_rejects_process_limit_that_is_not_isolatable(self):
        data = json.loads(PROFILE.read_text(encoding="utf-8"))
        data["pids_max"] = 3
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / "profile.json"
            candidate.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(GuardrailError):
                load_profile(candidate)


class CgroupMetricParsingTests(unittest.TestCase):
    def test_parses_cgroup_key_value_metrics(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cpu.stat"
            path.write_text("usage_usec 1234\nnr_periods 10\nnr_throttled 4\nthrottled_usec 555\n", encoding="ascii")
            self.assertEqual(parse_key_values(path), {
                "usage_usec": 1234,
                "nr_periods": 10,
                "nr_throttled": 4,
                "throttled_usec": 555,
            })

    def test_ignores_unexpected_non_numeric_metrics(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events"
            path.write_text("low 0\nunknown value\n", encoding="ascii")
            self.assertEqual(parse_key_values(path), {"low": 0})


if __name__ == "__main__":
    unittest.main()
