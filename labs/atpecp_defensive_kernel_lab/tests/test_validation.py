import unittest

from validation.detection_validation import evaluate
from validation.load_validation import run


class ValidationPackTests(unittest.TestCase):
    def test_ground_truth_cases_match(self):
        result = evaluate()
        self.assertEqual(result["case_count"], 10)
        self.assertTrue(all(row["correct"] for row in result["cases"]))
        for metrics in result["by_signal"].values():
            self.assertEqual(metrics["fp"], 0)
            self.assertEqual(metrics["fn"], 0)

    def test_load_invariants(self):
        result = run(iterations=3)
        self.assertEqual(result["events_processed"], 690)
        self.assertTrue(result["invariants_bounded"])
        self.assertGreater(result["throughput_events_per_second"], 0)


if __name__ == "__main__":
    unittest.main()
