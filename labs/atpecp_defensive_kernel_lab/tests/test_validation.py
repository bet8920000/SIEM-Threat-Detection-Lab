import unittest

from validation.detection_validation import evaluate
from validation.load_validation import run
from validation.contamination_validation import evaluate as evaluate_contamination
from validation.formal_invariants import verify as verify_formal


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

    def test_contamination_resilience_and_declared_blind_spot(self):
        result = evaluate_contamination()
        self.assertEqual(result["case_count"], 6)
        self.assertTrue(all(row["correct"] for row in result["results"]))
        self.assertEqual(result["rejected_contamination_cases"], 4)
        self.assertEqual(result["schema_valid_blind_spots"], ["schema_valid_semantic_poisoning"])

    def test_formal_invariants(self):
        result = verify_formal()
        self.assertTrue(result["all_pass"])
        self.assertLess(result["graph"]["contraction_factor"], 1)
        self.assertGreater(result["finite_state"]["checked_states"], 0)


if __name__ == "__main__":
    unittest.main()
