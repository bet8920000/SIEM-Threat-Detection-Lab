import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import shield

class ShieldTests(unittest.TestCase):
    def test_risk_bounded(self):
        e={"category":"network","severity":"critical","novelty":1,"asset_criticality":1,"confidence":1}
        self.assertGreaterEqual(shield.risk_score(e),0)
        self.assertLessEqual(shield.risk_score(e),1)
    def test_graph_propagation(self):
        nodes={"a":{"risk":1.0},"b":{"risk":0.0}}
        out=shield.propagate_risk(nodes,[{"source":"a","target":"b","weight":1.0}])
        self.assertGreater(out["b"],0)
    def test_detection_correlates(self):
        events=[{"host":"h","kind":"file_change"} for _ in range(6)]
        self.assertEqual(len(shield.classify_events(events)),1)
    def test_optimizer_with_budget(self):
        nodes={"a":{"risk":1.0}}
        controls=[{"id":"c","protects":["a"],"cost":1,"effectiveness":0.9,"disruption":0.0}]
        result=shield.choose_controls(nodes,controls,budget=1)
        self.assertEqual(result["selected_controls"],["c"])
    def test_audit_detects_tampering(self):
        key=b"test"
        chain=shield.chained_audit([{"x":1},{"x":2}],key)
        self.assertTrue(shield.verify_chain(chain,key))
        chain[0]["record"]["x"]=9
        self.assertFalse(shield.verify_chain(chain,key))
    def test_timeout_kills_process(self):
        result=shield.run_bounded([sys.executable,"-c","while True: pass"],0.2)
        self.assertEqual(result["status"],"timeout_killed")
    def test_normal_process_completes(self):
        result=shield.run_bounded([sys.executable,"-c","print('ok')"],2)
        self.assertEqual(result["status"],"completed")
        self.assertIn("ok",result["stdout"])

    def test_extreme_demo_is_synthetic_and_bounded(self):
        result=shield.extreme_demo()
        self.assertEqual(result["mode"], "SIMULATED_ONLY_EXTREME")
        self.assertEqual(result["host_count"], 5)
        self.assertGreaterEqual(result["event_count"], 200)
        self.assertTrue(result["audit_chain_valid"])
        self.assertIn("no network", result["safety_boundary"])
        self.assertTrue(all(0.0 <= value <= 1.0 for value in result["propagated_graph_risk"].values()))

    def test_extreme_graph_cycle_remains_bounded(self):
        nodes={"a":{"risk":1.0},"b":{"risk":0.0},"c":{"risk":0.0}}
        edges=[{"source":"a","target":"b","weight":1.0},
               {"source":"b","target":"c","weight":1.0},
               {"source":"c","target":"a","weight":1.0}]
        result=shield.propagate_risk(nodes,edges,iterations=100)
        self.assertTrue(all(0.0 <= value <= 1.0 for value in result.values()))

if __name__ == "__main__":
    unittest.main()
