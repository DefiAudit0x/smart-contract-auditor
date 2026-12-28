"""Closure register (Batch 0): requirements, statuses, decisions, report.

Register/report only. Every gate remains OPEN and Q6 remains GATE FAIL;
nothing here closes a gate or authorizes qualification.
"""
import json
import subprocess
import sys
import unittest
from pathlib import Path

from w1.lbs import closure

REGISTER_JSON = Path("w1/lbs/closure_register.json")


class TestClosureRegister(unittest.TestCase):
    def test_register_is_consistent(self):
        self.assertEqual(closure.validate_register(), [])

    def test_all_gates_open_q6_fail(self):
        report = closure.closure_report()
        self.assertEqual(report["q6"], closure.Q6_DISPOSITION)
        self.assertEqual(report["gates_total"], 10)
        self.assertEqual(report["gates_closed"], 0)
        self.assertEqual(report["steps_closed"], 0)
        self.assertTrue(all(g["status"] == "OPEN" for g in report["gates"]))

    def test_step_count_and_ids_unique(self):
        report = closure.closure_report()
        ids = [s["id"] for g in report["gates"] for s in g["steps"]]
        self.assertEqual(len(ids), report["steps_total"])
        self.assertEqual(len(set(ids)), len(ids))
        self.assertEqual(report["steps_total"], 35)

    def test_retention_settled_rest_pending(self):
        report = closure.closure_report()
        self.assertEqual(report["decisions_settled"], ["D-RETENTION"])
        self.assertIn("D-ROOT-CUSTODY", report["decisions_pending"])
        self.assertNotIn("D-RETENTION", report["decisions_pending"])

    def test_closed_without_evidence_is_a_problem(self):
        gate = closure.GateRequirement("G1", "t", (
            closure.ClosingStep("G1-1", "t", closure.CLOSED, "independent"),))
        problems = closure.validate_register((gate,), ())
        self.assertTrue(any("CLOSED without evidence" in p for p in problems))
        report = closure.closure_report((gate,), ())
        self.assertNotEqual(report["q6"], "PASS")

    def test_all_closed_with_evidence_passes(self):
        gate = closure.GateRequirement("G1", "t", (
            closure.ClosingStep("G1-1", "t", closure.CLOSED, "independent",
                                evidence_refs=("lbs:evidence:1",)),))
        report = closure.closure_report((gate,), ())
        self.assertEqual(report["q6"], "PASS")
        self.assertEqual(report["gates_closed"], 1)

    def test_awaiting_owner_needs_decision_entry(self):
        gate = closure.GateRequirement("G2", "t", (
            closure.ClosingStep("G2-1", "t",
                                closure.AWAITING_OWNER_DECISION, "live"),))
        problems = closure.validate_register((gate,), ())
        self.assertTrue(any("awaiting owner" in p for p in problems))

    def test_json_register_file_matches_code(self):
        self.assertTrue(REGISTER_JSON.exists())
        self.assertEqual(REGISTER_JSON.read_text(encoding="utf-8"),
                         closure.register_json())
        parsed = json.loads(REGISTER_JSON.read_text(encoding="utf-8"))
        self.assertEqual(parsed["q6"], closure.Q6_DISPOSITION)

    def test_cli_reports_fail_with_exit_1(self):
        proc = subprocess.run(
            [sys.executable, "scripts/lbs_closure_report.py", "--json"],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(json.loads(proc.stdout)["gates_closed"], 0)


if __name__ == "__main__":
    unittest.main()
