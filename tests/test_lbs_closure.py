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

    def test_all_owner_decisions_settled_none_pending(self):
        report = closure.closure_report()
        self.assertEqual(report["decisions_pending"], [])
        self.assertEqual(len(report["decisions_settled"]), 11)
        self.assertIn("D-RETENTION", report["decisions_settled"])
        packet_ids = [
            "D-SEALING-AUTHORITY", "D-CONSENT-SEMANTICS",
            "D-ANCHOR-INFRA", "D-CAPTURE-METHOD", "D-TRUSTED-CLOCK",
            "D-ROOT-CUSTODY", "D-PRODUCERS", "D-ADOPTION",
            "D-COMPAT-POLICY", "D-K13-STANDARD",
        ]
        details = {d["id"]: d for d in report["decision_details"]}
        for decision_id in packet_ids:
            detail = details[decision_id]
            self.assertEqual(detail["status"], "settled")
            self.assertEqual(detail["chosen_option"], "A")
            self.assertEqual(detail["decided_on"], "2026-12-30")
            self.assertTrue(detail["choice_text"])
            self.assertIn("still required", detail["note"])
            self.assertIn("no step closed", detail["note"])
        # Option A for adoption is deferral until independent review,
        # not adoption itself.
        self.assertIn("not adoption", details["D-ADOPTION"]["note"])
        statuses = [step["status"] for gate in report["gates"]
                    for step in gate["steps"]]
        self.assertNotIn(closure.AWAITING_OWNER_DECISION, statuses)
        self.assertEqual(report["steps_closed"], 0)
        self.assertEqual(report["gates_closed"], 0)
        self.assertEqual(report["q6"], closure.Q6_DISPOSITION)

    def test_settled_decision_requires_date_and_choice_text(self):
        decision = closure.DecisionEntry(
            "D-TEST", "t", "settled", ("G1",))
        problems = closure.validate_register(
            closure.GATE_REQUIREMENTS[:1], (decision,))
        self.assertTrue(any("settled without" in p for p in problems))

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

    def test_closed_on_weaker_declared_evidence_is_a_problem(self):
        for status in (closure.CLOSED,
                       closure.INDEPENDENTLY_VERIFIED):
            gate = closure.GateRequirement("G1", "t", (
                closure.ClosingStep(
                    "G1-1", "t", status, "independent",
                    evidence_refs=("lbs:evidence:1",),
                    evidence_kinds=("synthetic",)),))
            problems = closure.validate_register((gate,), ())
            self.assertTrue(
                any("weaker than required independent" in p
                    for p in problems), problems)
            self.assertNotEqual(
                closure.closure_report((gate,), ())["q6"], "PASS")

    def test_closed_on_qualifying_declared_evidence_passes(self):
        gate = closure.GateRequirement("G1", "t", (
            closure.ClosingStep(
                "G1-1", "t", closure.CLOSED, "live",
                evidence_refs=("lbs:evidence:1",),
                evidence_kinds=("independent",)),))
        self.assertEqual(closure.validate_register((gate,), ()), [])
        report = closure.closure_report((gate,), ())
        self.assertEqual(report["q6"], "PASS")
        self.assertEqual(
            report["gates"][0]["steps"][0]["evidence_kinds"],
            ["independent"])

    def test_kind_declared_in_ref_prefix_is_checked(self):
        gate = closure.GateRequirement("G1", "t", (
            closure.ClosingStep(
                "G1-1", "t", closure.CLOSED, "independent",
                evidence_refs=("synthetic:evidence:1",)),))
        problems = closure.validate_register((gate,), ())
        self.assertTrue(any("weaker than required" in p
                            for p in problems), problems)
        gate = closure.GateRequirement("G1", "t", (
            closure.ClosingStep(
                "G1-1", "t", closure.CLOSED, "independent",
                evidence_refs=("independent:evidence:1",)),))
        self.assertEqual(closure.validate_register((gate,), []), [])

    def test_declared_evidence_kinds_must_match_refs(self):
        gate = closure.GateRequirement("G1", "t", (
            closure.ClosingStep(
                "G1-1", "t", closure.CLOSED, "live",
                evidence_refs=("lbs:evidence:1",),
                evidence_kinds=("live", "live")),))
        problems = closure.validate_register((gate,), ())
        self.assertTrue(any("do not match" in p for p in problems))
        gate = closure.GateRequirement("G1", "t", (
            closure.ClosingStep(
                "G1-1", "t", closure.CLOSED, "live",
                evidence_refs=("lbs:evidence:1",),
                evidence_kinds=("bogus",)),))
        problems = closure.validate_register((gate,), ())
        self.assertTrue(any("unknown declared evidence kind" in p
                            for p in problems))

    def test_malformed_evidence_refs_are_a_problem(self):
        for refs in ("independent:evidence:1", ("",), (1,)):
            gate = closure.GateRequirement("G1", "t", (
                closure.ClosingStep(
                    "G1-1", "t", closure.CLOSED, "independent",
                    evidence_refs=refs),))
            problems = closure.validate_register((gate,), ())
            self.assertTrue(any("evidence refs must be" in p
                                for p in problems), problems)

    def test_json_escapes_control_characters(self):
        gate = closure.GateRequirement("G1", "t\n\"\\\t\x01\x1f", (
            closure.ClosingStep("G1-1", "line\r\nbreak\x08\x0c",
                                closure.IMPLEMENTED, "live"),))
        text = closure.register_json((gate,), ())
        parsed = json.loads(text)
        self.assertEqual(parsed["gates"][0]["title"],
                         "t\n\"\\\t\x01\x1f")
        self.assertEqual(parsed["gates"][0]["steps"][0]["title"],
                         "line\r\nbreak\x08\x0c")
        # No raw control character survives inside a JSON string;
        # only structural newlines remain.
        self.assertNotIn("\x01", text)
        self.assertNotIn("\t", text)
        self.assertIn("\\u0001", text)
        self.assertIn("\\t", text)
        # Keys are escaped too.
        keyed = closure._json_text({"a\nb\x02": 1})
        self.assertEqual(json.loads(keyed), {"a\nb\x02": 1})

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
