"""G7 local exercise tests. Integration only; closes nothing."""
import unittest
from types import SimpleNamespace

from w1.lbs.closure_g7_local import (
    BYPASS_KEYS,
    ENFORCEMENT_FAIL,
    ENFORCEMENT_OK,
    evaluate_inventory,
)
from w1.lbs.g7_route_inventory import (
    scan_direct_provider_calls,
    scan_network_egress,
    scan_output_callers,
)


def site(classification):
    return SimpleNamespace(classification=classification,
                           path="x.py", line=1)


def inventory(**overrides):
    inv = {key: [] for key in BYPASS_KEYS}
    inv["boundary_order_failures"] = []
    inv.update(overrides)
    return inv


class EvaluateTests(unittest.TestCase):
    def test_clean_pinned_legacy_not_closed(self):
        inv = inventory(direct_provider_calls=[
            site("legacy non-LBS path; bypasses chain (OPEN-G7)"),
            site("LBS-internal egress (OPEN-G7)"),
        ])
        result = evaluate_inventory(inv)
        self.assertEqual(result.enforcement, ENFORCEMENT_OK)
        self.assertEqual(result.known_legacy_bypasses, 1)
        self.assertEqual(result.steps_closed, 0)
        self.assertEqual(result.gates_closed, 0)
        self.assertEqual(result.evidence_kind, "integration")
        self.assertIn("DO NOT QUALIFY", result.q6)

    def test_unclassified_fails_closed(self):
        inv = inventory(egress_sites=[site(None)])
        result = evaluate_inventory(inv)
        self.assertEqual(result.enforcement, ENFORCEMENT_FAIL)
        self.assertEqual(result.unclassified_sites, 1)

    def test_boundary_failure_fails_closed(self):
        inv = inventory(boundary_order_failures=["boom"])
        result = evaluate_inventory(inv)
        self.assertEqual(result.enforcement, ENFORCEMENT_FAIL)
        self.assertEqual(result.boundary_failures, 1)

    def test_missing_key_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_inventory({"boundary_order_failures": []})

    def test_non_dict_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_inventory([])


class RealScanEnforcementTests(unittest.TestCase):
    def test_real_bypass_scans_fully_classified(self):
        for scan in (scan_direct_provider_calls,
                     scan_output_callers,
                     scan_network_egress):
            sites = scan()
            unclassified = [s for s in sites
                            if s.classification is None]
            self.assertEqual(unclassified, [], scan.__name__)


if __name__ == "__main__":
    unittest.main()
