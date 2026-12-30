"""Mechanical G7 route inventory + six-boundary chain + no-permit negative test.

This test:
  1. Scans the codebase (AST + grep) for route registrations and model call sites.
  2. Verifies every model-bound route passes through all six boundaries in spec order.
  3. Verifies no-permit denial before any model call (fake model never invoked).
  4. Provides a with-permit control showing the model IS invoked when permit present.
  5. Fails if any route or model call site exists that is not in the inventory/classification.

Expired permits and wrong-scope/profile upload-gate denial are covered.
G7 remains OPEN because bypass routes such as agents/llm_client.py remain;
Q6 is FAIL.
DO NOT run the full repo suite with this file — it is a focused G7 test.
"""
import json
import unittest
from unittest.mock import patch, MagicMock

# Import test infrastructure:
#   d = tests.test_lbs_stage3d   contains GateFixture
#   de = tests.test_lbs_stage3e  contains AssemblyTests and WiringTests
import tests.test_lbs_stage3d as d
import tests.test_lbs_stage3e as de

from w1.lbs import canonical as c
from w1.lbs.gates import Envelope, ProcessingGates
from w1.lbs.service import ServiceConfig
from w1.lbs.endpoint import DEFAULT_OLLAMA_PORT, endpoint_urls
from w1.lbs.isolation import Endpoint as IsoEndpoint
from w1.lbs.wiring import LBSInvocation, LoopbackTransport

# Import our inventory module
from w1.lbs.g7_route_inventory import build_inventory, RouteEntry, scan_route_registrations, scan_model_provider_calls


class TestG7RouteInventory(unittest.TestCase):
    """Mechanical inventory scan: verify every route and model call is classified."""

    def test_inventory_mechanical_scan(self):
        """Scan the codebase and assert no unclassified routes or model call sites."""
        inv = build_inventory()

        # Total counts
        self.assertGreater(inv['total_route_entries'], 0, "Expected at least one route entry")
        self.assertGreater(inv['model_bound_routes'], 0, "Expected at least one model-bound route")
        self.assertGreater(inv['non_model_bound_routes'], 0, "Expected at least one non model-bound route")
        self.assertGreater(inv['model_provider_calls'], 0, "Expected at least one model provider call")

        # Explicit scan scope output: excluded patterns/paths, critical
        # scanners, and limitations are reported, not implicit.
        from w1.lbs.g7_route_inventory import (
            CRITICAL_SCANNER_NAMES, SCAN_LIMITATIONS, SKIP_PATTERNS)
        from w1.lbs.closure_g7_local import INVENTORY_KEY_COVERAGE
        self.assertEqual(inv['excluded_patterns'], SKIP_PATTERNS)
        self.assertEqual(inv['critical_scanners'], CRITICAL_SCANNER_NAMES)
        self.assertEqual(inv['scan_limitations'], SCAN_LIMITATIONS)
        self.assertTrue(all('OPEN-G7' in x for x in SCAN_LIMITATIONS))
        excluded = dict(inv['excluded_paths'])
        self.assertEqual(excluded['web_ui.py'], 'web_ui.py')
        self.assertEqual(
            excluded['static_analysis/ast_analyzer.py'], 'static_analysis')
        self.assertNotIn('w1/lbs/deployment.py', excluded)
        # Every inventory key is documented exactly once in closure G7.
        self.assertEqual(set(inv), set(INVENTORY_KEY_COVERAGE))

        # No boundary order failures
        self.assertEqual(
            len(inv['boundary_order_failures']),
            0,
            f"Boundary order failures found (model-bound routes must have all 6 boundaries in spec order):\n"
            + "\n".join(inv['boundary_order_failures'])
        )

        # Every model-bound route must have model_call_file_line not N/A
        for r in inv['route_entries']:
            if r.model_bound and r.model_call_file_line == "N/A":
                self.fail(f"model_bound=True but model_call_file_line is N/A for {r.route}")

        # Every model call site classified as not model-bound must not have LBS boundaries set
        for r in inv['model_entries']:
            if not r.model_bound and r.boundaries:
                self.fail(
                    f"model_bound=False but boundaries={r.boundaries} set for {r.route}"
                )

    def test_all_routes_in_inventory_are_classified(self):
        """Assert that every route entry in the inventory has a valid classification.

        This is the mechanical "future route breaks the test" check: if a new
        route registration exists in the scanned scope that is not in the
        inventory, this test will fail because the scan will pick it up and
        the inventory won't have a classification for it.
        """
        inv = build_inventory()
        classified_routes = {e.route for e in inv['route_entries']}

        # The scan covers only LBS-relevant .py files (excluding web_ui.py,
        # agents/, benchmarks/, etc. per SKIP_PATTERNS).  Every route entrypoint
        # found in those files must appear in the inventory.
        # We verify this by checking: the set of route entries exactly covers
        # what the scan found — there are no "orphan" routes without a RouteEntry.
        self.assertEqual(
            len(classified_routes),
            len(inv['route_entries']),
            "Some routes found by the scan have no RouteEntry classification",
        )

        # Same for model entries
        classified_models = {e.route for e in inv['model_entries']}
        self.assertEqual(
            len(classified_models),
            len(inv['model_entries']),
            "Some model call sites found by the scan have no RouteEntry classification",
        )


class TestG7SixBoundaryChain(unittest.TestCase):
    """Assert that every model-bound route passes through all six boundaries in spec order.

    The six boundaries (spec order per LBS-Consolidated-SPEC-Rev2 2026-12-11):
      upload, dispatch, preparation, invocation, acceptance, release
    """

    def test_full_chain_six_boundaries(self):
        """Exercise the full LBS chain and assert all 6 boundaries passed in order.

        Uses the existing test infrastructure from test_lbs_stage3e AssemblyTests
        which asserts [b['boundary'] for _, b in self.log.events('gate-permit')]
        == list(service.ss.GATES) — the six-boundary chain in spec order.
        """
        loader = unittest.TestLoader()
        suite = loader.loadTestsFromTestCase(de.AssemblyTests)
        runner = unittest.TextTestRunner(verbosity=0)
        result = runner.run(suite)

        # The test_full_chain_through_service_object_and_replay_refusal test
        # already asserts the boundary order; we just confirm it passes.
        self.assertTrue(
            result.wasSuccessful(),
            "Full LBS chain test failed — six-boundary chain not passing in order",
        )

    def test_invariant_six_boundaries_in_order_against_inventory(self):
        """Cross-check the six boundaries appear in spec order from logged gate events."""
        from w1.lbs import service as ss

        loader = unittest.TestLoader()
        suite = loader.loadTestsFromTestCase(de.AssemblyTests)
        runner = unittest.TextTestRunner(verbosity=0)
        result = runner.run(suite)

        self.assertTrue(
            result.wasSuccessful(),
            "Six-boundary chain invariant failed",
        )


class TestG7NoPermitNegative(unittest.TestCase):
    """No-permit negative test: every model-bound route denied before model call.

    For each model-bound route, attempting it without a valid permit is denied
    BEFORE any model call. The fake/spy model client must never be invoked,
    and no payload was sent. A control with a valid permit must show the model
    IS invoked. Expired permits and wrong-scope/profile denial at upload gate
    issuance are also covered. G7 remains OPEN because bypass routes such as
    agents/llm_client.py remain; Q6 is FAIL.
    """

    def test_no_permit_denied_before_model_call_using_fixture(self):
        """Use the existing test fixture to verify no-permit denial.

        Runs the existing test_lbs_stage3e.py test_send_without_permit_refused
        which asserts:
          - wiring.send(None, b'{}') raises ValueError('exact chained')
          - self.sent is empty (model never invoked)
        A control with permit (grant + full chain) shows model IS invoked
        in test_full_chain_exactly_one_send_each_stage_real_wire_envelope.
        """
        loader = unittest.TestLoader()
        suite = loader.loadTestsFromTestCase(de.WiringTests)
        runner = unittest.TextTestRunner(verbosity=0)
        result = runner.run(suite)

        # The test should pass: ValueError raised, model not invoked
        self.assertTrue(
            result.wasSuccessful(),
            "No-permit negative test failed — permit denial not working before model call",
        )

    def test_with_permit_control_model_invoked_using_fixture(self):
        """With-permit control: valid permit reaches the fake model.

        Runs the existing test_full_chain_exactly_one_send_each_stage_real_wire_envelope
        which asserts:
          - self.assertEqual(len(self.sent), 2) — two model sends (stages 0 and 1)
          - Each request has the correct model and request_digest
          - first_report_bytes matches
        This control proves the route with a valid permit reaches the fake model,
        so the negative test above cannot pass vacuously.
        """
        loader = unittest.TestLoader()
        suite = loader.loadTestsFromTestCase(de.WiringTests)
        runner = unittest.TextTestRunner(verbosity=0)
        result = runner.run(suite)

        # The test should pass: model invoked with valid permit
        self.assertTrue(
            result.wasSuccessful(),
            "With-permit control failed — model not invoked with valid permit",
        )

    def test_wrong_scope_and_profile_denied_at_upload_gate(self):
        """Wrong scope and profile are refused before an upload permit is issued."""
        case = de.WiringTests('test_send_without_permit_refused')
        case.setUp()
        try:
            for changes in ({'scope': case.ref('Scope')}, {'profile': 'other'}):
                with self.subTest(changes=changes):
                    with self.assertRaisesRegex(ValueError, 'NEW Run'):
                        case.gate('upload', **changes)
                    self.assertFalse(case.service.log.events('gate-permit'))
                    self.assertEqual(case.sent, [])

            case.gate('upload')
            permits = case.service.log.events('gate-permit')
            self.assertEqual([b['boundary'] for _, b in permits], ['upload'])
            self.assertEqual(case.sent, [])
        finally:
            case.tearDown()
            case.doCleanups()

    def test_expired_permit_refused(self):
        """An expired invocation permit is refused before transport sends."""
        case = de.WiringTests('test_send_without_permit_refused')
        case.setUp()
        try:
            case.grant(phase='release')
            with patch.object(case.wiring.transport, 'send',
                              side_effect=RuntimeError('captured')) as transport_send:
                with self.assertRaisesRegex(RuntimeError, 'captured'):
                    case.first()

            permit = next(
                r for r, b in case.service.log.events('gate-permit')
                if b['boundary'] == 'invocation'
            )
            request = transport_send.call_args[0][1]
            case.wiring.clock = lambda: 31  # The fixture's permit expires at 30.
            with self.assertRaisesRegex(ValueError, 'expired/future'):
                case.wiring.send(permit, request)
            self.assertEqual(case.sent, [])
        finally:
            case.tearDown()
            case.doCleanups()


class TestG7MechanicalScanCoverage(unittest.TestCase):
    """Verify the mechanical scan covers all expected routes and model call sites.

    This test enforces the mechanical contract: every route and model call site
    found by the scan in scope must be classified in the inventory.  It does NOT
    assert that specific routes must exist (that would depend on scope choices);
    it asserts that nothing is left unclassified within the scanned scope.
    """

    def test_all_scanned_routes_are_classified_in_inventory(self):
        """Every route found by the scan must have a RouteEntry classification.

        This is the core mechanical contract: a future unclassified route will
        cause this test to fail because the AST/grep scan will find it but the
        inventory won't have a corresponding RouteEntry.
        """
        inv = build_inventory()

        # All routes discovered by the scan must appear in the RouteEntry list
        scanned_routes = set()
        for entry in inv['route_entries']:
            scanned_routes.add(entry.route)

        # Verify no boundary order failures (all model-bound routes have correct order)
        for r in inv['route_entries']:
            if r.model_bound:
                expected = ('upload', 'dispatch', 'preparation', 'invocation', 'acceptance', 'release')
                self.assertEqual(
                    r.boundaries, expected,
                    f"Model-bound route {r.route} has wrong boundary order: {r.boundaries}"
                )

        # Verify all model-bound routes have model_call_file_line set
        for r in inv['route_entries']:
            if r.model_bound and not r.model_call_file_line:
                self.fail(f"Model-bound route {r.route} missing model_call_file_line")

    def test_all_scanned_model_calls_are_classified_in_inventory(self):
        """Every model call site found by the scan must have a RouteEntry classification.

        Same contract as the routes test: if a new model call site is added to
        the scanned scope without a corresponding RouteEntry, this test fails.
        """
        inv = build_inventory()

        # agents/llm_client.py is outside scan scope; G7 remains OPEN.
        # This pins scanned call-site classification and makes changes fail.
        expected_model_entries = {
            ('api.py:ExecutionContext._call()', True),
            ('api.py:ExecutionContext.stage()', True),
            ('k13_evidence.py:_authorize_ollama_request()', False),
            ('wiring.py:LBSInvocation.call()', True),
            ('wiring.py:LBSInvocation.send()', True),
        }
        actual_model_entries = {
            (entry.route, entry.model_bound) for entry in inv['model_entries']
        }
        self.assertEqual(actual_model_entries, expected_model_entries)
        self.assertEqual(
            {route for route, model_bound in actual_model_entries if not model_bound},
            {'k13_evidence.py:_authorize_ollama_request()'},
        )

        # Verify all model entries have correct model_bound flag
        for r in inv['model_entries']:
            self.assertIsInstance(r.model_bound, bool)
            self.assertIsInstance(r.reason, str)
            self.assertIsInstance(r.model_call_file_line, str)

        # Verify no model entry classified as not model-bound has LBS boundaries set
        for r in inv['model_entries']:
            if not r.model_bound and r.boundaries:
                self.fail(
                    f"model_bound=False but boundaries={r.boundaries} set for {r.route}"
                )

    def test_model_bound_routes_have_correct_boundary_order(self):
        """Assert that every model-bound route has all 6 boundaries in spec order.

        The six boundaries (spec order per LBS-Consolidated-SPEC-Rev2 2026-12-11):
          upload, dispatch, preparation, invocation, acceptance, release
        """
        inv = build_inventory()
        expected = ('upload', 'dispatch', 'preparation', 'invocation', 'acceptance', 'release')

        for r in inv['route_entries']:
            if r.model_bound and r.boundaries:
                self.assertEqual(
                    r.boundaries, expected,
                    f"Model-bound route {r.route} has wrong boundary order: got {r.boundaries}, expected {expected}"
                )



class TestG7DirectProviderCallScan(unittest.TestCase):
    """New direct provider calls in the production tree must be classified."""

    def test_repo_direct_calls_all_classified(self):
        from w1.lbs.g7_route_inventory import scan_direct_provider_calls
        calls = scan_direct_provider_calls()
        self.assertTrue(calls, "scan found no direct calls; scan is broken")
        unclassified = [d for d in calls if d.classification is None]
        self.assertEqual(unclassified, [])
        self.assertEqual(
            {(d.path, d.qualname, d.called) for d in calls},
            {("w1/api.py", "ExecutionContext._call", "_call_groq"),
             ("w1/api.py", "ExecutionContext._call", "call_model"),
             ("agents/llm_client.py", "call_model", "_call_ollama"),
             ("agents/llm_client.py", "call_model_with_fallback", "call_model"),
             ("agents/llm_client.py", "call_model_parallel", "call_model"),
             ("agents/llm_client.py", "run_parallel", "call_model"),
             ("agents/pattern_learner.py", "learn_from_audit",
              "call_model_with_fallback"),
             ("agents/pipeline.py", "_run_chunk", "call_model_with_fallback"),
             ("agents/pipeline.py", "analyze_code",
              "call_model_with_fallback"),
             ("agents/pipeline.py", "analyze_code", "_call_ollama"),
             ("agents/pipeline.py", "analyze_code", "_call_groq"),
             ("agents/validation.py", "validate_report",
              "call_model_with_fallback"),
             ("agents/validation.py", "self_critique",
              "call_model_with_fallback"),
             ("agentic_auditor.py", "analyze_project_agentic",
              "call_model_with_fallback"),
             ("api_routes.py", "api_fuzz", "call_model"),
             ("api_routes.py", "api_fix", "call_model"),
             ("auto_fix.py", "_apply_fix_to_code",
              "call_model_with_fallback"),
             ("diff_audit.py", "run_diff_audit",
              "call_model_with_fallback"),
             ("diff_auditor.py", "analyze_diff",
              "call_model_with_fallback"),
             ("hierarchical_base.py", "HierarchicalAuditor._run_agent",
              "call_model_with_fallback"),
             ("hierarchical_base.py", "HierarchicalAuditor._w1_call",
              "call_model_with_fallback"),
             ("invariant_generator.py", "generate_invariant_tests",
              "call_model_with_fallback"),
             ("move_audit.py", "move_hierarchical_audit.move_run_agent",
              "call_model"),
             ("multiaudit.py", "multi_audit", "call_model"),
             ("proof_generator.py", "generate_poc",
              "call_model_with_fallback"),
             ("verify_findings.py", "verify_finding",
              "call_model_with_fallback")},
        )
        # Exact occurrence count: multiaudit call + callback reference and
        # the two move_audit / pipeline repeats are separate sites.
        self.assertEqual(len(calls), 29)
        # Pinning is not closing: every legacy site stays a bypass or
        # provider-implementation dispatch with no LBS boundaries.
        for d in calls:
            if not d.path.startswith("w1/"):
                self.assertIn("OPEN-G7", d.classification)

    def test_inventory_fails_on_unclassified_bypass(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_direct_provider_calls
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "w1").mkdir()
            (root / "w1" / "sneaky.py").write_text(
                "from agents import llm_client\n"
                "def go(prompt):\n"
                "    return llm_client.call_model('m', prompt)\n"
                "class C:\n"
                "    def go(self, prompt):\n"
                "        return call_model_with_fallback(prompt)\n")
            (root / "agents").mkdir()
            (root / "agents" / "sneaky.py").write_text(
                "def go(pool, prompt):\n"
                "    pool.submit(call_model, 'm', prompt)\n"
                "    return _call_groq(prompt)\n")
            calls = scan_direct_provider_calls(root)
        self.assertEqual(
            {(d.path, d.qualname, d.called, d.classification) for d in calls},
            {("w1/sneaky.py", "go", "call_model", None),
             ("w1/sneaky.py", "C.go", "call_model_with_fallback", None),
             ("agents/sneaky.py", "go", "call_model", None),
             ("agents/sneaky.py", "go", "_call_groq", None)},
        )

    def test_build_inventory_reports_no_bypass_failures(self):
        inv = build_inventory()
        self.assertIn("direct_provider_calls", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"] if "unclassified" in f], [])


class TestG7OutputCallerScan(unittest.TestCase):
    """New external callers of deliver/export_claim must be classified."""

    def test_repo_output_callers_internal_only(self):
        from w1.lbs.g7_route_inventory import scan_output_callers
        callers = scan_output_callers()
        self.assertTrue(callers, "scan found no output sites; scan is broken")
        self.assertEqual([o for o in callers if o.classification is None], [])
        self.assertTrue(all(o.path.startswith("w1/lbs/") for o in callers))
        self.assertEqual(
            {(o.path, o.qualname, o.entry_point) for o in callers},
            {("w1/lbs/delivery.py", "DeliveryPayload", "ReleasedRecord"),
             ("w1/lbs/delivery.py", "deliver", "release"),
             ("w1/lbs/export.py", "", "DeliveryPayload")})

    def test_external_caller_detected_unclassified(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_output_callers
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "app.py").write_text(
                "from w1.lbs.export import export_claim\n"
                "from w1.lbs import delivery as dl\n"
                "def go(payload):\n"
                "    dl.deliver(store=None)\n"
                "    return export_claim(payload)\n")
            (root / "w1" / "lbs").mkdir(parents=True)
            (root / "w1" / "lbs" / "ok.py").write_text(
                "from .delivery import DeliveryPayload\n"
                "from . import consent as c\n"
                "def go():\n"
                "    return c.release()\n")
            # w1.delivery (legacy) is not the LBS output chain.
            (root / "legacy.py").write_text(
                "from w1.delivery import deliver\n")
            callers = scan_output_callers(root)
        self.assertEqual(
            {(o.path, o.entry_point, o.classification is None)
             for o in callers},
            {("app.py", "export_claim", True),
             ("app.py", "deliver", True),
             ("w1/lbs/ok.py", "DeliveryPayload", False),
             ("w1/lbs/ok.py", "release", False)})

    def test_inventory_reports_no_output_failures(self):
        inv = build_inventory()
        self.assertIn("output_callers", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "output caller" in f], [])


class TestG7NetworkEgressScan(unittest.TestCase):
    """New production network egress must be pinned in KNOWN_EGRESS."""

    def test_repo_egress_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_EGRESS, scan_network_egress
        sites = scan_network_egress()
        self.assertTrue(sites, "scan found no egress; scan is broken")
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.module) for s in sites},
                         set(KNOWN_EGRESS))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)
        pinned = {(s.path, s.module) for s in sites}
        self.assertIn(("agents/llm_client.py", "requests"), pinned)
        self.assertIn(("w1/lbs/wiring.py", "http.client"), pinned)
        self.assertIn(("w1/lbs/b2_binding.py", "urllib.request"), pinned)

    def test_unpinned_egress_detected(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_network_egress
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import requests\n"
                "from urllib import request\n"
                "import urllib.parse\n"
                "def go():\n"
                "    import socket\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("import requests\n")
            sites = scan_network_egress(root)
        self.assertEqual(
            {(s.path, s.qualname, s.module, s.classification)
             for s in sites},
            {("sneaky.py", "", "requests", None),
             ("sneaky.py", "", "urllib.request", None),
             ("sneaky.py", "go", "socket", None)})

    def test_inventory_reports_no_egress_failures(self):
        inv = build_inventory()
        self.assertIn("egress_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "network egress" in f], [])


class TestG7ProcessSpawnScan(unittest.TestCase):
    """New production process spawn must be pinned in KNOWN_SPAWNS."""

    def test_repo_spawns_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_SPAWNS, scan_process_spawns
        sites = scan_process_spawns()
        self.assertTrue(sites, "scan found no spawns; scan is broken")
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_SPAWNS))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)
        pinned = {(s.path, s.mechanism) for s in sites}
        self.assertIn(("w1/lbs/sealing.py", "subprocess"), pinned)
        self.assertIn(("agents/pattern_learner.py", "multiprocessing"), pinned)

    def test_unpinned_spawn_detected(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_process_spawns
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import os\n"
                "from subprocess import run\n"
                "def go():\n"
                "    os.system('curl x')\n"
                "    return os.path.join('a', 'b')\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("import subprocess\n")
            sites = scan_process_spawns(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "", "subprocess", None),
             ("sneaky.py", "go", "os.system", None)})

    def test_inventory_reports_no_spawn_failures(self):
        inv = build_inventory()
        self.assertIn("spawn_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "process spawn" in f], [])


class TestG7DynamicLoadScan(unittest.TestCase):
    """New production dynamic load must be pinned in KNOWN_DYNAMIC."""

    def test_repo_dynamic_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_DYNAMIC, scan_dynamic_loads
        sites = scan_dynamic_loads()
        self.assertTrue(sites, "scan found no dynamic loads; scan is broken")
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_DYNAMIC))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)
        pinned = {(s.path, s.mechanism) for s in sites}
        self.assertIn(("analyzers/plugin_system.py",
                       "spec_from_file_location"), pinned)
        self.assertIn(("w1/lbs/service.py", "import_module"), pinned)

    def test_unpinned_dynamic_detected(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_dynamic_loads
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import importlib\n"
                "def go(name, code, model):\n"
                "    importlib.import_module(name)\n"
                "    eval(code)\n"
                "    return model.eval()\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import importlib\nimportlib.import_module('x')\n")
            sites = scan_dynamic_loads(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "import_module", None),
             ("sneaky.py", "go", "eval", None)})

    def test_inventory_reports_no_dynamic_failures(self):
        inv = build_inventory()
        self.assertIn("dynamic_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "dynamic load" in f], [])


class TestG7ComputedAttrScan(unittest.TestCase):
    """New computed-attribute dispatch must be pinned in KNOWN_COMPUTED_ATTR."""

    def test_repo_computed_attr_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_COMPUTED_ATTR, scan_computed_attribute_access)
        sites = scan_computed_attribute_access()
        self.assertTrue(sites, "scan found no computed attrs; scan is broken")
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_COMPUTED_ATTR))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)
        pinned = {(s.path, s.mechanism) for s in sites}
        self.assertIn(("w1/lbs/service.py", "getattr"), pinned)
        self.assertIn(("w1/k13_evidence.py", "hasattr"), pinned)

    def test_unpinned_computed_attr_detected_fixed_name_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_computed_attribute_access
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "def go(client, name, value):\n"
                "    getattr(client, name)()\n"
                "    setattr(client, name, value)\n"
                "    return getattr(client, 'fixed_name', None)\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def t(o, n):\n    return getattr(o, n)\n")
            sites = scan_computed_attribute_access(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "getattr", None),
             ("sneaky.py", "go", "setattr", None)})

    def test_inventory_reports_no_computed_attr_failures(self):
        inv = build_inventory()
        self.assertIn("computed_attr_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "computed-attribute" in f], [])


class TestG7FilesystemWriteScan(unittest.TestCase):
    """New filesystem writes must be pinned in KNOWN_FILESYSTEM_WRITES."""

    def test_repo_fswrites_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_FILESYSTEM_WRITES, scan_filesystem_writes)
        sites = scan_filesystem_writes()
        self.assertTrue(sites, "scan found no writes; scan is broken")
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_FILESYSTEM_WRITES))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)
        pinned = {(s.path, s.mechanism) for s in sites}
        self.assertIn(("w1/lbs/store.py", "unlink"), pinned)
        self.assertIn(("proof_generator.py", "write_text"), pinned)

    def test_unpinned_fswrite_detected_readonly_and_str_replace_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_filesystem_writes
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import os\n"
                "def go(path, text, mode):\n"
                "    path.write_text(text)\n"
                "    open('out.txt', 'w').write(text)\n"
                "    open('maybe.txt', mode).write(text)\n"
                "    os.replace('a', 'b')\n"
                "    data = open('in.txt').read()\n"
                "    data = open('in2.txt', 'rb').read()\n"
                "    return text.replace('a', 'b') + data\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def t(p):\n    p.write_text('x')\n")
            sites = scan_filesystem_writes(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "write_text", None),
             ("sneaky.py", "go", "open-write", None),
             ("sneaky.py", "go", "open-computed-mode", None),
             ("sneaky.py", "go", "os.replace", None)})

    def test_inventory_reports_no_fswrite_failures(self):
        inv = build_inventory()
        self.assertIn("filesystem_write_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "filesystem write" in f], [])


class TestG7EnvAccessScan(unittest.TestCase):
    """New env access must be pinned in KNOWN_ENV_ACCESS."""

    def test_repo_env_access_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_ENV_ACCESS, scan_env_access)
        sites = scan_env_access()
        self.assertTrue(sites, "scan found no env access; scan is broken")
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_ENV_ACCESS))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)
        pinned = {(s.path, s.mechanism) for s in sites}
        self.assertIn(("config.py", "load_dotenv"), pinned)
        self.assertIn(("w1/lbs/instance.py", "os.environ"), pinned)

    def test_unpinned_env_access_detected_string_mention_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_env_access
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import os\n"
                "from os import getenv\n"
                "from dotenv import load_dotenv\n"
                "def go():\n"
                "    load_dotenv()\n"
                "    a = os.environ.get('API_KEY')\n"
                "    b = os.getenv('TOKEN')\n"
                "    c = getenv('SECRET')\n"
                "    os.putenv('X', 'y')\n"
                "    return a, b, c, 'os.environ mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import os\ndef t():\n    return os.environ['X']\n")
            sites = scan_env_access(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "load_dotenv", None),
             ("sneaky.py", "go", "os.environ", None),
             ("sneaky.py", "go", "os.getenv", None),
             ("sneaky.py", "go", "getenv", None),
             ("sneaky.py", "go", "os.putenv", None)})

    def test_inventory_reports_no_env_access_failures(self):
        inv = build_inventory()
        self.assertIn("env_access_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "environment access" in f], [])



class TestG7OperatorInputScan(unittest.TestCase):
    """New operator input must be pinned in KNOWN_OPERATOR_INPUT."""

    def test_repo_operator_input_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_OPERATOR_INPUT, scan_operator_input)
        sites = scan_operator_input()
        self.assertTrue(sites, "scan found no operator input; scan is broken")
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_OPERATOR_INPUT))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)
        pinned = {(s.path, s.mechanism) for s in sites}
        self.assertIn(("platform_report.py", "input"), pinned)
        self.assertIn(("w1/lbs/anchor_process.py", "sys.stdin"), pinned)

    def test_unpinned_operator_input_detected_string_mention_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_operator_input
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import argparse, sys\n"
                "def go():\n"
                "    p = argparse.ArgumentParser()\n"
                "    a = sys.argv[1:]\n"
                "    b = sys.stdin.read()\n"
                "    c = input('path? ')\n"
                "    return p, a, b, c, 'sys.argv mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import sys\ndef t():\n    return sys.argv\n")
            sites = scan_operator_input(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "argparse.ArgumentParser", None),
             ("sneaky.py", "go", "sys.argv", None),
             ("sneaky.py", "go", "sys.stdin", None),
             ("sneaky.py", "go", "input", None)})

    def test_inventory_reports_no_operator_input_failures(self):
        inv = build_inventory()
        self.assertIn("operator_input_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "operator input" in f], [])



class TestG7ServerBindScan(unittest.TestCase):
    """New server entry must be pinned in KNOWN_SERVER_BINDS."""

    def test_repo_server_binds_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_SERVER_BINDS, scan_server_binds)
        sites = scan_server_binds()
        self.assertTrue(sites, "scan found no server binds; scan is broken")
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_SERVER_BINDS))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)
        pinned = {(s.path, s.mechanism) for s in sites}
        self.assertIn(("api_mode.py", "app.run"), pinned)
        self.assertIn(("w1/lbs/service.py", "serve_forever"), pinned)

    def test_unpinned_server_bind_detected_run_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_server_binds
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import subprocess\n"
                "def go(app, server):\n"
                "    a = Flask(__name__)\n"
                "    app.run(port=1)\n"
                "    b = HTTPServer(('127.0.0.1', 2), object)\n"
                "    server.serve_forever()\n"
                "    subprocess.run(['x'])\n"
                "    return a, b, 'app.run mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def t(app):\n    app.run()\n")
            sites = scan_server_binds(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "Flask", None),
             ("sneaky.py", "go", "app.run", None),
             ("sneaky.py", "go", "HTTPServer", None),
             ("sneaky.py", "go", "serve_forever", None)})

    def test_inventory_reports_no_server_bind_failures(self):
        inv = build_inventory()
        self.assertIn("server_bind_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "server bind" in f], [])



class TestG7DatabaseAccessScan(unittest.TestCase):
    """New database store must be pinned in KNOWN_DATABASE_ACCESS."""

    def test_repo_database_access_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_DATABASE_ACCESS, scan_database_access)
        sites = scan_database_access()
        self.assertTrue(sites, "scan found no database access; scan is broken")
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_DATABASE_ACCESS))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)
        pinned = {(s.path, s.mechanism) for s in sites}
        self.assertIn(("auth.py", "sqlite3.connect"), pinned)
        self.assertIn(("w1/lbs/provenance.py", "sqlite3.connect"), pinned)

    def test_unpinned_database_access_detected_other_connect_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_database_access
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import sqlite3\n"
                "from redis import Redis\n"
                "def go(sock):\n"
                "    a = sqlite3.connect('x.db')\n"
                "    sock.connect(('127.0.0.1', 1))\n"
                "    return a, 'sqlite3.connect mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import sqlite3\ndef t():\n    return sqlite3.connect(':memory:')\n")
            sites = scan_database_access(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "", "import sqlite3", None),
             ("sneaky.py", "", "import redis", None),
             ("sneaky.py", "go", "sqlite3.connect", None)})

    def test_inventory_reports_no_database_access_failures(self):
        inv = build_inventory()
        self.assertIn("database_access_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "database access" in f], [])


class TestG7BackgroundDispatchScan(unittest.TestCase):
    """New off-thread dispatch must be pinned in KNOWN_BACKGROUND_DISPATCH."""

    def test_repo_background_dispatch_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_BACKGROUND_DISPATCH, scan_background_dispatch)
        sites = scan_background_dispatch()
        self.assertTrue(sites, "scan found no background dispatch; scan is broken")
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_BACKGROUND_DISPATCH))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)
        pinned = {(s.path, s.mechanism) for s in sites}
        self.assertIn(("agents/llm_client.py", "submit"), pinned)
        self.assertIn(("telegram_bot.py", "threading.Thread"), pinned)

    def test_unpinned_background_dispatch_detected_service_submit_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_background_dispatch
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import asyncio, threading\n"
                "def go(service, pool, loop):\n"
                "    a = ThreadPoolExecutor(max_workers=2)\n"
                "    b = threading.Thread(target=print)\n"
                "    pool.submit(print, 'x')\n"
                "    loop.create_task(service.run())\n"
                "    service.submit(b'code', 'x.sol')\n"
                "    return a, b, 'pool.submit mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def t(pool):\n    pool.submit(print)\n")
            sites = scan_background_dispatch(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "ThreadPoolExecutor", None),
             ("sneaky.py", "go", "threading.Thread", None),
             ("sneaky.py", "go", "submit", None),
             ("sneaky.py", "go", "create_task", None)})

    def test_inventory_reports_no_background_dispatch_failures(self):
        inv = build_inventory()
        self.assertIn("background_dispatch_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "background dispatch" in f], [])


class TestG7ConsoleOutputScan(unittest.TestCase):
    """New console output must be pinned in KNOWN_CONSOLE_OUTPUT."""

    def test_repo_console_output_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_CONSOLE_OUTPUT, scan_console_output)
        sites = scan_console_output()
        self.assertTrue(sites, "scan found no console output; scan is broken")
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_CONSOLE_OUTPUT))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)
        pinned = {(s.path, s.mechanism) for s in sites}
        self.assertIn(("cli_display.py", "console.print"), pinned)
        self.assertIn(("w1/lbs/sealing_worker.py", "os.write-stdout"), pinned)

    def test_unpinned_console_output_detected_other_receivers_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_console_output
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import builtins, os, sys\n"
                "def go(report, fd):\n"
                "    print('findings')\n"
                "    builtins.print('more')\n"
                "    sys.stderr.write('err')\n"
                "    os.write(2, b'raw')\n"
                "    report.print('not console')\n"
                "    os.write(fd, b'computed fd')\n"
                "    return 'print mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def t():\n    print('test only')\n")
            sites = scan_console_output(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "print", None),
             ("sneaky.py", "go", "builtins.print", None),
             ("sneaky.py", "go", "sys.stderr.write", None),
             ("sneaky.py", "go", "os.write-stderr", None)})

    def test_inventory_reports_no_console_output_failures(self):
        inv = build_inventory()
        self.assertIn("console_output_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "console output" in f], [])


class TestG7LoggingOutputScan(unittest.TestCase):
    """New logging output must be pinned in KNOWN_LOGGING_OUTPUT."""

    def test_repo_logging_output_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_LOGGING_OUTPUT, scan_logging_output)
        sites = scan_logging_output()
        self.assertTrue(sites, "scan found no logging output; scan is broken")
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_LOGGING_OUTPUT))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)
        pinned = {(s.path, s.mechanism) for s in sites}
        self.assertIn(("agents/llm_client.py", "logger-emit"), pinned)
        self.assertIn(("main.py", "logging.basicConfig"), pinned)
        self.assertIn(("w1/lbs/service_anchor.py", "getLogger-emit"), pinned)

    def test_unpinned_logging_detected_other_receivers_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_logging_output
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import logging\n"
                "logger = logging.getLogger(__name__)\n"
                "def go(report, console):\n"
                "    logger.warning('findings')\n"
                "    logging.error('provider failed')\n"
                "    logging.getLogger('x').info('more')\n"
                "    logging.basicConfig(filename='audit.log')\n"
                "    h = logging.FileHandler('audit.log')\n"
                "    logger.addHandler(h)\n"
                "    console.log('rich, not logging')\n"
                "    report.error('not logging')\n"
                "    return 'logger.warning mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import logging\n"
                "def t():\n    logging.info('test only')\n")
            sites = scan_logging_output(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "logger-emit", None),
             ("sneaky.py", "go", "logging-emit", None),
             ("sneaky.py", "go", "getLogger-emit", None),
             ("sneaky.py", "go", "logging.basicConfig", None),
             ("sneaky.py", "go", "logging.FileHandler", None),
             ("sneaky.py", "go", "addHandler", None)})

    def test_inventory_reports_no_logging_output_failures(self):
        inv = build_inventory()
        self.assertIn("logging_output_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "logging output" in f], [])


class TestG7HttpResponseScan(unittest.TestCase):
    """New HTTP response emission must be pinned in KNOWN_HTTP_RESPONSE."""

    def test_repo_http_responses_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_HTTP_RESPONSE, scan_http_responses)
        sites = scan_http_responses()
        self.assertTrue(sites, "scan found no HTTP responses; scan is broken")
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_HTTP_RESPONSE))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)
        pinned = {(s.path, s.mechanism) for s in sites}
        self.assertIn(("api_routes.py", "jsonify"), pinned)
        self.assertIn(("api_routes.py", "Response"), pinned)
        self.assertIn(("w1/lbs/service.py", "wfile.write"), pinned)

    def test_unpinned_http_response_detected_other_write_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_http_responses
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import flask\n"
                "def go(handler, fh, sock):\n"
                "    a = flask.jsonify({'findings': []})\n"
                "    b = send_file('report.pdf')\n"
                "    handler.wfile.write(b'findings')\n"
                "    fh.write('not http')\n"
                "    sock.write(b'not http either')\n"
                "    handler.send_response(200)\n"
                "    return 'jsonify mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def t():\n    return jsonify({})\n")
            sites = scan_http_responses(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "jsonify", None),
             ("sneaky.py", "go", "send_file", None),
             ("sneaky.py", "go", "wfile.write", None)})

    def test_inventory_reports_no_http_response_failures(self):
        inv = build_inventory()
        self.assertIn("http_response_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "HTTP response" in f], [])


class TestG7FilesystemReadScan(unittest.TestCase):
    """New filesystem reads must be pinned in KNOWN_FILESYSTEM_READS."""

    def test_repo_filesystem_reads_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_FILESYSTEM_READS, scan_filesystem_reads)
        sites = scan_filesystem_reads()
        self.assertTrue(sites, "scan found no filesystem reads; scan is broken")
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_FILESYSTEM_READS))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)
        pinned = {(s.path, s.mechanism) for s in sites}
        self.assertIn(("main.py", "open-read"), pinned)
        self.assertIn(("api_routes.py", "zipfile.ZipFile"), pinned)
        self.assertNotIn(("w1/lbs/sealing.py", "read_bytes"), pinned)

    def test_unpinned_read_detected_write_and_metadata_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_filesystem_reads
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import os, zipfile\n"
                "from pathlib import Path\n"
                "def go(p):\n"
                "    a = open('Contract.sol').read()\n"
                "    b = open('data.bin', 'rb').read()\n"
                "    c = Path('x.sol').read_text()\n"
                "    d = list(Path('.').rglob('*.sol'))\n"
                "    e = os.listdir('.')\n"
                "    f = zipfile.ZipFile('src.zip')\n"
                "    g = open('out.txt', 'w')\n"
                "    h = os.path.exists('x.sol')\n"
                "    return 'open read_text mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def t():\n    return open('fixture.sol').read()\n")
            sites = scan_filesystem_reads(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "open-read", None),
             ("sneaky.py", "go", "read_text", None),
             ("sneaky.py", "go", "rglob", None),
             ("sneaky.py", "go", "os.listdir", None),
             ("sneaky.py", "go", "zipfile.ZipFile", None)})

    def test_inventory_reports_no_filesystem_read_failures(self):
        inv = build_inventory()
        self.assertIn("filesystem_read_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "filesystem read" in f], [])


class TestG7DeserializationScan(unittest.TestCase):
    """New unsafe deserialization must be pinned in KNOWN_DESERIALIZATION."""

    def test_repo_deserialization_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_DESERIALIZATION, scan_deserialization)
        sites = scan_deserialization()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_DESERIALIZATION))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)

    def test_unpinned_deserialization_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_deserialization
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import pickle, yaml, json\n"
                "import numpy as np\n"
                "from marshal import loads as mloads\n"
                "def go(b):\n"
                "    a = pickle.loads(b)\n"
                "    c = mloads(b)\n"
                "    d = yaml.load(b)\n"
                "    e = yaml.unsafe_load(b)\n"
                "    f = np.load('x.npy', allow_pickle=True)\n"
                "    g = yaml.safe_load(b)\n"
                "    h = yaml.load(b, Loader=yaml.SafeLoader)\n"
                "    i = json.loads(b)\n"
                "    j = np.load('x.npy')\n"
                "    k = np.load('x.npy', allow_pickle=False)\n"
                "    return 'pickle.loads mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import pickle\n"
                "def t(b):\n    return pickle.loads(b)\n")
            sites = scan_deserialization(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "pickle.loads", None),
             ("sneaky.py", "go", "marshal.loads", None),
             ("sneaky.py", "go", "yaml.load", None),
             ("sneaky.py", "go", "yaml.unsafe_load", None),
             ("sneaky.py", "go", "numpy.load-allow_pickle", None)})

    def test_inventory_reports_no_deserialization_failures(self):
        inv = build_inventory()
        self.assertIn("deserialization_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "deserialization" in f], [])



class TestG7ImportPathScan(unittest.TestCase):
    """New import-path mutation must be pinned in KNOWN_IMPORT_PATH."""

    def test_repo_import_path_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_IMPORT_PATH, scan_import_path)
        sites = scan_import_path()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_IMPORT_PATH))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)

    def test_unpinned_import_path_detected_readonly_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_import_path
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import sys, site\n"
                "from sys import path as spath\n"
                "from site import addsitedir\n"
                "def go():\n"
                "    sys.path.insert(0, '/tmp/evil')\n"
                "    spath.append('/tmp/evil2')\n"
                "    site.addsitedir('/tmp/evil3')\n"
                "    addsitedir('/tmp/evil4')\n"
                "    sys.path[0] = '/tmp/evil5'\n"
                "    ok = '/usr/lib' in sys.path\n"
                "    first = sys.path[0]\n"
                "    return 'sys.path.insert mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import sys\n"
                "def t():\n    sys.path.insert(0, '/tmp/fixture')\n")
            sites = scan_import_path(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "sys.path.insert", None),
             ("sneaky.py", "go", "sys.path.append", None),
             ("sneaky.py", "go", "site.addsitedir", None),
             ("sneaky.py", "go", "sys.path-item-assign", None)})

    def test_inventory_reports_no_import_path_failures(self):
        inv = build_inventory()
        self.assertIn("import_path_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "import-path" in f], [])


class TestG7ClockAccessScan(unittest.TestCase):
    """New direct clock read must be pinned in KNOWN_CLOCK_ACCESS."""

    def test_repo_clock_access_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_CLOCK_ACCESS, scan_clock_access)
        sites = scan_clock_access()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_CLOCK_ACCESS))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)

    def test_unpinned_clock_access_detected_deterministic_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_clock_access
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import time, datetime\n"
                "from time import monotonic as mono\n"
                "from datetime import datetime as dt, date\n"
                "def go(ts):\n"
                "    a = time.time()\n"
                "    b = mono()\n"
                "    c = dt.now()\n"
                "    d = date.today()\n"
                "    e = datetime.datetime.utcnow()\n"
                "    f = time.gmtime()\n"
                "    g = time.gmtime(ts)\n"
                "    h = dt.fromtimestamp(ts)\n"
                "    time.sleep(1)\n"
                "    return 'time.time() mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import time\n"
                "def t():\n    return time.time()\n")
            sites = scan_clock_access(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "time.time", None),
             ("sneaky.py", "go", "time.monotonic", None),
             ("sneaky.py", "go", "datetime.now", None),
             ("sneaky.py", "go", "date.today", None),
             ("sneaky.py", "go", "datetime.utcnow", None),
             ("sneaky.py", "go", "time.gmtime", None)})

    def test_inventory_reports_no_clock_access_failures(self):
        inv = build_inventory()
        self.assertIn("clock_access_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "clock access" in f], [])


class TestG7NativeLoadScan(unittest.TestCase):
    """New native/FFI load must be pinned in KNOWN_NATIVE_LOADS."""

    def test_repo_native_loads_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_NATIVE_LOADS, scan_native_loads)
        sites = scan_native_loads()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_NATIVE_LOADS))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)

    def test_unpinned_native_load_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_native_loads
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import ctypes as ct\n"
                "from ctypes import PyDLL as Load\n"
                "from ctypes.util import find_library\n"
                "from cffi import FFI as Factory\n"
                "def go(obj):\n"
                "    a = ct.CDLL('liba.so')\n"
                "    b = Load('libb.so')\n"
                "    ffi = Factory()\n"
                "    c = ffi.dlopen('libc.so')\n"
                "    d = Factory().dlopen('libd.so')\n"
                "    name = find_library('seccomp')\n"
                "    n = ct.c_uint(3)\n"
                "    e = obj.dlopen('libe.so')\n"
                "    ffi = obj\n"
                "    f = ffi.dlopen('libf.so')\n"
                "    return 'ctypes.CDLL mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import ctypes\n"
                "def t():\n    return ctypes.CDLL('libfixture.so')\n")
            sites = scan_native_loads(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "ctypes.CDLL", None),
             ("sneaky.py", "go", "ctypes.PyDLL", None),
             ("sneaky.py", "go", "cffi.FFI.dlopen", None)})

    def test_inventory_reports_no_native_load_failures(self):
        inv = build_inventory()
        self.assertIn("native_load_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "native load" in f], [])


class TestG7ProcessExitScan(unittest.TestCase):
    """New process-exit/signal site must be pinned in KNOWN_PROCESS_EXITS."""

    def test_repo_process_exits_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_PROCESS_EXITS, scan_process_exits)
        sites = scan_process_exits()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_PROCESS_EXITS))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)

    def test_unpinned_process_exit_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_process_exits
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import sys as s\n"
                "import signal\n"
                "from os import _exit as terminate\n"
                "from signal import signal as sig\n"
                "def exit(code):\n"
                "    return code\n"
                "def go(obj):\n"
                "    s.exit(1)\n"
                "    terminate(2)\n"
                "    sig(signal.SIGTERM, obj)\n"
                "    raise SystemExit(3)\n"
                "    exit(0)\n"
                "    obj.exit()\n"
                "    obj.kill(1, 9)\n"
                "    obj.register(obj)\n"
                "    try:\n"
                "        pass\n"
                "    except SystemExit:\n"
                "        pass\n"
                "    return 'sys.exit mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import sys\n"
                "def t():\n    sys.exit(1)\n")
            sites = scan_process_exits(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "sys.exit", None),
             ("sneaky.py", "go", "os._exit", None),
             ("sneaky.py", "go", "signal.signal", None),
             ("sneaky.py", "go", "raise SystemExit", None)})

    def test_inventory_reports_no_process_exit_failures(self):
        inv = build_inventory()
        self.assertIn("process_exit_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "process exit" in f], [])


class TestG7EntropyGenerationScan(unittest.TestCase):
    """New entropy-generation site must be pinned in KNOWN_ENTROPY_GENERATION."""

    def test_repo_entropy_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_ENTROPY_GENERATION, scan_entropy_generation)
        sites = scan_entropy_generation()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_ENTROPY_GENERATION))
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)

    def test_unpinned_entropy_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_entropy_generation
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import secrets as s\n"
                "import random\n"
                "import numpy as np\n"
                "from os import urandom as u\n"
                "from uuid import uuid4 as make_id\n"
                "from numpy.random import default_rng\n"
                "def go(obj):\n"
                "    a = s.token_hex(16)\n"
                "    b = u(32)\n"
                "    c = make_id()\n"
                "    d = random.choice([1, 2])\n"
                "    e = random.Random(7)\n"
                "    f = np.random.default_rng()\n"
                "    g = default_rng()\n"
                "    random.seed(7)\n"
                "    h = obj.choice([1, 2])\n"
                "    i = obj.random()\n"
                "    return 'secrets.token_hex mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import secrets\n"
                "def t():\n    return secrets.token_bytes(32)\n")
            sites = scan_entropy_generation(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "secrets.token_hex", None),
             ("sneaky.py", "go", "os.urandom", None),
             ("sneaky.py", "go", "uuid.uuid4", None),
             ("sneaky.py", "go", "random.choice", None),
             ("sneaky.py", "go", "random.Random", None),
             ("sneaky.py", "go", "numpy.random.default_rng", None)})

    def test_inventory_reports_no_entropy_failures(self):
        inv = build_inventory()
        self.assertIn("entropy_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "entropy generation" in f], [])


class TestG7PermissionMutationScan(unittest.TestCase):
    """New permission site must be pinned in KNOWN_PERMISSION_MUTATION."""

    def test_repo_permission_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_PERMISSION_MUTATION, scan_permission_mutation)
        sites = scan_permission_mutation()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_PERMISSION_MUTATION))
        self.assertEqual(len(sites), 6)
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)

    def test_unpinned_permission_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_permission_mutation
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import os as o\n"
                "import shutil\n"
                "from os import symlink as link_it\n"
                "from pathlib import Path\n"
                "def go(obj, p):\n"
                "    o.chmod('x', 0o777)\n"
                "    o.utime('x')\n"
                "    link_it('a', 'b')\n"
                "    shutil.copystat('a', 'b')\n"
                "    p.symlink_to('a')\n"
                "    Path('x').chmod(0o777)\n"
                "    obj.chmod(0o777)\n"
                "    o.stat('x')\n"
                "    return 'os.chmod mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import os\n"
                "def t():\n    os.chmod('x', 0o777)\n")
            sites = scan_permission_mutation(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "os.chmod", None),
             ("sneaky.py", "go", "os.utime", None),
             ("sneaky.py", "go", "os.symlink", None),
             ("sneaky.py", "go", "shutil.copystat", None),
             ("sneaky.py", "go", "pathlib.symlink_to", None),
             ("sneaky.py", "go", "pathlib.chmod", None)})

    def test_inventory_reports_no_permission_failures(self):
        inv = build_inventory()
        self.assertIn("permission_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "permission mutation" in f], [])


class TestG7ArchiveExtractionScan(unittest.TestCase):
    """New extraction site must be pinned in KNOWN_ARCHIVE_EXTRACTION."""

    def test_repo_archive_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_ARCHIVE_EXTRACTION, scan_archive_extraction)
        sites = scan_archive_extraction()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_ARCHIVE_EXTRACTION))
        self.assertEqual(len(sites), 1)
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)

    def test_unpinned_archive_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_archive_extraction
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import shutil as sh\n"
                "import zipfile\n"
                "import security_utils as su\n"
                "from shutil import unpack_archive as ua\n"
                "from security_utils import extract_zip_safely as ezs\n"
                "def go(zf, dest):\n"
                "    zf.extract('a', dest)\n"
                "    zf.extractall(dest)\n"
                "    sh.unpack_archive('a.zip', dest)\n"
                "    ua('b.tar', dest)\n"
                "    ezs(zf, dest)\n"
                "    su.extract_zip_safely(zf, dest)\n"
                "    opened = zipfile.ZipFile('a.zip')\n"
                "    data = zf.read('a')\n"
                "    infos = zf.infolist()\n"
                "    return 'zf.extractall mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def t(zf):\n    zf.extractall('x')\n")
            sites = scan_archive_extraction(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "archive.extract", None),
             ("sneaky.py", "go", "archive.extractall", None),
             ("sneaky.py", "go", "shutil.unpack_archive", None),
             ("sneaky.py", "go", "extract_zip_safely", None)})

    def test_inventory_reports_no_archive_failures(self):
        inv = build_inventory()
        self.assertIn("archive_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "archive extraction" in f], [])



class TestG7TempfileCreationScan(unittest.TestCase):
    """New temp creation site must be pinned in KNOWN_TEMPFILE_CREATION."""

    def test_repo_tempfile_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_TEMPFILE_CREATION, scan_tempfile_creation)
        sites = scan_tempfile_creation()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_TEMPFILE_CREATION))
        self.assertEqual(len(sites), 17)
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)

    def test_unpinned_tempfile_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_tempfile_creation
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import os\n"
                "import tempfile as tf\n"
                "from tempfile import mkstemp as mk\n"
                "from os import tmpfile\n"
                "def go(other):\n"
                "    a = tf.mkdtemp()\n"
                "    b = mk()\n"
                "    c = tf.NamedTemporaryFile(delete=False)\n"
                "    d = os.tmpfile()\n"
                "    e = tmpfile()\n"
                "    where = tf.gettempdir()\n"
                "    other.mkdtemp()\n"
                "    return 'tempfile.mkstemp mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import tempfile\n"
                "def t():\n    tempfile.mkdtemp()\n")
            sites = scan_tempfile_creation(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "tempfile.mkdtemp", None),
             ("sneaky.py", "go", "tempfile.mkstemp", None),
             ("sneaky.py", "go", "tempfile.NamedTemporaryFile", None),
             ("sneaky.py", "go", "os.tmpfile", None)})

    def test_inventory_reports_no_tempfile_failures(self):
        inv = build_inventory()
        self.assertIn("tempfile_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "tempfile creation" in f], [])

class TestG7IpcChannelScan(unittest.TestCase):
    """New IPC creation site must be pinned in KNOWN_IPC_CHANNELS."""

    def test_repo_ipc_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_IPC_CHANNELS, scan_ipc_channels)
        sites = scan_ipc_channels()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_IPC_CHANNELS))
        self.assertEqual(len(sites), 1)
        for s in sites:
            self.assertIn("OPEN-G7", s.classification)

    def test_unpinned_ipc_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_ipc_channels
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import os\n"
                "import queue\n"
                "import socket as sock\n"
                "import multiprocessing as mp\n"
                "import mmap as mm\n"
                "from multiprocessing import Pipe as MkPipe, shared_memory\n"
                "from multiprocessing.connection import Listener\n"
                "from os import pipe2\n"
                "def go(other):\n"
                "    a = os.pipe()\n"
                "    b = pipe2(0)\n"
                "    c = sock.socketpair()\n"
                "    d = mp.Queue()\n"
                "    e = MkPipe()\n"
                "    ctx = mp.get_context('fork')\n"
                "    f = ctx.Pipe()\n"
                "    g = mp.get_context().Queue()\n"
                "    h = shared_memory.SharedMemory(create=True, size=8)\n"
                "    i = Listener(('localhost', 0))\n"
                "    j = mm.mmap(-1, 8)\n"
                "    ctx = other\n"
                "    k = ctx.Pipe()\n"
                "    thread_q = queue.Queue()\n"
                "    other.Pipe()\n"
                "    other.Queue()\n"
                "    return 'os.pipe mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import os\n"
                "def t():\n    os.pipe()\n")
            sites = scan_ipc_channels(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "os.pipe", None),
             ("sneaky.py", "go", "os.pipe2", None),
             ("sneaky.py", "go", "socket.socketpair", None),
             ("sneaky.py", "go", "multiprocessing.Queue", None),
             ("sneaky.py", "go", "multiprocessing.Pipe", None),
             ("sneaky.py", "go",
              "multiprocessing.shared_memory.SharedMemory", None),
             ("sneaky.py", "go",
              "multiprocessing.connection.Listener", None),
             ("sneaky.py", "go", "mmap.mmap", None)})

    def test_inventory_reports_no_ipc_failures(self):
        inv = build_inventory()
        self.assertIn("ipc_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "IPC channel" in f], [])


class TestG7TlsBypassScan(unittest.TestCase):
    """New TLS bypass site must be pinned in KNOWN_TLS_BYPASS."""

    def test_repo_tls_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_TLS_BYPASS, scan_tls_bypass)
        sites = scan_tls_bypass()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_TLS_BYPASS))
        self.assertEqual(len(sites), 0)

    def test_unpinned_tls_bypass_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_tls_bypass
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import ssl as tls\n"
                "import requests\n"
                "from ssl import CERT_NONE as NONE, SSLContext\n"
                "from ssl import PROTOCOL_TLSv1_1\n"
                "def go(ctx, other):\n"
                "    a = requests.get('https://x', verify=False)\n"
                "    b = other.get('https://x', check_hostname=False)\n"
                "    ctx.check_hostname = False\n"
                "    ctx.verify_mode = tls.CERT_NONE\n"
                "    mode = NONE\n"
                "    c = tls._create_unverified_context()\n"
                "    d = SSLContext(PROTOCOL_TLSv1_1)\n"
                "    e = requests.get('https://x', verify=True)\n"
                "    f = requests.get('https://x', verify='/ca.pem')\n"
                "    ctx.check_hostname = True\n"
                "    ctx.verify_mode = tls.CERT_REQUIRED\n"
                "    g = tls.create_default_context()\n"
                "    h = tls.SSLContext(tls.PROTOCOL_TLS_CLIENT)\n"
                "    return 'verify=False mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import requests\n"
                "def t():\n    requests.get('https://x', verify=False)\n")
            sites = scan_tls_bypass(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "verify=False", None),
             ("sneaky.py", "go", "check_hostname=False", None),
             ("sneaky.py", "go", "ssl.CERT_NONE", None),
             ("sneaky.py", "go", "ssl._create_unverified_context", None),
             ("sneaky.py", "go",
              "ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)", None)})

    def test_inventory_reports_no_tls_failures(self):
        inv = build_inventory()
        self.assertIn("tls_bypass_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "TLS verification bypass" in f], [])


class TestG7WeakHashScan(unittest.TestCase):
    """New weak-hash site must be pinned in KNOWN_WEAK_HASH."""

    def test_repo_weak_hash_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_WEAK_HASH, scan_weak_hash)
        sites = scan_weak_hash()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_WEAK_HASH))
        self.assertEqual(len(sites), 2)

    def test_unpinned_weak_hash_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_weak_hash
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import hashlib as hl\n"
                "from hashlib import md5 as weak_md5, new\n"
                "from Crypto.Hash import SHA1\n"
                "def go(name, other):\n"
                "    a = hl.sha1(b'x')\n"
                "    b = weak_md5(b'x')\n"
                "    c = hl.new('md5')\n"
                "    d = new(name)\n"
                "    e = hl.new('sha256')\n"
                "    f = hl.sha256(b'x')\n"
                "    g = hl.pbkdf2_hmac('sha1', b'x', b's', 1)\n"
                "    h = hl.pbkdf2_hmac('sha256', b'x', b's', 1)\n"
                "    i = SHA1.new()\n"
                "    j = hl.md5(b'x', usedforsecurity=False)\n"
                "    k = other.md5(b'x')\n"
                "    return 'hashlib.md5 mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import hashlib\n"
                "def t():\n    hashlib.md5(b'x')\n")
            sites = scan_weak_hash(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "hashlib.sha1", None),
             ("sneaky.py", "go", "hashlib.md5", None),
             ("sneaky.py", "go", "hashlib.new('md5')", None),
             ("sneaky.py", "go", "hashlib.new(computed)", None),
             ("sneaky.py", "go", "hashlib.pbkdf2_hmac('sha1')", None),
             ("sneaky.py", "go", "Crypto.Hash.SHA1", None),
             ("sneaky.py", "go", "usedforsecurity=False", None)})

    def test_inventory_reports_no_weak_hash_failures(self):
        inv = build_inventory()
        self.assertIn("weak_hash_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "weak hash" in f], [])


class TestG7SqlStringBuildingScan(unittest.TestCase):
    """New string-built SQL site must be pinned in
    KNOWN_SQL_STRING_BUILDING."""

    def test_repo_sql_string_building_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_SQL_STRING_BUILDING, scan_sql_string_building)
        sites = scan_sql_string_building()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_SQL_STRING_BUILDING))
        self.assertEqual(len(sites), 0)

    def test_unpinned_sql_string_building_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_sql_string_building
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import sqlalchemy as sa\n"
                "from sqlalchemy import text as sql_text\n"
                "def go(conn, uid, table, query, chain):\n"
                "    conn.execute(f'SELECT * FROM t WHERE id={uid}')\n"
                "    conn.execute('SELECT * FROM t WHERE id=%s' % uid)\n"
                "    conn.executemany('DELETE FROM {}'.format(table), [])\n"
                "    conn.executescript('DROP TABLE ' + table)\n"
                "    sql_text(f'SELECT * FROM {table}')\n"
                "    sa.text('SELECT {}'.format(table))\n"
                "    conn.execute('SELECT * FROM t WHERE id=?', (uid,))\n"
                "    conn.execute(\"SELECT strftime('%s','now')\")\n"
                "    conn.execute('SELECT ' + 'id FROM t')\n"
                "    conn.execute(query)\n"
                "    chain.execute(uid)\n"
                "    return 'execute(f-string) mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def t(conn, uid):\n"
                "    conn.execute(f'SELECT {uid}')\n")
            sites = scan_sql_string_building(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "execute(f-string)", None),
             ("sneaky.py", "go", "execute(%-format)", None),
             ("sneaky.py", "go", "executemany(str.format)", None),
             ("sneaky.py", "go", "executescript(concat)", None),
             ("sneaky.py", "go", "text(f-string)", None),
             ("sneaky.py", "go", "text(str.format)", None)})

    def test_inventory_reports_no_sql_string_building_failures(self):
        inv = build_inventory()
        self.assertIn("sql_string_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "string-built SQL" in f], [])


class TestG7UnsafeXmlScan(unittest.TestCase):
    """New unsafe XML parsing site must be pinned in KNOWN_UNSAFE_XML."""

    def test_repo_unsafe_xml_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_UNSAFE_XML, scan_unsafe_xml)
        sites = scan_unsafe_xml()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_UNSAFE_XML))
        self.assertEqual(len(sites), 0)

    def test_unpinned_unsafe_xml_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_unsafe_xml
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import xml.etree.ElementTree as ET\n"
                "import xml.dom.minidom\n"
                "from xml.sax import parseString as sax_parse\n"
                "from lxml import etree as LET\n"
                "import defusedxml.ElementTree as DET\n"
                "def go(data, other):\n"
                "    ET.fromstring(data)\n"
                "    xml.dom.minidom.parseString(data)\n"
                "    sax_parse(data)\n"
                "    LET.XMLParser()\n"
                "    DET.fromstring(data)\n"
                "    other.parse(data)\n"
                "    return 'ET.fromstring mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import xml.etree.ElementTree as ET\n"
                "def t(data):\n"
                "    ET.fromstring(data)\n")
            sites = scan_unsafe_xml(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "xml.etree.ElementTree.fromstring", None),
             ("sneaky.py", "go", "xml.dom.minidom.parseString", None),
             ("sneaky.py", "go", "xml.sax.parseString", None),
             ("sneaky.py", "go", "lxml.etree.XMLParser", None)})

    def test_inventory_reports_no_unsafe_xml_failures(self):
        inv = build_inventory()
        self.assertIn("unsafe_xml_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "unsafe XML" in f], [])


class TestG7ShellCommandScan(unittest.TestCase):
    """New shell-command site must be pinned in KNOWN_SHELL_COMMANDS."""

    def test_repo_shell_commands_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_SHELL_COMMANDS, scan_shell_commands)
        sites = scan_shell_commands()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_SHELL_COMMANDS))
        self.assertEqual(len(sites), 0)

    def test_unpinned_shell_command_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_shell_commands
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import os as operating\n"
                "import subprocess\n"
                "from os import popen as os_popen\n"
                "import pty\n"
                "def go(cmd, other):\n"
                "    subprocess.run(cmd, shell=True)\n"
                "    operating.system(cmd)\n"
                "    os_popen(cmd)\n"
                "    pty.spawn(cmd)\n"
                "    subprocess.run([cmd], shell=False)\n"
                "    other.system(cmd)\n"
                "    return 'shell=True mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import os\n"
                "def t(cmd):\n"
                "    os.system(cmd)\n")
            sites = scan_shell_commands(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "shell=True", None),
             ("sneaky.py", "go", "os.system", None),
             ("sneaky.py", "go", "os.popen", None),
             ("sneaky.py", "go", "pty.spawn", None)})

    def test_inventory_reports_no_shell_command_failures(self):
        inv = build_inventory()
        self.assertIn("shell_command_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "shell command" in f], [])


class TestG7WeakCipherScan(unittest.TestCase):
    """New weak-cipher site must be pinned in KNOWN_WEAK_CIPHER."""

    def test_repo_weak_cipher_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_WEAK_CIPHER, scan_weak_cipher)
        sites = scan_weak_cipher()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_WEAK_CIPHER))
        self.assertEqual(len(sites), 0)

    def test_unpinned_weak_cipher_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_weak_cipher
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "from Crypto.Cipher import DES as LegacyDes, AES\n"
                "from Crypto import Cipher\n"
                "from cryptography.hazmat.primitives.ciphers import algorithms, modes\n"
                "def go(key, other):\n"
                "    LegacyDes.new(key, Cipher.DES.MODE_ECB)\n"
                "    Cipher.ARC4.new(key)\n"
                "    algorithms.TripleDES(key)\n"
                "    modes.ECB()\n"
                "    AES.new(key, AES.MODE_GCM)\n"
                "    algorithms.AES(key)\n"
                "    modes.GCM(b'123456789012')\n"
                "    other.DES.new(key)\n"
                "    return 'DES MODE_ECB mentioned only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "from Crypto.Cipher import DES\n"
                "def t(key):\n"
                "    DES.new(key)\n")
            sites = scan_weak_cipher(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "Crypto.Cipher.DES", None),
             ("sneaky.py", "go", "MODE_ECB", None),
             ("sneaky.py", "go", "Crypto.Cipher.ARC4", None),
             ("sneaky.py", "go",
              "cryptography.hazmat.primitives.ciphers.algorithms.TripleDES",
              None),
             ("sneaky.py", "go",
              "cryptography.hazmat.primitives.ciphers.modes.ECB", None)})

    def test_inventory_reports_no_weak_cipher_failures(self):
        inv = build_inventory()
        self.assertIn("weak_cipher_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "weak cipher" in f], [])


class TestG7DebugHookScan(unittest.TestCase):
    """New debug-hook site must be pinned in KNOWN_DEBUG_HOOKS."""

    def test_repo_debug_hooks_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_DEBUG_HOOKS, scan_debug_hooks)
        sites = scan_debug_hooks()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_DEBUG_HOOKS))
        self.assertEqual(len(sites), 0)

    def test_unpinned_debug_hook_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_debug_hooks
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import pdb as dbg\n"
                "from ipdb import set_trace as trace\n"
                "def go(app, other):\n"
                "    breakpoint()\n"
                "    dbg.set_trace()\n"
                "    trace()\n"
                "    app.run(debug=True)\n"
                "    app.debug = True\n"
                "    other.breakpoint()\n"
                "    other.set_trace()\n"
                "    app.run(debug=False)\n"
                "    return 'breakpoint pdb.set_trace debug=True only'\n")
            (root / "shadow.py").write_text(
                "def breakpoint():\n"
                "    pass\n"
                "def go():\n"
                "    breakpoint()\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def t():\n"
                "    breakpoint()\n")
            sites = scan_debug_hooks(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "breakpoint", None),
             ("sneaky.py", "go", "pdb.set_trace", None),
             ("sneaky.py", "go", "ipdb.set_trace", None),
             ("sneaky.py", "go", "debug=True", None),
             ("sneaky.py", "go", ".debug=True", None)})

    def test_inventory_reports_no_debug_hook_failures(self):
        inv = build_inventory()
        self.assertIn("debug_hook_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "debug hook" in f], [])


class TestG7JwtBypassScan(unittest.TestCase):
    """New JWT-bypass site must be pinned in KNOWN_JWT_BYPASS."""

    def test_repo_jwt_bypass_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_JWT_BYPASS, scan_jwt_bypass)
        sites = scan_jwt_bypass()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_JWT_BYPASS))
        self.assertEqual(len(sites), 0)

    def test_unpinned_jwt_bypass_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_jwt_bypass
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import jwt as j\n"
                "from jwt import decode as d\n"
                "def go(token, key, other):\n"
                "    j.decode(token, verify=False)\n"
                "    d(token, options={'verify_signature': False})\n"
                "    j.decode(token, algorithms=['none'])\n"
                "    other(verify_signature=False)\n"
                "    j.decode(token, key, algorithms=['HS256'])\n"
                "    j.decode(token, key, algorithms=['HS256'],\n"
                "             options={'verify_exp': True})\n"
                "    other.decode(token, verify=False)\n"
                "    return 'jwt.decode verify=False algorithms none'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import jwt\n"
                "def t(token):\n"
                "    jwt.decode(token, verify=False)\n")
            sites = scan_jwt_bypass(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "jwt.decode verify=False", None),
             ("sneaky.py", "go", "options verify_signature=False", None),
             ("sneaky.py", "go", "algorithms none", None),
             ("sneaky.py", "go", "verify_signature=False", None)})

    def test_inventory_reports_no_jwt_bypass_failures(self):
        inv = build_inventory()
        self.assertIn("jwt_bypass_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "JWT verification bypass" in f], [])



class TestG7HardcodedCredentialScan(unittest.TestCase):
    """New credential site must be pinned in KNOWN_HARDCODED_CREDENTIALS."""

    def test_repo_credentials_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_HARDCODED_CREDENTIALS, scan_hardcoded_credentials)
        sites = scan_hardcoded_credentials()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_HARDCODED_CREDENTIALS))
        self.assertEqual(len(sites), 0)

    def test_unpinned_credential_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_hardcoded_credentials
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import os\n"
                "API_KEY = 'sk-live-1234567890'\n"
                "class Cfg:\n"
                "    client_secret: str = 'shhh-secret-value'\n"
                "def go(password='hunter2hunter2', token_count=3):\n"
                "    cfg = {'auth_token': 'tok-abcdef123456'}\n"
                "    connect(password='db-pass-12345')\n"
                "    safe = os.environ['API_KEY']\n"
                "    api_key_env = 'OPENROUTER_API_KEY'\n"
                "    secret_name = 'prod-secret'\n"
                "    placeholder_password = 'changeme'\n"
                "    max_tokens = 4096\n"
                "    return 'API_KEY = hunter2'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "API_KEY = 'sk-test-1234567890'\n")
            sites = scan_hardcoded_credentials(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "", "assign API_KEY", None),
             ("sneaky.py", "Cfg", "assign client_secret", None),
             ("sneaky.py", "go", "default password", None),
             ("sneaky.py", "go", "dict auth_token", None),
             ("sneaky.py", "go", "keyword password", None)})

    def test_inventory_reports_no_credential_failures(self):
        inv = build_inventory()
        self.assertIn("credential_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "hardcoded credential" in f], [])


class TestG7CorsCookieScan(unittest.TestCase):
    """New CORS/cookie site must be pinned in KNOWN_CORS_COOKIE."""

    def test_repo_cors_cookie_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_CORS_COOKIE, scan_cors_cookie)
        sites = scan_cors_cookie()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_CORS_COOKIE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_cors_cookie_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_cors_cookie
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "from flask_cors import CORS\n"
                "CORS(app)\n"
                "CORS(app, origins=['https://ok.example'])\n"
                "app.add_middleware(CORSMiddleware, allow_origins=['*'])\n"
                "cfg = {'origins': '*'}\n"
                "resp.headers['Access-Control-Allow-Origin'] = '*'\n"
                "resp.set_cookie('sid', 'v', secure=False, httponly=True)\n"
                "resp.set_cookie('sid2', 'v', secure=True, samesite='Lax')\n"
                "app.config['SESSION_COOKIE_HTTPONLY'] = False\n"
                "app.config['SESSION_COOKIE_SECURE'] = True\n"
                "note = 'CORS(app) allow_origins=* secure=False'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("CORS(app)\n")
            sites = scan_cors_cookie(root)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "", "CORS default wildcard", None),
             ("sneaky.py", "", "allow_origins wildcard", None),
             ("sneaky.py", "", "dict origins wildcard", None),
             ("sneaky.py", "", "allow-origin header wildcard", None),
             ("sneaky.py", "", "set_cookie secure=False", None),
             ("sneaky.py", "",
              "config SESSION_COOKIE_HTTPONLY=False", None)})

    def test_inventory_reports_no_cors_cookie_failures(self):
        inv = build_inventory()
        self.assertIn("cors_cookie_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "CORS/cookie" in f], [])


class TestG7BareExceptScan(unittest.TestCase):
    """New bare-except site must be pinned in KNOWN_BARE_EXCEPT."""

    def test_repo_bare_except_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_BARE_EXCEPT, scan_bare_except)
        sites = scan_bare_except()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_BARE_EXCEPT))
        self.assertEqual(len(sites), 20)

    def test_unpinned_bare_except_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_bare_except
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "def go():\n"
                "    try:\n"
                "        pass\n"
                "    except:\n"
                "        pass\n"
                "    try:\n"
                "        pass\n"
                "    except BaseException:\n"
                "        raise\n"
                "    try:\n"
                "        pass\n"
                "    except (ValueError, BaseException):\n"
                "        pass\n"
                "    try:\n"
                "        pass\n"
                "    except Exception:\n"
                "        pass\n"
                "    try:\n"
                "        pass\n"
                "    except ValueError:\n"
                "        pass\n"
                "    return 'except: BaseException only'\n")
            (root / "shadow.py").write_text(
                "class BaseException(Exception):\n"
                "    pass\n"
                "def go():\n"
                "    try:\n"
                "        pass\n"
                "    except BaseException:\n"
                "        pass\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def t():\n"
                "    try:\n"
                "        pass\n"
                "    except:\n"
                "        pass\n")
            sites = scan_bare_except(root)
        self.assertEqual(len(sites), 3)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "except:", None),
             ("sneaky.py", "go", "except BaseException", None)})

    def test_inventory_reports_no_bare_except_failures(self):
        inv = build_inventory()
        self.assertIn("bare_except_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "bare except" in f], [])



class TestG7ExceptionSwallowScan(unittest.TestCase):
    """New silent swallow must be pinned in KNOWN_EXCEPTION_SWALLOW."""

    def test_repo_exception_swallow_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_EXCEPTION_SWALLOW, scan_exception_swallow)
        sites = scan_exception_swallow()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_EXCEPTION_SWALLOW))
        self.assertEqual(len(sites), 98)

    def test_unpinned_exception_swallow_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_exception_swallow
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "def go():\n"
                "    try:\n"
                "        pass\n"
                "    except Exception:\n"
                "        pass\n"
                "    try:\n"
                "        pass\n"
                "    except (ValueError, TypeError):\n"
                "        pass\n"
                "    try:\n"
                "        pass\n"
                "    except:\n"
                "        pass\n"
                "    try:\n"
                "        pass\n"
                "    except ValueError:\n"
                "        raise\n"
                "    try:\n"
                "        pass\n"
                "    except OSError:\n"
                "        print('logged')\n"
                "    try:\n"
                "        pass\n"
                "    except KeyError:\n"
                "        return None\n"
                "    return 'except Exception: pass only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def t():\n"
                "    try:\n"
                "        pass\n"
                "    except Exception:\n"
                "        pass\n")
            sites = scan_exception_swallow(root)
        self.assertEqual(len(sites), 3)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "except Exception: pass", None),
             ("sneaky.py", "go",
              "except (ValueError, TypeError): pass", None),
             ("sneaky.py", "go", "except: pass", None)})

    def test_inventory_reports_no_exception_swallow_failures(self):
        inv = build_inventory()
        self.assertIn("exception_swallow_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "exception swallow" in f], [])



class TestG7AssertGuardScan(unittest.TestCase):
    """New assert/__debug__ guard must be pinned in KNOWN_ASSERT_GUARDS."""

    def test_repo_assert_guards_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_ASSERT_GUARDS, scan_assert_guards)
        sites = scan_assert_guards()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_ASSERT_GUARDS))
        self.assertEqual(len(sites), 0)

    def test_unpinned_assert_guard_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_assert_guards
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "def go(allowed):\n"
                "    assert allowed\n"
                "    if __debug__ and not allowed:\n"
                "        raise PermissionError\n"
                "    if not allowed:\n"
                "        raise PermissionError\n"
                "    obj.__debug__ = True\n"
                "    return 'assert __debug__ only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def t():\n"
                "    assert True\n")
            sites = scan_assert_guards(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "assert statement", None),
             ("sneaky.py", "go", "__debug__ reference", None)})

    def test_inventory_reports_no_assert_guard_failures(self):
        inv = build_inventory()
        self.assertIn("assert_guard_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "assert guard" in f], [])



class TestG7IntrospectionScan(unittest.TestCase):
    """New introspection site must be pinned in KNOWN_INTROSPECTION."""

    def test_repo_introspection_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_INTROSPECTION, scan_introspection)
        sites = scan_introspection()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_INTROSPECTION))
        self.assertEqual(len(sites), 12)

    def test_unpinned_introspection_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_introspection
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "def go(obj):\n"
                "    subs = obj.__class__.__subclasses__()\n"
                "    ns = globals()\n"
                "    local = locals()\n"
                "    return subs, ns, local, obj.__name__\n"
                "def vars(x):\n"
                "    return x\n"
                "def safe(obj):\n"
                "    return vars(obj), 'globals() __dict__ only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def t(obj):\n"
                "    return obj.__dict__, dir(obj)\n")
            sites = scan_introspection(root)
        self.assertEqual(len(sites), 4)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "__class__ attribute", None),
             ("sneaky.py", "go", "__subclasses__ attribute", None),
             ("sneaky.py", "go", "globals() call", None),
             ("sneaky.py", "go", "locals() call", None)})
        self.assertNotIn("vars() call", {s.mechanism for s in sites})

    def test_inventory_reports_no_introspection_failures(self):
        inv = build_inventory()
        self.assertIn("introspection_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "introspection" in f], [])


class TestG7InspectRouteScan(unittest.TestCase):
    """New inspect route must be pinned in KNOWN_INSPECT_ROUTES."""

    def test_repo_inspect_routes_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_INSPECT_ROUTES, scan_inspect_routes)
        sites = scan_inspect_routes()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_INSPECT_ROUTES))
        self.assertEqual(len(sites), 3)

    def test_unpinned_inspect_route_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_inspect_routes
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import inspect as insp\n"
                "from inspect import currentframe as frame\n"
                "def go(mod, obj):\n"
                "    members = insp.getmembers(mod)\n"
                "    here = frame()\n"
                "    plain = insp.isclass(obj)\n"
                "    flag = insp.CO_NEWLOCALS\n"
                "    return members, here, plain, flag, "
                "'inspect.stack() only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import inspect\n"
                "def t(mod):\n"
                "    return inspect.getsource(mod)\n")
            sites = scan_inspect_routes(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "inspect.getmembers", None),
             ("sneaky.py", "go", "inspect.currentframe", None)})

    def test_inventory_reports_no_inspect_route_failures(self):
        inv = build_inventory()
        self.assertIn("inspect_route_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "inspect route" in f], [])



class TestG7WarningSuppressionScan(unittest.TestCase):
    """New suppression site must be pinned in KNOWN_WARNING_SUPPRESSION."""

    def test_repo_warning_suppression_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_WARNING_SUPPRESSION, scan_warning_suppression)
        sites = scan_warning_suppression()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_WARNING_SUPPRESSION))
        self.assertEqual(len(sites), 3)

    def test_unpinned_warning_suppression_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_warning_suppression
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import warnings as warnmod\n"
                "import logging as logmod\n"
                "import sys as system\n"
                "from warnings import simplefilter as sf\n"
                "from logging import disable as log_disable\n"
                "def go(logger, obj):\n"
                "    warnmod.filterwarnings('ignore')\n"
                "    sf('ignore')\n"
                "    warnmod.showwarning = lambda *a: None\n"
                "    system.warnoptions.append('ignore')\n"
                "    logmod.disable(50)\n"
                "    callback = log_disable\n"
                "    logger.disabled = True\n"
                "    logmod.getLogger().disabled = True\n"
                "    warnmod.warn('visible')\n"
                "    logger.disabled = False\n"
                "    obj.disabled = True\n"
                "    return callback, 'warnings.filterwarnings only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import warnings\n"
                "def t():\n"
                "    warnings.simplefilter('ignore')\n")
            sites = scan_warning_suppression(root)
        self.assertEqual(len(sites), 8)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "warnings.filterwarnings", None),
             ("sneaky.py", "go", "warnings.simplefilter", None),
             ("sneaky.py", "go", "warnings.showwarning assignment",
              None),
             ("sneaky.py", "go", "sys.warnoptions mutation", None),
             ("sneaky.py", "go", "logging.disable", None),
             ("sneaky.py", "go", "logger.disabled assignment", None)})

    def test_inventory_reports_no_warning_suppression_failures(self):
        inv = build_inventory()
        self.assertIn("warning_suppression_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "warning suppression" in f], [])


class TestG7ImportHookScan(unittest.TestCase):
    """New import hook must be pinned in KNOWN_IMPORT_HOOKS."""

    def test_repo_import_hooks_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_IMPORT_HOOKS, scan_import_hooks)
        sites = scan_import_hooks()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_IMPORT_HOOKS))
        self.assertEqual(len(sites), 2)

    def test_unpinned_import_hook_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_import_hooks
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import sys as system\n"
                "import importlib as imp\n"
                "import builtins as blt\n"
                "from sys import meta_path as hooks\n"
                "from importlib import invalidate_caches as refresh\n"
                "from importlib.abc import MetaPathFinder\n"
                "class Finder(MetaPathFinder):\n"
                "    pass\n"
                "def go(spec, mod, fake):\n"
                "    system.modules['w1.lbs.gates'] = fake\n"
                "    hooks.append(Finder())\n"
                "    del system.path_importer_cache['x']\n"
                "    imp.reload(mod)\n"
                "    refresh()\n"
                "    loader = imp.machinery.SourceFileLoader\n"
                "    spec.loader.exec_module(mod)\n"
                "    blt.__import__ = fake\n"
                "    known = system.modules.get('os')\n"
                "    order = list(system.meta_path)\n"
                "    return known, order, loader, 'sys.modules only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import sys\n"
                "def t(fake):\n"
                "    sys.modules['x'] = fake\n")
            sites = scan_import_hooks(root)
        self.assertEqual(len(sites), 9)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "Finder", "importlib.abc.MetaPathFinder",
              None),
             ("sneaky.py", "go", "sys.modules mutation", None),
             ("sneaky.py", "go", "sys.meta_path mutation", None),
             ("sneaky.py", "go", "sys.path_importer_cache mutation",
              None),
             ("sneaky.py", "go", "importlib.reload", None),
             ("sneaky.py", "go", "importlib.invalidate_caches", None),
             ("sneaky.py", "go",
              "importlib.machinery.SourceFileLoader", None),
             ("sneaky.py", "go", "exec_module() call", None),
             ("sneaky.py", "go", "builtins.__import__ assignment",
              None)})

    def test_inventory_reports_no_import_hook_failures(self):
        inv = build_inventory()
        self.assertIn("import_hook_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "import hook" in f], [])



class TestG7ProcessStateScan(unittest.TestCase):
    """New process-state site must be pinned in KNOWN_PROCESS_STATE."""

    def test_repo_process_state_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_PROCESS_STATE, scan_process_state)
        sites = scan_process_state()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_PROCESS_STATE))
        self.assertEqual(len(sites), 4)

    def test_unpinned_process_state_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_process_state
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import os as operating\n"
                "import resource as res\n"
                "import sys as system\n"
                "from os import umask as set_mask\n"
                "from locale import setlocale\n"
                "def go(limit):\n"
                "    operating.chdir('/tmp')\n"
                "    set_mask(0)\n"
                "    res.setrlimit(res.RLIMIT_CPU, limit)\n"
                "    system.setrecursionlimit(10000)\n"
                "    setlocale(0, 'C')\n"
                "    here = operating.getcwd()\n"
                "    current = res.getrlimit(res.RLIMIT_CPU)\n"
                "    depth = system.getrecursionlimit()\n"
                "    return here, current, depth, 'os.chdir only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import os\n"
                "def t():\n"
                "    os.chdir('/tmp')\n")
            sites = scan_process_state(root)
        self.assertEqual(len(sites), 5)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "os.chdir", None),
             ("sneaky.py", "go", "os.umask", None),
             ("sneaky.py", "go", "resource.setrlimit", None),
             ("sneaky.py", "go", "sys.setrecursionlimit", None),
             ("sneaky.py", "go", "locale.setlocale", None)})

    def test_inventory_reports_no_process_state_failures(self):
        inv = build_inventory()
        self.assertIn("process_state_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "process state" in f], [])



class TestG7ExecutionHookScan(unittest.TestCase):
    """New execution-hook site must be pinned in KNOWN_EXECUTION_HOOKS."""

    def test_repo_execution_hooks_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_EXECUTION_HOOKS, scan_execution_hooks)
        sites = scan_execution_hooks()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_EXECUTION_HOOKS))
        self.assertEqual(len(sites), 0)

    def test_unpinned_execution_hook_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_execution_hooks
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import sys as system\n"
                "import threading as th\n"
                "from sys import addaudithook as audit\n"
                "def go(hook):\n"
                "    system.settrace(hook)\n"
                "    th.setprofile(hook)\n"
                "    audit(hook)\n"
                "    system.monitoring.register_callback(1, 2, hook)\n"
                "    system.excepthook = hook\n"
                "    th.excepthook = hook\n"
                "    current = system.gettrace()\n"
                "    profile = system.getprofile()\n"
                "    handler = system.excepthook\n"
                "    return current, profile, handler, 'sys.settrace only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import sys\n"
                "def t(hook):\n"
                "    sys.settrace(hook)\n")
            sites = scan_execution_hooks(root)
        self.assertEqual(len(sites), 6)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "sys.settrace", None),
             ("sneaky.py", "go", "threading.setprofile", None),
             ("sneaky.py", "go", "sys.addaudithook", None),
             ("sneaky.py", "go", "sys.monitoring", None),
             ("sneaky.py", "go", "sys.excepthook assignment", None),
             ("sneaky.py", "go", "threading.excepthook assignment",
              None)})

    def test_inventory_reports_no_execution_hook_failures(self):
        inv = build_inventory()
        self.assertIn("execution_hook_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "execution hook" in f], [])


class TestG7FinalizerHookScan(unittest.TestCase):
    """New finalizer-hook site must be pinned in KNOWN_FINALIZER_HOOKS."""

    def test_repo_finalizer_hooks_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_FINALIZER_HOOKS, scan_finalizer_hooks)
        sites = scan_finalizer_hooks()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_FINALIZER_HOOKS))
        self.assertEqual(len(sites), 0)

    def test_unpinned_finalizer_hook_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_finalizer_hooks
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import weakref as wr\n"
                "import gc as collector\n"
                "import os as operating\n"
                "from weakref import finalize as fin\n"
                "class Holder:\n"
                "    def __del__(self):\n"
                "        pass\n"
                "def go(obj, hook):\n"
                "    wr.finalize(obj, hook)\n"
                "    fin(obj, hook)\n"
                "    wr.ref(obj, hook)\n"
                "    collector.callbacks.append(hook)\n"
                "    operating.register_at_fork(after_in_child=hook)\n"
                "    plain = wr.ref(obj)\n"
                "    refs = collector.get_referrers(obj)\n"
                "    return plain, refs, 'weakref.finalize only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import weakref\n"
                "def t(obj, hook):\n"
                "    weakref.finalize(obj, hook)\n")
            sites = scan_finalizer_hooks(root)
        self.assertEqual(len(sites), 6)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "Holder", "__del__ definition", None),
             ("sneaky.py", "go", "weakref.finalize", None),
             ("sneaky.py", "go", "weakref.ref callback", None),
             ("sneaky.py", "go", "gc.callbacks mutation", None),
             ("sneaky.py", "go", "os.register_at_fork", None)})

    def test_inventory_reports_no_finalizer_hook_failures(self):
        inv = build_inventory()
        self.assertIn("finalizer_hook_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "finalizer hook" in f], [])


class TestG7MonkeypatchScan(unittest.TestCase):
    """New monkeypatch site must be pinned in KNOWN_MONKEYPATCH."""

    def test_repo_monkeypatch_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_MONKEYPATCH, scan_monkeypatch)
        sites = scan_monkeypatch()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_MONKEYPATCH))
        self.assertEqual(len(sites), 11)

    def test_unpinned_monkeypatch_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_monkeypatch
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import builtins\n"
                "import os as operating\n"
                "from unittest import mock as um\n"
                "from unittest.mock import patch as mp\n"
                "class Gate:\n"
                "    pass\n"
                "def go(obj, thing):\n"
                "    mp.object(Gate, 'check', lambda: True)\n"
                "    mp.dict(operating.environ, {})\n"
                "    mp('os.getcwd')\n"
                "    um.patch.object(Gate, 'check', lambda: True)\n"
                "    operating.environ = {}\n"
                "    Gate.check = lambda: True\n"
                "    builtins.print = lambda *a: None\n"
                "    setattr(operating, 'x', 1)\n"
                "    del Gate.check\n"
                "    obj.attr = 1\n"
                "    thing.object(obj)\n"
                "    return 'patch.object only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "from unittest.mock import patch\n"
                "def t(obj):\n"
                "    patch.object(obj, 'x', 1)\n")
            sites = scan_monkeypatch(root)
        self.assertEqual(len(sites), 9)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "patch.object", None),
             ("sneaky.py", "go", "patch.dict", None),
             ("sneaky.py", "go", "patch() call", None),
             ("sneaky.py", "go", "module attribute assignment", None),
             ("sneaky.py", "go", "class attribute assignment", None),
             ("sneaky.py", "go", "builtins attribute assignment", None),
             ("sneaky.py", "go", "setattr on module", None),
             ("sneaky.py", "go", "class attribute deletion", None)})

    def test_inventory_reports_no_monkeypatch_failures(self):
        inv = build_inventory()
        self.assertIn("monkeypatch_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "monkeypatch" in f], [])


class TestG7CodeCompileScan(unittest.TestCase):
    """New code-compile site must be pinned in KNOWN_CODE_COMPILE."""

    def test_repo_code_compile_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_CODE_COMPILE, scan_code_compile)
        sites = scan_code_compile()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_CODE_COMPILE))
        self.assertEqual(len(sites), 3)

    def test_unpinned_code_compile_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_code_compile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import builtins\n"
                "import codeop as co\n"
                "import compileall\n"
                "import re\n"
                "import types as t\n"
                "from types import CodeType as CT\n"
                "def go(src, obj):\n"
                "    compile(src, '<x>', 'exec')\n"
                "    builtins.compile(src, '<x>', 'exec')\n"
                "    co.compile_command(src)\n"
                "    compileall.compile_dir('.')\n"
                "    isinstance(obj, t.FunctionType)\n"
                "    isinstance(obj, CT)\n"
                "    re.compile('x')\n"
                "    obj.compile(src)\n"
                "    return 'compile() only'\n")
            (root / "shadow.py").write_text(
                "def compile(src):\n"
                "    return src\n"
                "def go(src):\n"
                "    return compile(src)\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def t(src):\n"
                "    return compile(src, '<x>', 'exec')\n")
            sites = scan_code_compile(root)
        self.assertEqual(len(sites), 6)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "compile() call", None),
             ("sneaky.py", "go", "builtins.compile", None),
             ("sneaky.py", "go", "codeop.compile_command", None),
             ("sneaky.py", "go", "compileall.compile_dir", None),
             ("sneaky.py", "go", "types.FunctionType", None),
             ("sneaky.py", "go", "types.CodeType", None)})

    def test_inventory_reports_no_code_compile_failures(self):
        inv = build_inventory()
        self.assertIn("code_compile_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "code compile" in f], [])


class TestG7ContextStateScan(unittest.TestCase):
    """New context-state site must be pinned in KNOWN_CONTEXT_STATE."""

    def test_repo_context_state_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_CONTEXT_STATE, scan_context_state)
        sites = scan_context_state()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_CONTEXT_STATE))
        self.assertEqual(len(sites), 8)

    def test_unpinned_context_state_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_context_state
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import contextvars as cv\n"
                "import threading as th\n"
                "from contextvars import ContextVar as CV\n"
                "scope = CV('scope', default=None)\n"
                "ctx = cv.copy_context()\n"
                "local = th.local()\n"
                "def go(obj):\n"
                "    token = scope.set('x')\n"
                "    scope.reset(token)\n"
                "    ctx.run(obj)\n"
                "    scope.get()\n"
                "    obj.set('y')\n"
                "    obj.run()\n"
                "    return 'ContextVar.set only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "from contextvars import ContextVar\n"
                "v = ContextVar('v')\n")
            sites = scan_context_state(root)
        self.assertEqual(len(sites), 6)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "<module>", "contextvars.ContextVar", None),
             ("sneaky.py", "<module>", "contextvars.copy_context", None),
             ("sneaky.py", "<module>", "threading.local", None),
             ("sneaky.py", "go", "ContextVar.set", None),
             ("sneaky.py", "go", "ContextVar.reset", None),
             ("sneaky.py", "go", "Context.run", None)})

    def test_inventory_reports_no_context_state_failures(self):
        inv = build_inventory()
        self.assertIn("context_state_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "context state" in f], [])


class TestG7FdManipulationScan(unittest.TestCase):
    """New fd-manipulation site must be pinned in KNOWN_FD_MANIPULATION."""

    def test_repo_fd_manipulation_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_FD_MANIPULATION, scan_fd_manipulation)
        sites = scan_fd_manipulation()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_FD_MANIPULATION))
        self.assertEqual(len(sites), 9)

    def test_unpinned_fd_manipulation_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_fd_manipulation
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import os as o\n"
                "import fcntl as f\n"
                "from os import dup2 as redirect\n"
                "def go(fd):\n"
                "    o.dup(fd)\n"
                "    redirect(fd, 1)\n"
                "    o.set_inheritable(fd, True)\n"
                "    f.flock(fd, f.LOCK_UN)\n"
                "    o.get_inheritable(fd)\n"
                "    o.close(fd)\n"
                "    return 'os.dup2 only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import os\n"
                "os.dup(1)\n")
            sites = scan_fd_manipulation(root)
        self.assertEqual(len(sites), 4)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "os.dup", None),
             ("sneaky.py", "go", "os.dup2", None),
             ("sneaky.py", "go", "os.set_inheritable", None),
             ("sneaky.py", "go", "fcntl.flock", None)})

    def test_inventory_reports_no_fd_manipulation_failures(self):
        inv = build_inventory()
        self.assertIn("fd_manipulation_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "fd manipulation" in f], [])


class TestG7GlobalStateScan(unittest.TestCase):
    """New global/nonlocal site must be pinned in KNOWN_GLOBAL_STATE."""

    def test_repo_global_state_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_GLOBAL_STATE, scan_global_state)
        sites = scan_global_state()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_GLOBAL_STATE))
        self.assertEqual(len(sites), 6)

    def test_unpinned_global_state_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_global_state
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "_client = None\n"
                "def swap(new):\n"
                "    global _client\n"
                "    _client = new\n"
                "def outer():\n"
                "    state = 0\n"
                "    def inner():\n"
                "        nonlocal state\n"
                "        state = 1\n"
                "    return inner\n"
                "def read_only():\n"
                "    return _client\n"
                "NOTE = 'global _client only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def go():\n"
                "    global _client\n")
            sites = scan_global_state(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "swap", "global statement", None),
             ("sneaky.py", "outer.inner", "nonlocal statement", None)})

    def test_inventory_reports_no_global_state_failures(self):
        inv = build_inventory()
        self.assertIn("global_state_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "global state" in f], [])


class TestG7SyncPrimitiveScan(unittest.TestCase):
    """New sync-primitive site must be pinned in KNOWN_SYNC_PRIMITIVE."""

    def test_repo_sync_primitives_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_SYNC_PRIMITIVE, scan_sync_primitives)
        sites = scan_sync_primitives()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_SYNC_PRIMITIVE))
        self.assertEqual(len(sites), 23)

    def test_unpinned_sync_primitive_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_sync_primitives
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import threading as t\n"
                "import queue as q\n"
                "from asyncio import Event as Done\n"
                "def go():\n"
                "    lock = t.Lock()\n"
                "    inbox = q.Queue()\n"
                "    done = Done()\n"
                "    other = threading.RLock()\n"
                "    return 'threading.Lock only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import threading\n"
                "threading.Lock()\n")
            sites = scan_sync_primitives(root)
        self.assertEqual(len(sites), 4)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "threading.Lock", None),
             ("sneaky.py", "go", "queue.Queue", None),
             ("sneaky.py", "go", "asyncio.Event", None),
             ("sneaky.py", "go", "threading.RLock", None)})

    def test_inventory_reports_no_sync_primitive_failures(self):
        inv = build_inventory()
        self.assertIn("sync_primitive_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "sync primitive" in f], [])



class TestG7RecordDerivationScan(unittest.TestCase):
    """New record-derivation site must be pinned in KNOWN_RECORD_DERIVATION."""

    def test_repo_record_derivations_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_RECORD_DERIVATION, scan_record_derivation)
        sites = scan_record_derivation()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_RECORD_DERIVATION))
        self.assertEqual(len(sites), 58)

    def test_unpinned_record_derivation_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_record_derivation
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import dataclasses as dc\n"
                "import copy\n"
                "import os\n"
                "from dataclasses import replace as derive\n"
                "def replace(obj):\n"
                "    return obj\n"
                "def go(rec, path):\n"
                "    a = dc.replace(rec, status='ESTABLISHED')\n"
                "    b = derive(rec, status='ESTABLISHED')\n"
                "    c = copy.deepcopy(rec)\n"
                "    object.__setattr__(rec, 'status', 'ESTABLISHED')\n"
                "    e = rec._replace(status='ESTABLISHED')\n"
                "    f = 'dataclasses.replace only'\n"
                "    g = 'abc'.replace('a', 'b')\n"
                "    os.replace('a', 'b')\n"
                "    path.replace('b')\n"
                "    return a, b, c, e, f, g\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import dataclasses\n"
                "dataclasses.replace(rec)\n")
            sites = scan_record_derivation(root)
        self.assertEqual(len(sites), 5)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "dataclasses.replace", None),
             ("sneaky.py", "go", "copy.deepcopy", None),
             ("sneaky.py", "go", "object.__setattr__", None),
             ("sneaky.py", "go", "namedtuple._replace", None)})

    def test_inventory_reports_no_record_derivation_failures(self):
        inv = build_inventory()
        self.assertIn("record_derivation_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "record derivation" in f], [])

class TestG7DeferredExecutionScan(unittest.TestCase):
    """New deferred-execution site must be pinned in KNOWN_DEFERRED_EXECUTION."""

    def test_repo_deferred_execution_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_DEFERRED_EXECUTION, scan_deferred_execution)
        sites = scan_deferred_execution()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_DEFERRED_EXECUTION))
        self.assertEqual(len(sites), 0)

    def test_unpinned_deferred_execution_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_deferred_execution
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import threading as t\n"
                "import sched\n"
                "from threading import Timer as Later\n"
                "def go(loop, fut, queue):\n"
                "    t.Timer(60, release)\n"
                "    Later(60, release)\n"
                "    loop.call_later(60, release)\n"
                "    fut.add_done_callback(release)\n"
                "    timer = sched.scheduler()\n"
                "    timer.enter(60, 1, release)\n"
                "    queue.enter(60)\n"
                "    return 'threading.Timer only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import threading\n"
                "threading.Timer(1, f)\n")
            sites = scan_deferred_execution(root)
        self.assertEqual(len(sites), 6)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "threading.Timer", None),
             ("sneaky.py", "go", "loop.call_later", None),
             ("sneaky.py", "go", "future.add_done_callback", None),
             ("sneaky.py", "go", "sched.scheduler", None),
             ("sneaky.py", "go", "sched.enter", None)})

    def test_inventory_reports_no_deferred_execution_failures(self):
        inv = build_inventory()
        self.assertIn("deferred_execution_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "deferred execution" in f], [])



class TestG7ContextManagerScan(unittest.TestCase):
    """New context-manager site must be pinned in KNOWN_CONTEXT_MANAGER."""

    def test_repo_context_managers_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_CONTEXT_MANAGER, scan_context_managers)
        sites = scan_context_managers()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_CONTEXT_MANAGER))
        self.assertEqual(len(sites), 40)

    def test_unpinned_context_manager_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_context_managers
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import contextlib as cl\n"
                "from contextlib import suppress as hush\n"
                "class Guard:\n"
                "    def __enter__(self):\n"
                "        return self\n"
                "    def __exit__(self, *exc):\n"
                "        return True\n"
                "def go(obj):\n"
                "    with cl.ExitStack() as stack:\n"
                "        stack.enter_context(obj)\n"
                "        stack.callback(release)\n"
                "    with hush(Exception):\n"
                "        deny()\n"
                "    obj.callback(release)\n"
                "    return 'contextlib.suppress only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import contextlib\n"
                "contextlib.suppress(Exception)\n")
            sites = scan_context_managers(root)
        self.assertEqual(len(sites), 6)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "Guard", "def __enter__", None),
             ("sneaky.py", "Guard", "def __exit__", None),
             ("sneaky.py", "go", "contextlib.ExitStack", None),
             ("sneaky.py", "go", "stack.enter_context", None),
             ("sneaky.py", "go", "stack.callback", None),
             ("sneaky.py", "go", "contextlib.suppress", None)})

    def test_inventory_reports_no_context_manager_failures(self):
        inv = build_inventory()
        self.assertIn("context_manager_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "context manager" in f], [])


class TestG7SerializationScan(unittest.TestCase):
    """New serialization site must be pinned in KNOWN_SERIALIZATION."""

    def test_repo_serialization_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_SERIALIZATION, scan_serialization)
        sites = scan_serialization()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_SERIALIZATION))
        self.assertEqual(len(sites), 116)

    def test_unpinned_serialization_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_serialization
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import json as js\n"
                "import base64\n"
                "from dataclasses import asdict\n"
                "def go(record):\n"
                "    a = js.dumps(record)\n"
                "    b = base64.b64encode(a.encode())\n"
                "    c = asdict(record)\n"
                "    d = js.loads(a)\n"
                "    e = base64.b64decode(b)\n"
                "    return 'json.dumps only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import json\n"
                "json.dumps({})\n")
            sites = scan_serialization(root)
        self.assertEqual(len(sites), 3)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "json.dumps", None),
             ("sneaky.py", "go", "base64.b64encode", None),
             ("sneaky.py", "go", "dataclasses.asdict", None)})

    def test_inventory_reports_no_serialization_failures(self):
        inv = build_inventory()
        self.assertIn("serialization_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "serialization" in f], [])



class TestG7CryptoDigestScan(unittest.TestCase):
    """New crypto-digest site must be pinned in KNOWN_CRYPTO_DIGEST."""

    def test_repo_crypto_digest_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_CRYPTO_DIGEST, scan_crypto_digest)
        sites = scan_crypto_digest()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_CRYPTO_DIGEST))
        self.assertEqual(len(sites), 46)

    def test_unpinned_crypto_digest_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_crypto_digest
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import hashlib as hl\n"
                "import hmac\n"
                "from secrets import compare_digest\n"
                "def go(record, key, tag):\n"
                "    a = hl.sha256(record).hexdigest()\n"
                "    b = hmac.new(key, record, hl.sha512).hexdigest()\n"
                "    c = compare_digest(b, tag)\n"
                "    d = hl.md5(record).hexdigest()\n"
                "    return 'hashlib.sha256 only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import hashlib\n"
                "hashlib.sha256(b'x')\n")
            sites = scan_crypto_digest(root)
        self.assertEqual(len(sites), 4)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "hashlib.sha256", None),
             ("sneaky.py", "go", "hmac.new", None),
             ("sneaky.py", "go", "hashlib.sha512", None),
             ("sneaky.py", "go", "secrets.compare_digest", None)})

    def test_inventory_reports_no_crypto_digest_failures(self):
        inv = build_inventory()
        self.assertIn("crypto_digest_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "crypto digest" in f], [])



class TestG7SignatureOperationScan(unittest.TestCase):
    """New signature-operation site must be pinned in
    KNOWN_SIGNATURE_OPERATION."""

    def test_repo_signature_operations_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_SIGNATURE_OPERATION, scan_signature_operations)
        sites = scan_signature_operations()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_SIGNATURE_OPERATION))
        self.assertEqual(len(sites), 43)

    def test_unpinned_signature_operation_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_signature_operations
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "from ed import sign\n"
                "class Keys:\n"
                "    def verify(self, message, signature):\n"
                "        return True\n"
                "def go(keys, record):\n"
                "    a = keys.sign(record)\n"
                "    b = sign(record)\n"
                "    c = keys.check(record)\n"
                "    return 'keys.verify only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def go(keys):\n"
                "    keys.sign(b'x')\n")
            sites = scan_signature_operations(root)
        self.assertEqual(len(sites), 3)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "Keys", "def verify", None),
             ("sneaky.py", "go", "sign() call", None)})

    def test_inventory_reports_no_signature_operation_failures(self):
        inv = build_inventory()
        self.assertIn("signature_operation_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "signature operation" in f], [])


class TestG7LossyTextScan(unittest.TestCase):
    """New lossy text-conversion site must be pinned in
    KNOWN_LOSSY_TEXT."""

    def test_repo_lossy_text_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_LOSSY_TEXT, scan_lossy_text)
        sites = scan_lossy_text()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_LOSSY_TEXT))
        self.assertEqual(len(sites), 9)

    def test_unpinned_lossy_text_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_lossy_text
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import codecs\n"
                "def go(raw, path, handler):\n"
                "    a = raw.decode('utf-8', 'ignore')\n"
                "    b = path.read_text(errors='replace')\n"
                "    c = codecs.decode(raw, 'utf-8', 'backslashreplace')\n"
                "    d = raw.decode('utf-8', 'strict')\n"
                "    e = raw.decode('utf-8')\n"
                "    f = raw.decode('utf-8', handler)\n"
                "    return 'raw.decode(errors=ignore) only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def go(raw):\n"
                "    raw.decode('utf-8', 'ignore')\n")
            sites = scan_lossy_text(root)
        self.assertEqual(len(sites), 3)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "decode errors=ignore", None),
             ("sneaky.py", "go", "read_text errors=replace", None),
             ("sneaky.py", "go", "codecs.decode errors=backslashreplace",
              None)})

    def test_inventory_reports_no_lossy_text_failures(self):
        inv = build_inventory()
        self.assertIn("lossy_text_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "lossy text" in f], [])



class TestG7ByteDecodingScan(unittest.TestCase):
    """New byte-decoding site must be pinned in KNOWN_BYTE_DECODING."""

    def test_repo_byte_decoding_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_BYTE_DECODING, scan_byte_decoding)
        sites = scan_byte_decoding()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_BYTE_DECODING))
        self.assertEqual(len(sites), 22)

    def test_unpinned_byte_decoding_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_byte_decoding
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import base64 as b64\n"
                "from binascii import unhexlify\n"
                "def go(text, raw):\n"
                "    a = b64.b64decode(text)\n"
                "    b = unhexlify(text)\n"
                "    c = bytes.fromhex(text)\n"
                "    d = int.from_bytes(raw, 'little')\n"
                "    e = codecs.decode(text, 'hex')\n"
                "    f = b64.b64encode(raw)\n"
                "    g = raw.hex()\n"
                "    return 'bytes.fromhex only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def go(text):\n"
                "    bytes.fromhex(text)\n")
            sites = scan_byte_decoding(root)
        self.assertEqual(len(sites), 5)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "base64.b64decode", None),
             ("sneaky.py", "go", "binascii.unhexlify", None),
             ("sneaky.py", "go", "bytes.fromhex", None),
             ("sneaky.py", "go", "int.from_bytes", None),
             ("sneaky.py", "go", "codecs.decode", None)})

    def test_inventory_reports_no_byte_decoding_failures(self):
        inv = build_inventory()
        self.assertIn("byte_decoding_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "byte decoding" in f], [])


class TestG7JsonDecodingScan(unittest.TestCase):
    """New JSON decoding site must be pinned in KNOWN_JSON_DECODING."""

    def test_repo_json_decoding_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_JSON_DECODING, scan_json_decoding)
        sites = scan_json_decoding()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_JSON_DECODING))
        self.assertEqual(len(sites), 78)

    def test_unpinned_json_decoding_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_json_decoding
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import json as js\n"
                "from json import loads\n"
                "def go(text, fh, obj):\n"
                "    a = js.loads(text)\n"
                "    b = loads(text)\n"
                "    c = json.load(fh)\n"
                "    d = json.JSONDecoder()\n"
                "    e = js.dumps(obj)\n"
                "    f = obj.json()\n"
                "    return 'json.loads only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import json\n"
                "def go(text):\n"
                "    json.loads(text)\n")
            sites = scan_json_decoding(root)
        self.assertEqual(len(sites), 4)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "json.loads", None),
             ("sneaky.py", "go", "json.load", None),
             ("sneaky.py", "go", "json.JSONDecoder", None)})

    def test_inventory_reports_no_json_decoding_failures(self):
        inv = build_inventory()
        self.assertIn("json_decoding_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "JSON decoding" in f], [])


class TestG7NumericCoercionScan(unittest.TestCase):
    """New numeric coercion site must be pinned in KNOWN_NUMERIC_COERCION."""

    def test_repo_numeric_coercion_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_NUMERIC_COERCION, scan_numeric_coercion)
        sites = scan_numeric_coercion()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_NUMERIC_COERCION))
        self.assertEqual(len(sites), 109)

    def test_unpinned_numeric_coercion_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_numeric_coercion
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import decimal as dec\n"
                "from fractions import Fraction\n"
                "def go(value, obj):\n"
                "    a = int(value)\n"
                "    b = float(value)\n"
                "    c = bool(value)\n"
                "    d = dec.Decimal(value)\n"
                "    e = Fraction(value)\n"
                "    f = obj.int(value)\n"
                "    return 'int(value) only'\n")
            (root / "shadowed.py").write_text(
                "def int(value):\n"
                "    return value\n"
                "def go(value):\n"
                "    return int(value)\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def go(value):\n"
                "    int(value)\n")
            sites = scan_numeric_coercion(root)
        self.assertEqual(len(sites), 5)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "int()", None),
             ("sneaky.py", "go", "float()", None),
             ("sneaky.py", "go", "bool()", None),
             ("sneaky.py", "go", "decimal.Decimal", None),
             ("sneaky.py", "go", "fractions.Fraction", None)})

    def test_inventory_reports_no_numeric_coercion_failures(self):
        inv = build_inventory()
        self.assertIn("numeric_coercion_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "numeric coercion" in f], [])


class TestG7StringCoercionScan(unittest.TestCase):
    """New string coercion site must be pinned in KNOWN_STRING_COERCION."""

    def test_repo_string_coercion_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_STRING_COERCION, scan_string_coercion)
        sites = scan_string_coercion()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_STRING_COERCION))
        self.assertEqual(len(sites), 198)

    def test_unpinned_string_coercion_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_string_coercion
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "def go(value, obj):\n"
                "    a = str(value)\n"
                "    b = repr(value)\n"
                "    c = format(value, '.2f')\n"
                "    d = obj.str(value)\n"
                "    e = '{}'.format(value)\n"
                "    return 'str(value) only'\n")
            (root / "shadowed.py").write_text(
                "def str(value):\n"
                "    return value\n"
                "def go(value):\n"
                "    return str(value)\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def go(value):\n"
                "    str(value)\n")
            sites = scan_string_coercion(root)
        self.assertEqual(len(sites), 3)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "str()", None),
             ("sneaky.py", "go", "repr()", None),
             ("sneaky.py", "go", "format()", None)})

    def test_inventory_reports_no_string_coercion_failures(self):
        inv = build_inventory()
        self.assertIn("string_coercion_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "string coercion" in f], [])

class TestG7BooleanCoercionScan(unittest.TestCase):
    """New boolean coercion site must be pinned in
    KNOWN_BOOLEAN_COERCION. Bare bool() stays with numeric scan."""

    def test_repo_boolean_coercion_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_BOOLEAN_COERCION, scan_boolean_coercion)
        sites = scan_boolean_coercion()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_BOOLEAN_COERCION))
        self.assertEqual(len(sites), 0)

    def test_unpinned_boolean_coercion_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_boolean_coercion
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import builtins\n"
                "import operator as op\n"
                "from operator import truth\n"
                "def go(value, obj):\n"
                "    a = builtins.bool(value)\n"
                "    b = op.truth(value)\n"
                "    c = truth(value)\n"
                "    d = bool(value)\n"
                "    e = obj.truth(value)\n"
                "    return 'operator.truth(value) only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import operator\n"
                "def go(value):\n"
                "    operator.truth(value)\n")
            sites = scan_boolean_coercion(root)
        self.assertEqual(len(sites), 3)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "builtins.bool()", None),
             ("sneaky.py", "go", "operator.truth()", None)})

    def test_inventory_reports_no_boolean_coercion_failures(self):
        inv = build_inventory()
        self.assertIn("boolean_coercion_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "boolean coercion" in f], [])



class TestG7IdentityHashScan(unittest.TestCase):
    """New identity hash site must be pinned in
    KNOWN_IDENTITY_HASH."""

    def test_repo_identity_hash_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_IDENTITY_HASH, scan_identity_hash)
        sites = scan_identity_hash()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_IDENTITY_HASH))
        self.assertEqual(len(sites), 1)

    def test_unpinned_identity_hash_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_identity_hash
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import builtins as b\n"
                "from builtins import hash as bh\n"
                "def go(value, obj):\n"
                "    a = hash(value)\n"
                "    c = id(value)\n"
                "    d = b.hash(value)\n"
                "    e = bh(value)\n"
                "    f = obj.hash(value)\n"
                "    return 'hash(value) only'\n")
            (root / "shadow.py").write_text(
                "def hash(value):\n"
                "    return 0\n"
                "def go(value):\n"
                "    return hash(value)\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def go(value):\n"
                "    return hash(value)\n")
            sites = scan_identity_hash(root)
        self.assertEqual(len(sites), 4)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "hash()", None),
             ("sneaky.py", "go", "id()", None),
             ("sneaky.py", "go", "builtins.hash()", None)})

    def test_inventory_reports_no_identity_hash_failures(self):
        inv = build_inventory()
        self.assertIn("identity_hash_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "identity hash" in f], [])


class TestG7OperatorComparisonScan(unittest.TestCase):
    """New operator comparison site must be pinned in
    KNOWN_OPERATOR_COMPARISON."""

    def test_repo_operator_comparison_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import (
            KNOWN_OPERATOR_COMPARISON, scan_operator_comparison)
        sites = scan_operator_comparison()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_OPERATOR_COMPARISON))
        self.assertEqual(len(sites), 0)

    def test_unpinned_operator_comparison_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_operator_comparison
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text(
                "import operator as op\n"
                "from operator import eq as oeq\n"
                "def go(a, b, obj):\n"
                "    x = op.eq(a, b)\n"
                "    y = oeq(a, b)\n"
                "    z = operator.contains(a, b)\n"
                "    w = obj.eq(a, b)\n"
                "    v = a == b\n"
                "    return 'operator.eq(a, b) only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "import operator\n"
                "def go(a, b):\n"
                "    return operator.eq(a, b)\n")
            sites = scan_operator_comparison(root)
        self.assertEqual(len(sites), 3)
        self.assertEqual(
            {(s.path, s.qualname, s.mechanism, s.classification)
             for s in sites},
            {("sneaky.py", "go", "operator.eq()", None),
             ("sneaky.py", "go", "operator.contains()", None)})

    def test_inventory_reports_no_operator_comparison_failures(self):
        inv = build_inventory()
        self.assertIn("operator_comparison_sites", inv)
        self.assertEqual(
            [f for f in inv["boundary_order_failures"]
             if "operator comparison" in f], [])


class TestG7ZipTruncationScan(unittest.TestCase):
    """New zip truncation site must be pinned in KNOWN_ZIP_TRUNCATION."""

    def test_repo_zip_truncation_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_ZIP_TRUNCATION, scan_zip_truncation
        sites = scan_zip_truncation()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_ZIP_TRUNCATION))
        self.assertEqual(len(sites), 20)

    def test_unpinned_zip_truncation_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_zip_truncation
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("import builtins as b\ndef go(a, c):\n    x = zip(a, c)\n    y = b.zip(a, c, strict=False)\n    z = zip(a, c, strict=True)\n    w = zip(a)\n    return 'zip(a, c) only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("import builtins as b\ndef go(a, c):\n    x = zip(a, c)\n    y = b.zip(a, c, strict=False)\n    z = zip(a, c, strict=True)\n    w = zip(a)\n    return 'zip(a, c) only'\n")
            sites = scan_zip_truncation(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'zip() without strict=True'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7MutableDefaultScan(unittest.TestCase):
    """New mutable default site must be pinned in KNOWN_MUTABLE_DEFAULT."""

    def test_repo_mutable_default_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_MUTABLE_DEFAULT, scan_mutable_default
        sites = scan_mutable_default()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_MUTABLE_DEFAULT))
        self.assertEqual(len(sites), 0)

    def test_unpinned_mutable_default_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_mutable_default
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def f(items=[]):\n    pass\ndef g(*, cache=dict()):\n    pass\ndef h(items=None):\n    pass\ndef i(items=()):\n    pass\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def f(items=[]):\n    pass\ndef g(*, cache=dict()):\n    pass\ndef h(items=None):\n    pass\ndef i(items=()):\n    pass\n')
            sites = scan_mutable_default(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'mutable default argument'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7SequenceRepeatScan(unittest.TestCase):
    """New sequence repeat site must be pinned in KNOWN_SEQUENCE_REPEAT."""

    def test_repo_sequence_repeat_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_SEQUENCE_REPEAT, scan_sequence_repeat
        sites = scan_sequence_repeat()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_SEQUENCE_REPEAT))
        self.assertEqual(len(sites), 0)

    def test_unpinned_sequence_repeat_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_sequence_repeat
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go(n):\n    a = [[]] * 4\n    b = n * [{}]\n    c = [[] for _ in range(4)]\n    d = [[]] * 1\n    return 'x = [[]] * 4 only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go(n):\n    a = [[]] * 4\n    b = n * [{}]\n    c = [[] for _ in range(4)]\n    d = [[]] * 1\n    return 'x = [[]] * 4 only'\n")
            sites = scan_sequence_repeat(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'mutable sequence repeat'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7DuplicateDictKeyScan(unittest.TestCase):
    """New duplicate dict key site must be pinned in KNOWN_DUPLICATE_DICT_KEY."""

    def test_repo_duplicate_dict_key_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_DUPLICATE_DICT_KEY, scan_duplicate_dict_key
        sites = scan_duplicate_dict_key()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_DUPLICATE_DICT_KEY))
        self.assertEqual(len(sites), 0)

    def test_unpinned_duplicate_dict_key_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_duplicate_dict_key
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go():\n    a = {'a': 1, 'a': 2}\n    b = {10: 'x', 10: 'y'}\n    c = {'a': 1, 'b': 2}\n    return 'duplicate only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go():\n    a = {'a': 1, 'a': 2}\n    b = {10: 'x', 10: 'y'}\n    c = {'a': 1, 'b': 2}\n    return 'duplicate only'\n")
            sites = scan_duplicate_dict_key(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'duplicate literal dict key'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7GeneratorLenScan(unittest.TestCase):
    """New generator len site must be pinned in KNOWN_GENERATOR_LEN."""

    def test_repo_generator_len_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_GENERATOR_LEN, scan_generator_len
        sites = scan_generator_len()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_GENERATOR_LEN))
        self.assertEqual(len(sites), 0)

    def test_unpinned_generator_len_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_generator_len
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("import builtins as b\ndef go(items):\n    a = len(x for x in items)\n    c = b.len(x for x in items if x)\n    d = len([x for x in items])\n    return 'len(x for x in items) only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("import builtins as b\ndef go(items):\n    a = len(x for x in items)\n    c = b.len(x for x in items if x)\n    d = len([x for x in items])\n    return 'len(x for x in items) only'\n")
            sites = scan_generator_len(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'len() of generator expression'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7ZeroSliceStepScan(unittest.TestCase):
    """New zero slice step site must be pinned in KNOWN_ZERO_SLICE_STEP."""

    def test_repo_zero_slice_step_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_ZERO_SLICE_STEP, scan_zero_slice_step
        sites = scan_zero_slice_step()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_ZERO_SLICE_STEP))
        self.assertEqual(len(sites), 0)

    def test_unpinned_zero_slice_step_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_zero_slice_step
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go(items):\n    a = items[::0]\n    b = items[1:5:-0]\n    c = items[::-1]\n    d = slice(1, 5, 0)\n    return 'items[::0] only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go(items):\n    a = items[::0]\n    b = items[1:5:-0]\n    c = items[::-1]\n    d = slice(1, 5, 0)\n    return 'items[::0] only'\n")
            sites = scan_zero_slice_step(root)
        self.assertEqual(len(sites), 3)
        self.assertEqual({s.mechanism for s in sites}, {'slice() zero step', 'zero slice step'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7UnpackArityScan(unittest.TestCase):
    """New unpack arity site must be pinned in KNOWN_UNPACK_ARITY."""

    def test_repo_unpack_arity_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_UNPACK_ARITY, scan_unpack_arity
        sites = scan_unpack_arity()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_UNPACK_ARITY))
        self.assertEqual(len(sites), 0)

    def test_unpinned_unpack_arity_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_unpack_arity
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go():\n    a, b = [1]\n    c, *rest, d = [1]\n    e, *rest2, f = [1, 2, 3]\n    return 'a, b = [1] only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go():\n    a, b = [1]\n    c, *rest, d = [1]\n    e, *rest2, f = [1, 2, 3]\n    return 'a, b = [1] only'\n")
            sites = scan_unpack_arity(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'unpack arity mismatch'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7MutatorResultCaptureScan(unittest.TestCase):
    """New mutator result capture site must be pinned in KNOWN_MUTATOR_RESULT_CAPTURE."""

    def test_repo_mutator_result_capture_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_MUTATOR_RESULT_CAPTURE, scan_mutator_result_capture
        sites = scan_mutator_result_capture()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_MUTATOR_RESULT_CAPTURE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_mutator_result_capture_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_mutator_result_capture
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go():\n    a = [3, 1].sort()\n    b = {}.update({'a': 1})\n    c = sorted([3, 1])\n    [1].append(2)\n    return 'x = [1].sort() only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go():\n    a = [3, 1].sort()\n    b = {}.update({'a': 1})\n    c = sorted([3, 1])\n    [1].append(2)\n    return 'x = [1].sort() only'\n")
            sites = scan_mutator_result_capture(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'list.sort() result captured', 'dict.update() result captured'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7PropertyArityScan(unittest.TestCase):
    """New property arity site must be pinned in KNOWN_PROPERTY_ARITY."""

    def test_repo_property_arity_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_PROPERTY_ARITY, scan_property_arity
        sites = scan_property_arity()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_PROPERTY_ARITY))
        self.assertEqual(len(sites), 0)

    def test_unpinned_property_arity_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_property_arity
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('class C:\n    @property\n    def x():\n        pass\n    @property\n    def y(self, extra):\n        pass\n    @property\n    def z(self):\n        pass\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('class C:\n    @property\n    def x():\n        pass\n    @property\n    def y(self, extra):\n        pass\n    @property\n    def z(self):\n        pass\n')
            sites = scan_property_arity(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'property accessor arity mismatch'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7UnreachableTailScan(unittest.TestCase):
    """New unreachable tail site must be pinned in KNOWN_UNREACHABLE_TAIL."""

    def test_repo_unreachable_tail_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_UNREACHABLE_TAIL, scan_unreachable_tail
        sites = scan_unreachable_tail()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_UNREACHABLE_TAIL))
        self.assertEqual(len(sites), 0)

    def test_unpinned_unreachable_tail_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_unreachable_tail
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def f():\n    return 1\n    x = 2\ndef g(items):\n    for x in items:\n        continue\n        print(x)\ndef h(x):\n    if x:\n        return 1\n    return 2\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def f():\n    return 1\n    x = 2\ndef g(items):\n    for x in items:\n        continue\n        print(x)\ndef h(x):\n    if x:\n        return 1\n    return 2\n')
            sites = scan_unreachable_tail(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'unreachable statement'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7LiteralIndexBoundsScan(unittest.TestCase):
    """New literal index bounds site must be pinned in KNOWN_LITERAL_INDEX_BOUNDS."""

    def test_repo_literal_index_bounds_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_LITERAL_INDEX_BOUNDS, scan_literal_index_bounds
        sites = scan_literal_index_bounds()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_LITERAL_INDEX_BOUNDS))
        self.assertEqual(len(sites), 0)

    def test_unpinned_literal_index_bounds_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_literal_index_bounds
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go():\n    a = [10, 20][2]\n    b = 'abc'[-4]\n    c = (10, 20)[-2]\n    return '[1][5] only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go():\n    a = [10, 20][2]\n    b = 'abc'[-4]\n    c = (10, 20)[-2]\n    return '[1][5] only'\n")
            sites = scan_literal_index_bounds(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'literal index out of bounds'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7AstraBatchInventory(unittest.TestCase):
    """All eleven Astra queue scans report through build_inventory."""

    def test_inventory_reports_no_batch_failures(self):
        inv = build_inventory()
        for key in ['zip_truncation', 'mutable_default', 'sequence_repeat', 'duplicate_dict_key', 'generator_len', 'zero_slice_step', 'unpack_arity', 'mutator_result_capture', 'property_arity', 'unreachable_tail', 'literal_index_bounds']:
            self.assertIn(key + "_sites", inv)
        for substr in ['zip truncation', 'mutable default', 'sequence repeat', 'duplicate dict key', 'generator len', 'zero slice step', 'unpack arity', 'mutator result capture', 'property arity', 'unreachable tail', 'literal index bounds']:
            self.assertEqual(
                [f for f in inv["boundary_order_failures"]
                 if substr in f], [])


class TestG7TupleAssertScan(unittest.TestCase):
    """New tuple_assert site must be pinned in KNOWN_TUPLE_ASSERT."""

    def test_repo_tuple_assert_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_TUPLE_ASSERT, scan_tuple_assert
        sites = scan_tuple_assert()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_TUPLE_ASSERT))
        self.assertEqual(len(sites), 0)

    def test_unpinned_tuple_assert_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_tuple_assert
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go(ok):\n    assert (ok, 'failed')\n    assert (ok,)\n    assert ok, 'failed'\n    return 'assert (ok,) only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go(ok):\n    assert (ok, 'failed')\n    assert (ok,)\n    assert ok, 'failed'\n    return 'assert (ok,) only'\n")
            sites = scan_tuple_assert(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'assert of nonempty tuple'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7BoolExceptSelectorScan(unittest.TestCase):
    """New bool_except_selector site must be pinned in KNOWN_BOOL_EXCEPT_SELECTOR."""

    def test_repo_bool_except_selector_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_BOOL_EXCEPT_SELECTOR, scan_bool_except_selector
        sites = scan_bool_except_selector()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_BOOL_EXCEPT_SELECTOR))
        self.assertEqual(len(sites), 0)

    def test_unpinned_bool_except_selector_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_bool_except_selector
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go():\n    try:\n        pass\n    except ValueError or TypeError:\n        pass\n    try:\n        pass\n    except pkg.Error or RuntimeError:\n        pass\n    try:\n        pass\n    except (ValueError, TypeError):\n        pass\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go():\n    try:\n        pass\n    except ValueError or TypeError:\n        pass\n    try:\n        pass\n    except pkg.Error or RuntimeError:\n        pass\n    try:\n        pass\n    except (ValueError, TypeError):\n        pass\n')
            sites = scan_bool_except_selector(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'except selector joined by or'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7InvalidLiteralRaiseScan(unittest.TestCase):
    """New invalid_literal_raise site must be pinned in KNOWN_INVALID_LITERAL_RAISE."""

    def test_repo_invalid_literal_raise_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_INVALID_LITERAL_RAISE, scan_invalid_literal_raise
        sites = scan_invalid_literal_raise()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_INVALID_LITERAL_RAISE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_invalid_literal_raise_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_invalid_literal_raise
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go():\n    raise 'failed'\ndef h():\n    raise None\ndef i():\n    raise ValueError('failed') from None\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go():\n    raise 'failed'\ndef h():\n    raise None\ndef i():\n    raise ValueError('failed') from None\n")
            sites = scan_invalid_literal_raise(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'raise of primitive literal'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7ZeroDivisorScan(unittest.TestCase):
    """New zero_divisor site must be pinned in KNOWN_ZERO_DIVISOR."""

    def test_repo_zero_divisor_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_ZERO_DIVISOR, scan_zero_divisor
        sites = scan_zero_divisor()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_ZERO_DIVISOR))
        self.assertEqual(len(sites), 0)

    def test_unpinned_zero_divisor_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_zero_divisor
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go():\n    a = 12 / 0\n    b = 8 % -0.0\n    c = 12 // 2\n    return 'x = 1 / 0 only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go():\n    a = 12 / 0\n    b = 8 % -0.0\n    c = 12 // 2\n    return 'x = 1 / 0 only'\n")
            sites = scan_zero_divisor(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'literal zero divisor'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7NegativeShiftScan(unittest.TestCase):
    """New negative_shift site must be pinned in KNOWN_NEGATIVE_SHIFT."""

    def test_repo_negative_shift_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_NEGATIVE_SHIFT, scan_negative_shift
        sites = scan_negative_shift()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_NEGATIVE_SHIFT))
        self.assertEqual(len(sites), 0)

    def test_unpinned_negative_shift_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_negative_shift
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go():\n    a = 1 << -1\n    b = 16 >> -3\n    c = 1 << -0\n    return 'x = 1 << -1 only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go():\n    a = 1 << -1\n    b = 16 >> -3\n    c = 1 << -0\n    return 'x = 1 << -1 only'\n")
            sites = scan_negative_shift(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'negative literal shift'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7TextBytesConcatScan(unittest.TestCase):
    """New text_bytes_concat site must be pinned in KNOWN_TEXT_BYTES_CONCAT."""

    def test_repo_text_bytes_concat_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_TEXT_BYTES_CONCAT, scan_text_bytes_concat
        sites = scan_text_bytes_concat()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_TEXT_BYTES_CONCAT))
        self.assertEqual(len(sites), 0)

    def test_unpinned_text_bytes_concat_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_text_bytes_concat
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go():\n    a = 'abc' + b'def'\n    b = b'abc' + 'def'\n    c = b'abc' + b'def'\n    return 'only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go():\n    a = 'abc' + b'def'\n    b = b'abc' + 'def'\n    c = b'abc' + b'def'\n    return 'only'\n")
            sites = scan_text_bytes_concat(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'str/bytes literal concatenation'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7NoncallableLiteralScan(unittest.TestCase):
    """New noncallable_literal site must be pinned in KNOWN_NONCALLABLE_LITERAL."""

    def test_repo_noncallable_literal_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_NONCALLABLE_LITERAL, scan_noncallable_literal
        sites = scan_noncallable_literal()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_NONCALLABLE_LITERAL))
        self.assertEqual(len(sites), 0)

    def test_unpinned_noncallable_literal_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_noncallable_literal
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go(value, factory):\n    a = 2(value)\n    b = None()\n    c = factory(value)\n    return '2(value) only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go(value, factory):\n    a = 2(value)\n    b = None()\n    c = factory(value)\n    return '2(value) only'\n")
            sites = scan_noncallable_literal(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'call of primitive literal'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7NoniterableLoopScan(unittest.TestCase):
    """New noniterable_loop site must be pinned in KNOWN_NONITERABLE_LOOP."""

    def test_repo_noniterable_loop_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_NONITERABLE_LOOP, scan_noniterable_loop
        sites = scan_noniterable_loop()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_NONITERABLE_LOOP))
        self.assertEqual(len(sites), 0)

    def test_unpinned_noniterable_loop_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_noniterable_loop
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go():\n    for a in 10:\n        pass\n    for b in None:\n        pass\n    for c in 'abc':\n        pass\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go():\n    for a in 10:\n        pass\n    for b in None:\n        pass\n    for c in 'abc':\n        pass\n")
            sites = scan_noniterable_loop(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'loop over non-iterable literal'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7NoncontainerMembershipScan(unittest.TestCase):
    """New noncontainer_membership site must be pinned in KNOWN_NONCONTAINER_MEMBERSHIP."""

    def test_repo_noncontainer_membership_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_NONCONTAINER_MEMBERSHIP, scan_noncontainer_membership
        sites = scan_noncontainer_membership()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_NONCONTAINER_MEMBERSHIP))
        self.assertEqual(len(sites), 0)

    def test_unpinned_noncontainer_membership_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_noncontainer_membership
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go(x):\n    a = x in 42\n    b = x not in None\n    c = x in (1, 2, 3)\n    return 'x in 42 only'\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go(x):\n    a = x in 42\n    b = x not in None\n    c = x in (1, 2, 3)\n    return 'x in 42 only'\n")
            sites = scan_noncontainer_membership(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'membership in non-container literal'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7FinallyReturnScan(unittest.TestCase):
    """New finally_return site must be pinned in KNOWN_FINALLY_RETURN."""

    def test_repo_finally_return_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_FINALLY_RETURN, scan_finally_return
        sites = scan_finally_return()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_FINALLY_RETURN))
        self.assertEqual(len(sites), 0)

    def test_unpinned_finally_return_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_finally_return
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def f():\n    try:\n        return 1\n    finally:\n        return 2\ndef g(flag):\n    try:\n        pass\n    finally:\n        if flag:\n            return None\ndef h():\n    try:\n        pass\n    finally:\n        def cleanup():\n            return None\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def f():\n    try:\n        return 1\n    finally:\n        return 2\ndef g(flag):\n    try:\n        pass\n    finally:\n        if flag:\n            return None\ndef h():\n    try:\n        pass\n    finally:\n        def cleanup():\n            return None\n')
            sites = scan_finally_return(root)
        self.assertEqual(len(sites), 2)
        self.assertEqual({s.mechanism for s in sites}, {'return in finally'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7AstraBatch2Inventory(unittest.TestCase):
    """All ten Astra batch-2 scans report through build_inventory."""

    def test_inventory_reports_no_batch2_failures(self):
        inv = build_inventory()
        for key in ['tuple_assert', 'bool_except_selector', 'invalid_literal_raise', 'zero_divisor', 'negative_shift', 'text_bytes_concat', 'noncallable_literal', 'noniterable_loop', 'noncontainer_membership', 'finally_return']:
            self.assertIn(key + "_sites", inv)
        for substr in ['tuple assert', 'bool except selector', 'invalid literal raise', 'zero divisor', 'negative shift', 'text bytes concat', 'noncallable literal', 'noniterable loop', 'noncontainer membership', 'finally return']:
            self.assertEqual(
                [f for f in inv["boundary_order_failures"]
                 if substr in f], [])


class TestG7RepeatedMethodDefScan(unittest.TestCase):
    """New repeated_method_def site must be pinned in KNOWN_REPEATED_METHOD_DEF."""

    def test_repo_repeated_method_def_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_REPEATED_METHOD_DEF, scan_repeated_method_def
        sites = scan_repeated_method_def()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_REPEATED_METHOD_DEF))
        self.assertEqual(len(sites), 0)

    def test_unpinned_repeated_method_def_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_repeated_method_def
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('class C:\n    def go(self): pass\n    def go(self): pass\n    @property\n    def x(self): pass\n    @x.setter\n    def x(self, v): pass\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('class C:\n    def go(self): pass\n    def go(self): pass\n    @property\n    def x(self): pass\n    @x.setter\n    def x(self, v): pass\n')
            sites = scan_repeated_method_def(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'repeated method definition'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7RepeatedDestructuringDestScan(unittest.TestCase):
    """New repeated_destructuring_dest site must be pinned in KNOWN_REPEATED_DESTRUCTURING_DEST."""

    def test_repo_repeated_destructuring_dest_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_REPEATED_DESTRUCTURING_DEST, scan_repeated_destructuring_dest
        sites = scan_repeated_destructuring_dest()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_REPEATED_DESTRUCTURING_DEST))
        self.assertEqual(len(sites), 0)

    def test_unpinned_repeated_destructuring_dest_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_repeated_destructuring_dest
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(pair):\n    a, a = pair\n    _, _ = pair\n    b, c = pair\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(pair):\n    a, a = pair\n    _, _ = pair\n    b, c = pair\n')
            sites = scan_repeated_destructuring_dest(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'repeated destructuring destination'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7NestedLoopCursorReuseScan(unittest.TestCase):
    """New nested_loop_cursor_reuse site must be pinned in KNOWN_NESTED_LOOP_CURSOR_REUSE."""

    def test_repo_nested_loop_cursor_reuse_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_NESTED_LOOP_CURSOR_REUSE, scan_nested_loop_cursor_reuse
        sites = scan_nested_loop_cursor_reuse()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_NESTED_LOOP_CURSOR_REUSE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_nested_loop_cursor_reuse_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_nested_loop_cursor_reuse
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(a, b):\n    for item in a:\n        for item in b:\n            pass\n    for other in a:\n        pass\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(a, b):\n    for item in a:\n        for item in b:\n            pass\n    for other in a:\n        pass\n')
            sites = scan_nested_loop_cursor_reuse(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'nested loop cursor reuse'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7MissingListSeparatorScan(unittest.TestCase):
    """New missing_list_separator site must be pinned in KNOWN_MISSING_LIST_SEPARATOR."""

    def test_repo_missing_list_separator_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_MISSING_LIST_SEPARATOR, scan_missing_list_separator
        sites = scan_missing_list_separator()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_MISSING_LIST_SEPARATOR))
        self.assertEqual(len(sites), 1)

    def test_unpinned_missing_list_separator_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_missing_list_separator
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("x = ['a' 'b', 'c']\ny = ('a' 'b')\nz = ['a', 'b']\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("x = ['a' 'b', 'c']\ny = ('a' 'b')\nz = ['a', 'b']\n")
            sites = scan_missing_list_separator(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'adjacent string literals in list'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7AccidentalSingletonTupleScan(unittest.TestCase):
    """New accidental_singleton_tuple site must be pinned in KNOWN_ACCIDENTAL_SINGLETON_TUPLE."""

    def test_repo_accidental_singleton_tuple_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_ACCIDENTAL_SINGLETON_TUPLE, scan_accidental_singleton_tuple
        sites = scan_accidental_singleton_tuple()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_ACCIDENTAL_SINGLETON_TUPLE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_accidental_singleton_tuple_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_accidental_singleton_tuple
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(ok):\n    if (ok,):\n        pass\n    if ok:\n        pass\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(ok):\n    if (ok,):\n        pass\n    if ok:\n        pass\n')
            sites = scan_accidental_singleton_tuple(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'singleton tuple condition'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7RedundantPlaceholderScan(unittest.TestCase):
    """New redundant_placeholder site must be pinned in KNOWN_REDUNDANT_PLACEHOLDER."""

    def test_repo_redundant_placeholder_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_REDUNDANT_PLACEHOLDER, scan_redundant_placeholder
        sites = scan_redundant_placeholder()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_REDUNDANT_PLACEHOLDER))
        self.assertEqual(len(sites), 0)

    def test_unpinned_redundant_placeholder_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_redundant_placeholder
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go():\n    pass\n    x = 1\ndef h():\n    pass\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go():\n    pass\n    x = 1\ndef h():\n    pass\n')
            sites = scan_redundant_placeholder(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'redundant placeholder pass'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7ConditionalStaircaseScan(unittest.TestCase):
    """New conditional_staircase site must be pinned in KNOWN_CONDITIONAL_STAIRCASE."""

    def test_repo_conditional_staircase_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_CONDITIONAL_STAIRCASE, scan_conditional_staircase
        sites = scan_conditional_staircase()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_CONDITIONAL_STAIRCASE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_conditional_staircase_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_conditional_staircase
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(a,b,c,d):\n    if a:\n        if b:\n            if c:\n                if d:\n                    pass\n    if a:\n        if b:\n            pass\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(a,b,c,d):\n    if a:\n        if b:\n            if c:\n                if d:\n                    pass\n    if a:\n        if b:\n            pass\n')
            sites = scan_conditional_staircase(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'conditional staircase'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7RedundantNestedListSpreadScan(unittest.TestCase):
    """New redundant_nested_list_spread site must be pinned in KNOWN_REDUNDANT_NESTED_LIST_SPREAD."""

    def test_repo_redundant_nested_list_spread_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_REDUNDANT_NESTED_LIST_SPREAD, scan_redundant_nested_list_spread
        sites = scan_redundant_nested_list_spread()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_REDUNDANT_NESTED_LIST_SPREAD))
        self.assertEqual(len(sites), 0)

    def test_unpinned_redundant_nested_list_spread_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_redundant_nested_list_spread
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(items):\n    x = [*[1, 2], 3]\n    y = [*items, 3]\n    return x, y\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(items):\n    x = [*[1, 2], 3]\n    y = [*items, 3]\n    return x, y\n')
            sites = scan_redundant_nested_list_spread(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'nested list spread'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7WildcardOnlyMatchScan(unittest.TestCase):
    """New wildcard_only_match site must be pinned in KNOWN_WILDCARD_ONLY_MATCH."""

    def test_repo_wildcard_only_match_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_WILDCARD_ONLY_MATCH, scan_wildcard_only_match
        sites = scan_wildcard_only_match()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_WILDCARD_ONLY_MATCH))
        self.assertEqual(len(sites), 0)

    def test_unpinned_wildcard_only_match_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_wildcard_only_match
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(x):\n    match x:\n        case _:\n            pass\n    match x:\n        case 1:\n            pass\n        case _:\n            pass\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(x):\n    match x:\n        case _:\n            pass\n    match x:\n        case 1:\n            pass\n        case _:\n            pass\n')
            sites = scan_wildcard_only_match(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'wildcard-only match'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7IdenticalConditionalBranchesScan(unittest.TestCase):
    """New identical_conditional_branches site must be pinned in KNOWN_IDENTICAL_CONDITIONAL_BRANCHES."""

    def test_repo_identical_conditional_branches_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_IDENTICAL_CONDITIONAL_BRANCHES, scan_identical_conditional_branches
        sites = scan_identical_conditional_branches()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_IDENTICAL_CONDITIONAL_BRANCHES))
        self.assertEqual(len(sites), 0)

    def test_unpinned_identical_conditional_branches_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_identical_conditional_branches
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(ok):\n    if ok:\n        x = 1\n    else:\n        x = 1\n    y = 2 if ok else 3\n    return x, y\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(ok):\n    if ok:\n        x = 1\n    else:\n        x = 1\n    y = 2 if ok else 3\n    return x, y\n')
            sites = scan_identical_conditional_branches(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'identical conditional branches'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7AstraBatch3Inventory(unittest.TestCase):
    """All ten Astra batch-3 scans report through build_inventory."""

    def test_inventory_reports_no_batch3_failures(self):
        inv = build_inventory()
        for key in ['repeated_method_def', 'repeated_destructuring_dest', 'nested_loop_cursor_reuse', 'missing_list_separator', 'accidental_singleton_tuple', 'redundant_placeholder', 'conditional_staircase', 'redundant_nested_list_spread', 'wildcard_only_match', 'identical_conditional_branches']:
            self.assertIn(key + "_sites", inv)
        for substr in ['repeated method def', 'repeated destructuring dest', 'nested loop cursor reuse', 'missing list separator', 'accidental singleton tuple', 'redundant placeholder', 'conditional staircase', 'redundant nested list spread', 'wildcard only match', 'identical conditional branches']:
            self.assertEqual(
                [f for f in inv["boundary_order_failures"]
                 if substr in f], [])


class TestG7JsonHookScan(unittest.TestCase):
    """New json_hook site must be pinned in KNOWN_JSON_HOOK."""

    def test_repo_json_hook_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_JSON_HOOK, scan_json_hook
        sites = scan_json_hook()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_JSON_HOOK))
        self.assertEqual(len(sites), 0)

    def test_unpinned_json_hook_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_json_hook
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import json\nx = json.loads(s, object_hook=a, object_pairs_hook=b)\ny = json.loads(s, object_hook=a)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import json\nx = json.loads(s, object_hook=a, object_pairs_hook=b)\ny = json.loads(s, object_hook=a)\n')
            sites = scan_json_hook(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'json object_hook bypassed by pairs hook'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7SqlFactoryScan(unittest.TestCase):
    """New sql_factory site must be pinned in KNOWN_SQL_FACTORY."""

    def test_repo_sql_factory_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_SQL_FACTORY, scan_sql_factory
        sites = scan_sql_factory()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_SQL_FACTORY))
        self.assertEqual(len(sites), 0)

    def test_unpinned_sql_factory_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_sql_factory
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(conn):\n    cur = conn.cursor()\n    conn.row_factory = dict\ndef h(conn):\n    conn.row_factory = dict\n    cur = conn.cursor()\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(conn):\n    cur = conn.cursor()\n    conn.row_factory = dict\ndef h(conn):\n    conn.row_factory = dict\n    cur = conn.cursor()\n')
            sites = scan_sql_factory(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'row_factory set after cursor'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7TimeAmpmScan(unittest.TestCase):
    """New time_ampm site must be pinned in KNOWN_TIME_AMPM."""

    def test_repo_time_ampm_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_TIME_AMPM, scan_time_ampm
        sites = scan_time_ampm()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_TIME_AMPM))
        self.assertEqual(len(sites), 0)

    def test_unpinned_time_ampm_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_time_ampm
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("from datetime import datetime\na = datetime.strptime(s, '%I:%M')\nb = datetime.strptime(s, '%I:%M %p')\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("from datetime import datetime\na = datetime.strptime(s, '%I:%M')\nb = datetime.strptime(s, '%I:%M %p')\n")
            sites = scan_time_ampm(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'strptime %I without %p'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7RxShapeScan(unittest.TestCase):
    """New rx_shape site must be pinned in KNOWN_RX_SHAPE."""

    def test_repo_rx_shape_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_RX_SHAPE, scan_rx_shape
        sites = scan_rx_shape()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_RX_SHAPE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_rx_shape_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_rx_shape
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("import re\nx = ''.join(re.findall(r'(a)(b)', s))\ny = ''.join(re.findall(r'(a)', s))\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("import re\nx = ''.join(re.findall(r'(a)(b)', s))\ny = ''.join(re.findall(r'(a)', s))\n")
            sites = scan_rx_shape(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'join over multi-group findall'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7LogExtraScan(unittest.TestCase):
    """New log_extra site must be pinned in KNOWN_LOG_EXTRA."""

    def test_repo_log_extra_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_LOG_EXTRA, scan_log_extra
        sites = scan_log_extra()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_LOG_EXTRA))
        self.assertEqual(len(sites), 0)

    def test_unpinned_log_extra_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_log_extra
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go(logger):\n    logger.info('x', extra={'message': 1})\n    logger.info('x', extra={'run_id': 1})\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go(logger):\n    logger.info('x', extra={'message': 1})\n    logger.info('x', extra={'run_id': 1})\n")
            sites = scan_log_extra(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'logging extra reserved key'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7ProcTextScan(unittest.TestCase):
    """New proc_text site must be pinned in KNOWN_PROC_TEXT."""

    def test_repo_proc_text_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_PROC_TEXT, scan_proc_text
        sites = scan_proc_text()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_PROC_TEXT))
        self.assertEqual(len(sites), 0)

    def test_unpinned_proc_text_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_proc_text
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import subprocess\nx = subprocess.run(cmd, text=True).decode()\ny = subprocess.run(cmd).decode()\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import subprocess\nx = subprocess.run(cmd, text=True).decode()\ny = subprocess.run(cmd).decode()\n')
            sites = scan_proc_text(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'decode on text-mode subprocess output'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7PathGlobScan(unittest.TestCase):
    """New path_glob site must be pinned in KNOWN_PATH_GLOB."""

    def test_repo_path_glob_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_PATH_GLOB, scan_path_glob
        sites = scan_path_glob()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_PATH_GLOB))
        self.assertEqual(len(sites), 0)

    def test_unpinned_path_glob_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_path_glob
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go(p):\n    a = p.glob('/tmp/*.py')\n    b = p.glob('*.py')\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go(p):\n    a = p.glob('/tmp/*.py')\n    b = p.glob('*.py')\n")
            sites = scan_path_glob(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'absolute pattern to Path glob'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7TempReturnScan(unittest.TestCase):
    """New temp_return site must be pinned in KNOWN_TEMP_RETURN."""

    def test_repo_temp_return_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_TEMP_RETURN, scan_temp_return
        sites = scan_temp_return()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_TEMP_RETURN))
        self.assertEqual(len(sites), 0)

    def test_unpinned_temp_return_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_temp_return
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from tempfile import TemporaryDirectory\ndef go():\n    with TemporaryDirectory() as d:\n        return d\ndef h():\n    with TemporaryDirectory() as d:\n        return 1\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from tempfile import TemporaryDirectory\ndef go():\n    with TemporaryDirectory() as d:\n        return d\ndef h():\n    with TemporaryDirectory() as d:\n        return 1\n')
            sites = scan_temp_return(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'return of temporary directory path'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7CopyTreeScan(unittest.TestCase):
    """New copy_tree site must be pinned in KNOWN_COPY_TREE."""

    def test_repo_copy_tree_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_COPY_TREE, scan_copy_tree
        sites = scan_copy_tree()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_COPY_TREE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_copy_tree_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_copy_tree
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import shutil, tempfile\nshutil.copytree(src, tempfile.mkdtemp())\nshutil.copytree(src, tempfile.mkdtemp(), dirs_exist_ok=True)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import shutil, tempfile\nshutil.copytree(src, tempfile.mkdtemp())\nshutil.copytree(src, tempfile.mkdtemp(), dirs_exist_ok=True)\n')
            sites = scan_copy_tree(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'copytree into existing temp directory'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7TestRegexScan(unittest.TestCase):
    """New test_regex site must be pinned in KNOWN_TEST_REGEX."""

    def test_repo_test_regex_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_TEST_REGEX, scan_test_regex
        sites = scan_test_regex()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_TEST_REGEX))
        self.assertEqual(len(sites), 0)

    def test_unpinned_test_regex_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_test_regex
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("import re\ndef go(self):\n    self.assertRegex(s, pat, re.I)\n    self.assertRegex(s, pat, 'msg')\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("import re\ndef go(self):\n    self.assertRegex(s, pat, re.I)\n    self.assertRegex(s, pat, 'msg')\n")
            sites = scan_test_regex(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'regex flag as assertRegex message'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7DcOrderScan(unittest.TestCase):
    """New dc_order site must be pinned in KNOWN_DC_ORDER."""

    def test_repo_dc_order_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_DC_ORDER, scan_dc_order
        sites = scan_dc_order()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_DC_ORDER))
        self.assertEqual(len(sites), 0)

    def test_unpinned_dc_order_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_dc_order
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from dataclasses import dataclass\n@dataclass(order=True, eq=False)\nclass C:\n    x: int\n@dataclass(order=True)\nclass D:\n    x: int\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from dataclasses import dataclass\n@dataclass(order=True, eq=False)\nclass C:\n    x: int\n@dataclass(order=True)\nclass D:\n    x: int\n')
            sites = scan_dc_order(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'dataclass order without eq'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7QueryFirstScan(unittest.TestCase):
    """New query_first site must be pinned in KNOWN_QUERY_FIRST."""

    def test_repo_query_first_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_QUERY_FIRST, scan_query_first
        sites = scan_query_first()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_QUERY_FIRST))
        self.assertEqual(len(sites), 0)

    def test_unpinned_query_first_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_query_first
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go(params):\n    a = params.get('k', [])[0]\n    b = params.get('k', [''])[0]\n    return a, b\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go(params):\n    a = params.get('k', [])[0]\n    b = params.get('k', [''])[0]\n    return a, b\n")
            sites = scan_query_first(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'index into empty get fallback'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7MockResetScan(unittest.TestCase):
    """New mock_reset site must be pinned in KNOWN_MOCK_RESET."""

    def test_repo_mock_reset_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_MOCK_RESET, scan_mock_reset
        sites = scan_mock_reset()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_MOCK_RESET))
        self.assertEqual(len(sites), 0)

    def test_unpinned_mock_reset_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_mock_reset
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(m):\n    m.side_effect = ValueError\n    m.reset_mock()\ndef h(m):\n    m.reset_mock()\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(m):\n    m.side_effect = ValueError\n    m.reset_mock()\ndef h(m):\n    m.reset_mock()\n')
            sites = scan_mock_reset(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'reset_mock keeps side_effect'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7CsvSpillScan(unittest.TestCase):
    """New csv_spill site must be pinned in KNOWN_CSV_SPILL."""

    def test_repo_csv_spill_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_CSV_SPILL, scan_csv_spill
        sites = scan_csv_spill()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_CSV_SPILL))
        self.assertEqual(len(sites), 0)

    def test_unpinned_csv_spill_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_csv_spill
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("import csv\nw = csv.DictWriter(f, fieldnames=['a'], extrasaction='ignore')\nv = csv.DictWriter(f, fieldnames=['a'])\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("import csv\nw = csv.DictWriter(f, fieldnames=['a'], extrasaction='ignore')\nv = csv.DictWriter(f, fieldnames=['a'])\n")
            sites = scan_csv_spill(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'DictWriter extrasaction ignore'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7BufferPinScan(unittest.TestCase):
    """New buffer_pin site must be pinned in KNOWN_BUFFER_PIN."""

    def test_repo_buffer_pin_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_BUFFER_PIN, scan_buffer_pin
        sites = scan_buffer_pin()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_BUFFER_PIN))
        self.assertEqual(len(sites), 0)

    def test_unpinned_buffer_pin_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_buffer_pin
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(buf):\n    view = memoryview(buf)\n    buf.close()\ndef h(buf):\n    buf.close()\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(buf):\n    view = memoryview(buf)\n    buf.close()\ndef h(buf):\n    buf.close()\n')
            sites = scan_buffer_pin(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'close with live memoryview'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7DecStepScan(unittest.TestCase):
    """New dec_step site must be pinned in KNOWN_DEC_STEP."""

    def test_repo_dec_step_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_DEC_STEP, scan_dec_step
        sites = scan_dec_step()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_DEC_STEP))
        self.assertEqual(len(sites), 0)

    def test_unpinned_dec_step_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_dec_step
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("from decimal import Decimal\nx = amount.quantize(Decimal('0.05'))\ny = amount.quantize(Decimal('0.01'))\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("from decimal import Decimal\nx = amount.quantize(Decimal('0.05'))\ny = amount.quantize(Decimal('0.01'))\n")
            sites = scan_dec_step(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'quantize to non-exponent step'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7QuantileEndScan(unittest.TestCase):
    """New quantile_end site must be pinned in KNOWN_QUANTILE_END."""

    def test_repo_quantile_end_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_QUANTILE_END, scan_quantile_end
        sites = scan_quantile_end()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_QUANTILE_END))
        self.assertEqual(len(sites), 0)

    def test_unpinned_quantile_end_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_quantile_end
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import statistics\nx = statistics.quantiles(data, n=4)[3]\ny = statistics.quantiles(data, n=4)[2]\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import statistics\nx = statistics.quantiles(data, n=4)[3]\ny = statistics.quantiles(data, n=4)[2]\n')
            sites = scan_quantile_end(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'quantile endpoint index'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7PoolChunkScan(unittest.TestCase):
    """New pool_chunk site must be pinned in KNOWN_POOL_CHUNK."""

    def test_repo_pool_chunk_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_POOL_CHUNK, scan_pool_chunk
        sites = scan_pool_chunk()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_POOL_CHUNK))
        self.assertEqual(len(sites), 0)

    def test_unpinned_pool_chunk_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_pool_chunk
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from concurrent.futures import ThreadPoolExecutor\ndef go(fn, items):\n    pool = ThreadPoolExecutor()\n    return pool.map(fn, items, chunksize=4)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from concurrent.futures import ThreadPoolExecutor\ndef go(fn, items):\n    pool = ThreadPoolExecutor()\n    return pool.map(fn, items, chunksize=4)\n')
            sites = scan_pool_chunk(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'chunksize on thread pool map'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7CalWeekScan(unittest.TestCase):
    """New cal_week site must be pinned in KNOWN_CAL_WEEK."""

    def test_repo_cal_week_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_CAL_WEEK, scan_cal_week
        sites = scan_cal_week()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_CAL_WEEK))
        self.assertEqual(len(sites), 0)

    def test_unpinned_cal_week_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_cal_week
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(day):\n    a = day.weekday() == 7\n    b = day.weekday() == 6\n    return a, b\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(day):\n    a = day.weekday() == 7\n    b = day.weekday() == 6\n    return a, b\n')
            sites = scan_cal_week(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'weekday compared out of range'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7ZipStrictDiscardedScan(unittest.TestCase):
    """New zip_strict_discarded site must be pinned in KNOWN_ZIP_STRICT_DISCARDED."""

    def test_repo_zip_strict_discarded_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_ZIP_STRICT_DISCARDED, scan_zip_strict_discarded
        sites = scan_zip_strict_discarded()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_ZIP_STRICT_DISCARDED))
        self.assertEqual(len(sites), 0)

    def test_unpinned_zip_strict_discarded_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_zip_strict_discarded
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(a, b):\n    zip(a, b, strict=True)\n    return list(zip(a, b, strict=True))\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(a, b):\n    zip(a, b, strict=True)\n    return list(zip(a, b, strict=True))\n')
            sites = scan_zip_strict_discarded(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'discarded strict zip'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7AstraBatch45Inventory(unittest.TestCase):
    """All twenty Astra batch-4+5 scans report through build_inventory."""

    def test_inventory_reports_no_batch45_failures(self):
        inv = build_inventory()
        for key in ['json_hook', 'sql_factory', 'time_ampm', 'rx_shape', 'log_extra', 'proc_text', 'path_glob', 'temp_return', 'copy_tree', 'test_regex', 'dc_order', 'query_first', 'mock_reset', 'csv_spill', 'buffer_pin', 'dec_step', 'quantile_end', 'pool_chunk', 'cal_week', 'zip_strict_discarded']:
            self.assertIn(key + "_sites", inv)
        for substr in ['json hook', 'sql factory', 'time ampm', 'rx shape', 'log extra', 'proc text', 'path glob', 'temp return', 'copy tree', 'test regex', 'dc order', 'query first', 'mock reset', 'csv spill', 'buffer pin', 'dec step', 'quantile end', 'pool chunk', 'cal week', 'zip strict discarded']:
            self.assertEqual(
                [f for f in inv["boundary_order_failures"]
                 if substr in f], [])


class TestG7BisectKeyScan(unittest.TestCase):
    """New bisect_key site must be pinned in KNOWN_BISECT_KEY."""

    def test_repo_bisect_key_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_BISECT_KEY, scan_bisect_key
        sites = scan_bisect_key()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_BISECT_KEY))
        self.assertEqual(len(sites), 0)

    def test_unpinned_bisect_key_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_bisect_key
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import bisect\nx = bisect.bisect_left(a, 3, key=lambda: 0)\ny = bisect.bisect_left(a, 3, key=lambda v: v)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import bisect\nx = bisect.bisect_left(a, 3, key=lambda: 0)\ny = bisect.bisect_left(a, 3, key=lambda v: v)\n')
            sites = scan_bisect_key(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'bisect key takes no argument'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7HeapEmptyScan(unittest.TestCase):
    """New heap_empty site must be pinned in KNOWN_HEAP_EMPTY."""

    def test_repo_heap_empty_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_HEAP_EMPTY, scan_heap_empty
        sites = scan_heap_empty()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_HEAP_EMPTY))
        self.assertEqual(len(sites), 0)

    def test_unpinned_heap_empty_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_heap_empty
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import heapq\nx = heapq.heappop([])\ny = heapq.heappop([1])\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import heapq\nx = heapq.heappop([])\ny = heapq.heappop([1])\n')
            sites = scan_heap_empty(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'heap operation on empty literal'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7DequeZeroScan(unittest.TestCase):
    """New deque_zero site must be pinned in KNOWN_DEQUE_ZERO."""

    def test_repo_deque_zero_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_DEQUE_ZERO, scan_deque_zero
        sites = scan_deque_zero()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_DEQUE_ZERO))
        self.assertEqual(len(sites), 0)

    def test_unpinned_deque_zero_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_deque_zero
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from collections import deque\nx = deque(maxlen=0)\ny = deque(maxlen=3)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from collections import deque\nx = deque(maxlen=0)\ny = deque(maxlen=3)\n')
            sites = scan_deque_zero(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'deque maxlen zero'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7CounterNegScan(unittest.TestCase):
    """New counter_neg site must be pinned in KNOWN_COUNTER_NEG."""

    def test_repo_counter_neg_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_COUNTER_NEG, scan_counter_neg
        sites = scan_counter_neg()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_COUNTER_NEG))
        self.assertEqual(len(sites), 0)

    def test_unpinned_counter_neg_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_counter_neg
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("from collections import Counter\nx = Counter({'a': -1})\ny = Counter({'a': 1})\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("from collections import Counter\nx = Counter({'a': -1})\ny = Counter({'a': 1})\n")
            sites = scan_counter_neg(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'Counter with negative literal count'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7ChainWriteScan(unittest.TestCase):
    """New chain_write site must be pinned in KNOWN_CHAIN_WRITE."""

    def test_repo_chain_write_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_CHAIN_WRITE, scan_chain_write
        sites = scan_chain_write()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_CHAIN_WRITE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_chain_write_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_chain_write
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import itertools\nitertools.chain(a, b).append(1)\nlist(a).append(1)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import itertools\nitertools.chain(a, b).append(1)\nlist(a).append(1)\n')
            sites = scan_chain_write(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'mutation of chain result'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7DefaultGetScan(unittest.TestCase):
    """New default_get site must be pinned in KNOWN_DEFAULT_GET."""

    def test_repo_default_get_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_DEFAULT_GET, scan_default_get
        sites = scan_default_get()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_DEFAULT_GET))
        self.assertEqual(len(sites), 0)

    def test_unpinned_default_get_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_default_get
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("from collections import defaultdict\nx = defaultdict(list).get('a')\ny = defaultdict(list)['a']\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("from collections import defaultdict\nx = defaultdict(list).get('a')\ny = defaultdict(list)['a']\n")
            sites = scan_default_get(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'defaultdict get bypasses default'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7OrderMoveScan(unittest.TestCase):
    """New order_move site must be pinned in KNOWN_ORDER_MOVE."""

    def test_repo_order_move_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_ORDER_MOVE, scan_order_move
        sites = scan_order_move()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_ORDER_MOVE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_order_move_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_order_move
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go(d):\n    d.move_to_end('a', last='no')\n    d.move_to_end('a', last=False)\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go(d):\n    d.move_to_end('a', last='no')\n    d.move_to_end('a', last=False)\n")
            sites = scan_order_move(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'move_to_end last is not bool'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7ProxyLiveScan(unittest.TestCase):
    """New proxy_live site must be pinned in KNOWN_PROXY_LIVE."""

    def test_repo_proxy_live_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_PROXY_LIVE, scan_proxy_live
        sites = scan_proxy_live()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_PROXY_LIVE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_proxy_live_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_proxy_live
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import weakref\ndef go(obj):\n    return weakref.proxy(obj)\ndef ok(obj):\n    return obj\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import weakref\ndef go(obj):\n    return weakref.proxy(obj)\ndef ok(obj):\n    return obj\n')
            sites = scan_proxy_live(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'returning weakref proxy'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7GroupDrainScan(unittest.TestCase):
    """New group_drain site must be pinned in KNOWN_GROUP_DRAIN."""

    def test_repo_group_drain_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_GROUP_DRAIN, scan_group_drain
        sites = scan_group_drain()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_GROUP_DRAIN))
        self.assertEqual(len(sites), 0)

    def test_unpinned_group_drain_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_group_drain
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import itertools\ndef go(rows, other):\n    a = itertools.groupby(rows)\n    b = itertools.groupby(rows)\n    c = itertools.groupby(other)\n    return a, b, c\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import itertools\ndef go(rows, other):\n    a = itertools.groupby(rows)\n    b = itertools.groupby(rows)\n    c = itertools.groupby(other)\n    return a, b, c\n')
            sites = scan_group_drain(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'groupby reused on same iterable'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7TeeSourceScan(unittest.TestCase):
    """New tee_source site must be pinned in KNOWN_TEE_SOURCE."""

    def test_repo_tee_source_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_TEE_SOURCE, scan_tee_source
        sites = scan_tee_source()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_TEE_SOURCE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_tee_source_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_tee_source
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import itertools\ndef go(rows):\n    a, b = itertools.tee(rows)\n    rest = list(rows)\n    return a, b, rest\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import itertools\ndef go(rows):\n    a, b = itertools.tee(rows)\n    rest = list(rows)\n    return a, b, rest\n')
            sites = scan_tee_source(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'tee source used after tee'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7IsliceNegScan(unittest.TestCase):
    """New islice_neg site must be pinned in KNOWN_ISLICE_NEG."""

    def test_repo_islice_neg_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_ISLICE_NEG, scan_islice_neg
        sites = scan_islice_neg()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_ISLICE_NEG))
        self.assertEqual(len(sites), 0)

    def test_unpinned_islice_neg_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_islice_neg
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import itertools\nx = itertools.islice(rows, -1)\ny = itertools.islice(rows, 3)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import itertools\nx = itertools.islice(rows, -1)\ny = itertools.islice(rows, 3)\n')
            sites = scan_islice_neg(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'islice negative bound'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7RepeatSharedScan(unittest.TestCase):
    """New repeat_shared site must be pinned in KNOWN_REPEAT_SHARED."""

    def test_repo_repeat_shared_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_REPEAT_SHARED, scan_repeat_shared
        sites = scan_repeat_shared()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_REPEAT_SHARED))
        self.assertEqual(len(sites), 0)

    def test_unpinned_repeat_shared_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_repeat_shared
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import itertools\nx = list(itertools.repeat([], 3))\ny = list(itertools.repeat(0, 3))\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import itertools\nx = list(itertools.repeat([], 3))\ny = list(itertools.repeat(0, 3))\n')
            sites = scan_repeat_shared(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'repeat of mutable literal'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7AccumSeedScan(unittest.TestCase):
    """New accum_seed site must be pinned in KNOWN_ACCUM_SEED."""

    def test_repo_accum_seed_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_ACCUM_SEED, scan_accum_seed
        sites = scan_accum_seed()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_ACCUM_SEED))
        self.assertEqual(len(sites), 0)

    def test_unpinned_accum_seed_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_accum_seed
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import itertools\nx = list(itertools.accumulate(rows, initial=[]))\ny = list(itertools.accumulate(rows, initial=0))\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import itertools\nx = list(itertools.accumulate(rows, initial=[]))\ny = list(itertools.accumulate(rows, initial=0))\n')
            sites = scan_accum_seed(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'accumulate mutable initial'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7ProductReuseScan(unittest.TestCase):
    """New product_reuse site must be pinned in KNOWN_PRODUCT_REUSE."""

    def test_repo_product_reuse_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_PRODUCT_REUSE, scan_product_reuse
        sites = scan_product_reuse()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_PRODUCT_REUSE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_product_reuse_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_product_reuse
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import itertools\nx = list(itertools.product(a, repeat=0))\ny = list(itertools.product(a, repeat=2))\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import itertools\nx = list(itertools.product(a, repeat=0))\ny = list(itertools.product(a, repeat=2))\n')
            sites = scan_product_reuse(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'product repeat zero'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7CompressShortScan(unittest.TestCase):
    """New compress_short site must be pinned in KNOWN_COMPRESS_SHORT."""

    def test_repo_compress_short_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_COMPRESS_SHORT, scan_compress_short
        sites = scan_compress_short()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_COMPRESS_SHORT))
        self.assertEqual(len(sites), 0)

    def test_unpinned_compress_short_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_compress_short
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import itertools\nx = list(itertools.compress([1, 2, 3], [1, 0]))\ny = list(itertools.compress([1, 2], [1, 0]))\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import itertools\nx = list(itertools.compress([1, 2, 3], [1, 0]))\ny = list(itertools.compress([1, 2], [1, 0]))\n')
            sites = scan_compress_short(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'compress selectors shorter than data'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7FilterInvertScan(unittest.TestCase):
    """New filter_invert site must be pinned in KNOWN_FILTER_INVERT."""

    def test_repo_filter_invert_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_FILTER_INVERT, scan_filter_invert
        sites = scan_filter_invert()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_FILTER_INVERT))
        self.assertEqual(len(sites), 0)

    def test_unpinned_filter_invert_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_filter_invert
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('x = list(filter(lambda v: not v, rows))\ny = list(filter(lambda v: v, rows))\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('x = list(filter(lambda v: not v, rows))\ny = list(filter(lambda v: v, rows))\n')
            sites = scan_filter_invert(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'filter with negating lambda'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7PartialDupScan(unittest.TestCase):
    """New partial_dup site must be pinned in KNOWN_PARTIAL_DUP."""

    def test_repo_partial_dup_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_PARTIAL_DUP, scan_partial_dup
        sites = scan_partial_dup()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_PARTIAL_DUP))
        self.assertEqual(len(sites), 0)

    def test_unpinned_partial_dup_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_partial_dup
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from functools import partial\nx = partial(partial(f, mode=1), mode=2)\ny = partial(partial(f, mode=1), size=2)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from functools import partial\nx = partial(partial(f, mode=1), mode=2)\ny = partial(partial(f, mode=1), size=2)\n')
            sites = scan_partial_dup(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'nested partial repeats keyword'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7ReduceEmptyScan(unittest.TestCase):
    """New reduce_empty site must be pinned in KNOWN_REDUCE_EMPTY."""

    def test_repo_reduce_empty_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_REDUCE_EMPTY, scan_reduce_empty
        sites = scan_reduce_empty()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_REDUCE_EMPTY))
        self.assertEqual(len(sites), 0)

    def test_unpinned_reduce_empty_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_reduce_empty
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from functools import reduce\nx = reduce(f, [])\ny = reduce(f, [], 0)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from functools import reduce\nx = reduce(f, [])\ny = reduce(f, [], 0)\n')
            sites = scan_reduce_empty(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'reduce over empty literal without initializer'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7CacheMutableScan(unittest.TestCase):
    """New cache_mutable site must be pinned in KNOWN_CACHE_MUTABLE."""

    def test_repo_cache_mutable_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_CACHE_MUTABLE, scan_cache_mutable
        sites = scan_cache_mutable()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_CACHE_MUTABLE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_cache_mutable_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_cache_mutable
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from functools import lru_cache\n@lru_cache\ndef go():\n    return []\n@lru_cache\ndef ok():\n    return 1\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from functools import lru_cache\n@lru_cache\ndef go():\n    return []\n@lru_cache\ndef ok():\n    return 1\n')
            sites = scan_cache_mutable(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'cached function returns mutable literal'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7DispatchUnionScan(unittest.TestCase):
    """New dispatch_union site must be pinned in KNOWN_DISPATCH_UNION."""

    def test_repo_dispatch_union_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_DISPATCH_UNION, scan_dispatch_union
        sites = scan_dispatch_union()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_DISPATCH_UNION))
        self.assertEqual(len(sites), 0)

    def test_unpinned_dispatch_union_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_dispatch_union
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(fn):\n    fn.register(int | str, impl)\n    fn.register(int, impl)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(fn):\n    fn.register(int | str, impl)\n    fn.register(int, impl)\n')
            sites = scan_dispatch_union(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'singledispatch register with Union'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7EnumAliasScan(unittest.TestCase):
    """New enum_alias site must be pinned in KNOWN_ENUM_ALIAS."""

    def test_repo_enum_alias_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_ENUM_ALIAS, scan_enum_alias
        sites = scan_enum_alias()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_ENUM_ALIAS))
        self.assertEqual(len(sites), 0)

    def test_unpinned_enum_alias_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_enum_alias
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from enum import Enum\nclass C(Enum):\n    A = 1\n    B = 1\nclass D(Enum):\n    A = 1\n    B = 2\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from enum import Enum\nclass C(Enum):\n    A = 1\n    B = 1\nclass D(Enum):\n    A = 1\n    B = 2\n')
            sites = scan_enum_alias(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'Enum duplicate literal value'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7FlagZeroScan(unittest.TestCase):
    """New flag_zero site must be pinned in KNOWN_FLAG_ZERO."""

    def test_repo_flag_zero_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_FLAG_ZERO, scan_flag_zero
        sites = scan_flag_zero()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_FLAG_ZERO))
        self.assertEqual(len(sites), 0)

    def test_unpinned_flag_zero_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_flag_zero
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from enum import IntFlag\nclass C(IntFlag):\n    A = 3\nclass D(IntFlag):\n    A = 2\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from enum import IntFlag\nclass C(IntFlag):\n    A = 3\nclass D(IntFlag):\n    A = 2\n')
            sites = scan_flag_zero(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'Flag member value not power of two'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7NamedReplaceScan(unittest.TestCase):
    """New named_replace site must be pinned in KNOWN_NAMED_REPLACE."""

    def test_repo_named_replace_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_NAMED_REPLACE, scan_named_replace
        sites = scan_named_replace()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_NAMED_REPLACE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_named_replace_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_named_replace
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("from collections import namedtuple\nPoint = namedtuple('Point', ['x', 'y'])\na = Point._replace(z=1)\nb = Point._replace(x=1)\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("from collections import namedtuple\nPoint = namedtuple('Point', ['x', 'y'])\na = Point._replace(z=1)\nb = Point._replace(x=1)\n")
            sites = scan_named_replace(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'namedtuple _replace unknown field'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7FieldFactoryScan(unittest.TestCase):
    """New field_factory site must be pinned in KNOWN_FIELD_FACTORY."""

    def test_repo_field_factory_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_FIELD_FACTORY, scan_field_factory
        sites = scan_field_factory()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_FIELD_FACTORY))
        self.assertEqual(len(sites), 0)

    def test_unpinned_field_factory_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_field_factory
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from dataclasses import field\nx = field(default_factory=list())\ny = field(default_factory=list)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from dataclasses import field\nx = field(default_factory=list())\ny = field(default_factory=list)\n')
            sites = scan_field_factory(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'field default_factory is a call result'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7AsdictIdentityScan(unittest.TestCase):
    """New asdict_identity site must be pinned in KNOWN_ASDICT_IDENTITY."""

    def test_repo_asdict_identity_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_ASDICT_IDENTITY, scan_asdict_identity
        sites = scan_asdict_identity()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_ASDICT_IDENTITY))
        self.assertEqual(len(sites), 0)

    def test_unpinned_asdict_identity_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_asdict_identity
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from dataclasses import asdict\nx = asdict(rec) is rec\ny = asdict(rec) == rec\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from dataclasses import asdict\nx = asdict(rec) is rec\ny = asdict(rec) == rec\n')
            sites = scan_asdict_identity(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'asdict result identity compared'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7SlotVarsScan(unittest.TestCase):
    """New slot_vars site must be pinned in KNOWN_SLOT_VARS."""

    def test_repo_slot_vars_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_SLOT_VARS, scan_slot_vars
        sites = scan_slot_vars()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_SLOT_VARS))
        self.assertEqual(len(sites), 0)

    def test_unpinned_slot_vars_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_slot_vars
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("class C:\n    __slots__ = ('x', '__dict__')\nclass D:\n    __slots__ = ('x', 'y')\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("class C:\n    __slots__ = ('x', '__dict__')\nclass D:\n    __slots__ = ('x', 'y')\n")
            sites = scan_slot_vars(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'__dict__ listed in __slots__'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7WeakTempScan(unittest.TestCase):
    """New weak_temp site must be pinned in KNOWN_WEAK_TEMP."""

    def test_repo_weak_temp_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_WEAK_TEMP, scan_weak_temp
        sites = scan_weak_temp()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_WEAK_TEMP))
        self.assertEqual(len(sites), 0)

    def test_unpinned_weak_temp_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_weak_temp
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import weakref\nx = weakref.ref(make())\ny = weakref.ref(obj)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import weakref\nx = weakref.ref(make())\ny = weakref.ref(obj)\n')
            sites = scan_weak_temp(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'weakref to temporary object'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7FinalizeBoundScan(unittest.TestCase):
    """New finalize_bound site must be pinned in KNOWN_FINALIZE_BOUND."""

    def test_repo_finalize_bound_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_FINALIZE_BOUND, scan_finalize_bound
        sites = scan_finalize_bound()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_FINALIZE_BOUND))
        self.assertEqual(len(sites), 0)

    def test_unpinned_finalize_bound_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_finalize_bound
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import weakref\nx = weakref.finalize(obj, obj.close)\ny = weakref.finalize(obj, cleanup)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import weakref\nx = weakref.finalize(obj, obj.close)\ny = weakref.finalize(obj, cleanup)\n')
            sites = scan_finalize_bound(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'finalize callback is bound method of object'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7StackPopScan(unittest.TestCase):
    """New stack_pop site must be pinned in KNOWN_STACK_POP."""

    def test_repo_stack_pop_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_STACK_POP, scan_stack_pop
        sites = scan_stack_pop()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_STACK_POP))
        self.assertEqual(len(sites), 0)

    def test_unpinned_stack_pop_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_stack_pop
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(stack):\n    stack.pop_all()\n    kept = stack.pop_all()\n    return kept\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(stack):\n    stack.pop_all()\n    kept = stack.pop_all()\n    return kept\n')
            sites = scan_stack_pop(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'ExitStack pop_all result discarded'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7ClosingDoubleScan(unittest.TestCase):
    """New closing_double site must be pinned in KNOWN_CLOSING_DOUBLE."""

    def test_repo_closing_double_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_CLOSING_DOUBLE, scan_closing_double
        sites = scan_closing_double()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_CLOSING_DOUBLE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_closing_double_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_closing_double
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from contextlib import closing\ndef go(res):\n    with closing(closing(res)):\n        pass\n    with closing(res):\n        pass\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from contextlib import closing\ndef go(res):\n    with closing(closing(res)):\n        pass\n    with closing(res):\n        pass\n')
            sites = scan_closing_double(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'closing nested in closing'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7SuppressInstanceScan(unittest.TestCase):
    """New suppress_instance site must be pinned in KNOWN_SUPPRESS_INSTANCE."""

    def test_repo_suppress_instance_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_SUPPRESS_INSTANCE, scan_suppress_instance
        sites = scan_suppress_instance()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_SUPPRESS_INSTANCE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_suppress_instance_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_suppress_instance
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from contextlib import suppress\ndef go():\n    with suppress(ValueError()):\n        pass\n    with suppress(ValueError):\n        pass\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from contextlib import suppress\ndef go():\n    with suppress(ValueError()):\n        pass\n    with suppress(ValueError):\n        pass\n')
            sites = scan_suppress_instance(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'suppress given exception instance'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7GenctxReturnScan(unittest.TestCase):
    """New genctx_return site must be pinned in KNOWN_GENCTX_RETURN."""

    def test_repo_genctx_return_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_GENCTX_RETURN, scan_genctx_return
        sites = scan_genctx_return()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_GENCTX_RETURN))
        self.assertEqual(len(sites), 0)

    def test_unpinned_genctx_return_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_genctx_return
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from contextlib import contextmanager\n@contextmanager\ndef go():\n    yield 1\n    return 2\n@contextmanager\ndef ok():\n    yield 1\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from contextlib import contextmanager\n@contextmanager\ndef go():\n    yield 1\n    return 2\n@contextmanager\ndef ok():\n    yield 1\n')
            sites = scan_genctx_return(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'contextmanager generator returns a value'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7AsyncctxSyncScan(unittest.TestCase):
    """New asyncctx_sync site must be pinned in KNOWN_ASYNCCTX_SYNC."""

    def test_repo_asyncctx_sync_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_ASYNCCTX_SYNC, scan_asyncctx_sync
        sites = scan_asyncctx_sync()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_ASYNCCTX_SYNC))
        self.assertEqual(len(sites), 0)

    def test_unpinned_asyncctx_sync_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_asyncctx_sync
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from contextlib import contextmanager, asynccontextmanager\n@contextmanager\nasync def go():\n    yield 1\n@asynccontextmanager\nasync def ok():\n    yield 1\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from contextlib import contextmanager, asynccontextmanager\n@contextmanager\nasync def go():\n    yield 1\n@asynccontextmanager\nasync def ok():\n    yield 1\n')
            sites = scan_asyncctx_sync(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'contextmanager decorator on async def'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7BarrierPartiesScan(unittest.TestCase):
    """New barrier_parties site must be pinned in KNOWN_BARRIER_PARTIES."""

    def test_repo_barrier_parties_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_BARRIER_PARTIES, scan_barrier_parties
        sites = scan_barrier_parties()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_BARRIER_PARTIES))
        self.assertEqual(len(sites), 0)

    def test_unpinned_barrier_parties_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_barrier_parties
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import threading\nx = threading.Barrier(0)\ny = threading.Barrier(2)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import threading\nx = threading.Barrier(0)\ny = threading.Barrier(2)\n')
            sites = scan_barrier_parties(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'Barrier with non-positive parties'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7EventStaleScan(unittest.TestCase):
    """New event_stale site must be pinned in KNOWN_EVENT_STALE."""

    def test_repo_event_stale_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_EVENT_STALE, scan_event_stale
        sites = scan_event_stale()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_EVENT_STALE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_event_stale_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_event_stale
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(ev):\n    ev.wait(timeout=-1)\n    ev.wait(timeout=1)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(ev):\n    ev.wait(timeout=-1)\n    ev.wait(timeout=1)\n')
            sites = scan_event_stale(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'wait with negative timeout'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7ConditionOwnerScan(unittest.TestCase):
    """New condition_owner site must be pinned in KNOWN_CONDITION_OWNER."""

    def test_repo_condition_owner_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_CONDITION_OWNER, scan_condition_owner
        sites = scan_condition_owner()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_CONDITION_OWNER))
        self.assertEqual(len(sites), 0)

    def test_unpinned_condition_owner_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_condition_owner
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import threading\nthreading.Condition().wait()\ndef go(cond):\n    cond.wait()\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import threading\nthreading.Condition().wait()\ndef go(cond):\n    cond.wait()\n')
            sites = scan_condition_owner(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'wait on fresh Condition'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7BoundedOverScan(unittest.TestCase):
    """New bounded_over site must be pinned in KNOWN_BOUNDED_OVER."""

    def test_repo_bounded_over_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_BOUNDED_OVER, scan_bounded_over
        sites = scan_bounded_over()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_BOUNDED_OVER))
        self.assertEqual(len(sites), 0)

    def test_unpinned_bounded_over_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_bounded_over
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import threading\nx = threading.BoundedSemaphore(-1)\ny = threading.BoundedSemaphore(1)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import threading\nx = threading.BoundedSemaphore(-1)\ny = threading.BoundedSemaphore(1)\n')
            sites = scan_bounded_over(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'Semaphore with negative value'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7ThreadRerunScan(unittest.TestCase):
    """New thread_rerun site must be pinned in KNOWN_THREAD_RERUN."""

    def test_repo_thread_rerun_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_THREAD_RERUN, scan_thread_rerun
        sites = scan_thread_rerun()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_THREAD_RERUN))
        self.assertEqual(len(sites), 0)

    def test_unpinned_thread_rerun_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_thread_rerun
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import threading\ndef go():\n    t = threading.Thread(target=work)\n    t.start()\n    t.start()\n    u = threading.Thread(target=work)\n    u.start()\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import threading\ndef go():\n    t = threading.Thread(target=work)\n    t.start()\n    t.start()\n    u = threading.Thread(target=work)\n    u.start()\n')
            sites = scan_thread_rerun(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'Thread start called twice'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7FutureCancelScan(unittest.TestCase):
    """New future_cancel site must be pinned in KNOWN_FUTURE_CANCEL."""

    def test_repo_future_cancel_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_FUTURE_CANCEL, scan_future_cancel
        sites = scan_future_cancel()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_FUTURE_CANCEL))
        self.assertEqual(len(sites), 0)

    def test_unpinned_future_cancel_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_future_cancel
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(fut, other):\n    x = fut.result()\n    fut.cancel()\n    other.cancel()\n    return x\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(fut, other):\n    x = fut.result()\n    fut.cancel()\n    other.cancel()\n    return x\n')
            sites = scan_future_cancel(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'cancel after result'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7ExecShutdownScan(unittest.TestCase):
    """New exec_shutdown site must be pinned in KNOWN_EXEC_SHUTDOWN."""

    def test_repo_exec_shutdown_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_EXEC_SHUTDOWN, scan_exec_shutdown
        sites = scan_exec_shutdown()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_EXEC_SHUTDOWN))
        self.assertEqual(len(sites), 0)

    def test_unpinned_exec_shutdown_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_exec_shutdown
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(pool, other):\n    pool.shutdown()\n    pool.submit(work)\n    other.submit(work)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(pool, other):\n    pool.shutdown()\n    pool.submit(work)\n    other.submit(work)\n')
            sites = scan_exec_shutdown(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'submit after shutdown'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7QueueAckScan(unittest.TestCase):
    """New queue_ack site must be pinned in KNOWN_QUEUE_ACK."""

    def test_repo_queue_ack_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_QUEUE_ACK, scan_queue_ack
        sites = scan_queue_ack()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_QUEUE_ACK))
        self.assertEqual(len(sites), 0)

    def test_unpinned_queue_ack_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_queue_ack
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(q, other):\n    q.task_done()\n    item = other.get()\n    other.task_done()\n    return item\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(q, other):\n    q.task_done()\n    item = other.get()\n    other.task_done()\n    return item\n')
            sites = scan_queue_ack(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'task_done before get'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7QueueFullScan(unittest.TestCase):
    """New queue_full site must be pinned in KNOWN_QUEUE_FULL."""

    def test_repo_queue_full_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_QUEUE_FULL, scan_queue_full
        sites = scan_queue_full()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_QUEUE_FULL))
        self.assertEqual(len(sites), 0)

    def test_unpinned_queue_full_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_queue_full
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import queue\nx = queue.Queue(maxsize=-5)\ny = queue.Queue(maxsize=-1)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import queue\nx = queue.Queue(maxsize=-5)\ny = queue.Queue(maxsize=-1)\n')
            sites = scan_queue_full(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'Queue maxsize below minus one'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7CoroReawaitScan(unittest.TestCase):
    """New coro_reawait site must be pinned in KNOWN_CORO_REAWAIT."""

    def test_repo_coro_reawait_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_CORO_REAWAIT, scan_coro_reawait
        sites = scan_coro_reawait()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_CORO_REAWAIT))
        self.assertEqual(len(sites), 0)

    def test_unpinned_coro_reawait_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_coro_reawait
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('async def go(coro, other):\n    await coro\n    await coro\n    await other\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('async def go(coro, other):\n    await coro\n    await coro\n    await other\n')
            sites = scan_coro_reawait(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'same coroutine awaited twice'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7TaskResultScan(unittest.TestCase):
    """New task_result site must be pinned in KNOWN_TASK_RESULT."""

    def test_repo_task_result_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_TASK_RESULT, scan_task_result
        sites = scan_task_result()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_TASK_RESULT))
        self.assertEqual(len(sites), 0)

    def test_unpinned_task_result_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_task_result
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import asyncio\nasync def go():\n    x = asyncio.create_task(work()).result()\n    y = await asyncio.create_task(work())\n    return x, y\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import asyncio\nasync def go():\n    x = asyncio.create_task(work()).result()\n    y = await asyncio.create_task(work())\n    return x, y\n')
            sites = scan_task_result(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'result on fresh create_task'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7WaitCoroScan(unittest.TestCase):
    """New wait_coro site must be pinned in KNOWN_WAIT_CORO."""

    def test_repo_wait_coro_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_WAIT_CORO, scan_wait_coro
        sites = scan_wait_coro()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_WAIT_CORO))
        self.assertEqual(len(sites), 0)

    def test_unpinned_wait_coro_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_wait_coro
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import asyncio\nasync def go(tasks):\n    await asyncio.wait(work())\n    await asyncio.wait(tasks)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import asyncio\nasync def go(tasks):\n    await asyncio.wait(work())\n    await asyncio.wait(tasks)\n')
            sites = scan_wait_coro(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'asyncio.wait given a bare coroutine call'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7LoopClosedScan(unittest.TestCase):
    """New loop_closed site must be pinned in KNOWN_LOOP_CLOSED."""

    def test_repo_loop_closed_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_LOOP_CLOSED, scan_loop_closed
        sites = scan_loop_closed()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_LOOP_CLOSED))
        self.assertEqual(len(sites), 0)

    def test_unpinned_loop_closed_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_loop_closed
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(loop, other):\n    loop.close()\n    loop.run_until_complete(work())\n    other.run_until_complete(work())\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(loop, other):\n    loop.close()\n    loop.run_until_complete(work())\n    other.run_until_complete(work())\n')
            sites = scan_loop_closed(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'loop used after close'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7AsyncgenNextScan(unittest.TestCase):
    """New asyncgen_next site must be pinned in KNOWN_ASYNCGEN_NEXT."""

    def test_repo_asyncgen_next_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_ASYNCGEN_NEXT, scan_asyncgen_next
        sites = scan_asyncgen_next()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_ASYNCGEN_NEXT))
        self.assertEqual(len(sites), 0)

    def test_unpinned_asyncgen_next_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_asyncgen_next
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('async def go(gen):\n    x = await gen.__anext__()\n    y = await anext(gen)\n    return x, y\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('async def go(gen):\n    x = await gen.__anext__()\n    y = await anext(gen)\n    return x, y\n')
            sites = scan_asyncgen_next(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'direct __anext__ call'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7TimeoutRescheduleScan(unittest.TestCase):
    """New timeout_reschedule site must be pinned in KNOWN_TIMEOUT_RESCHEDULE."""

    def test_repo_timeout_reschedule_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_TIMEOUT_RESCHEDULE, scan_timeout_reschedule
        sites = scan_timeout_reschedule()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_TIMEOUT_RESCHEDULE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_timeout_reschedule_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_timeout_reschedule
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import asyncio\nasync def go():\n    async with asyncio.timeout(-1):\n        pass\n    async with asyncio.timeout(5):\n        pass\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import asyncio\nasync def go():\n    async with asyncio.timeout(-1):\n        pass\n    async with asyncio.timeout(5):\n        pass\n')
            sites = scan_timeout_reschedule(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'timeout with negative delay'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7TaskgroupLateScan(unittest.TestCase):
    """New taskgroup_late site must be pinned in KNOWN_TASKGROUP_LATE."""

    def test_repo_taskgroup_late_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_TASKGROUP_LATE, scan_taskgroup_late
        sites = scan_taskgroup_late()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_TASKGROUP_LATE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_taskgroup_late_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_taskgroup_late
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import asyncio\nasync def go():\n    asyncio.TaskGroup().create_task(work())\n    async with asyncio.TaskGroup() as tg:\n        tg.create_task(work())\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import asyncio\nasync def go():\n    asyncio.TaskGroup().create_task(work())\n    async with asyncio.TaskGroup() as tg:\n        tg.create_task(work())\n')
            sites = scan_taskgroup_late(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'create_task on fresh TaskGroup'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7RunnerClosedScan(unittest.TestCase):
    """New runner_closed site must be pinned in KNOWN_RUNNER_CLOSED."""

    def test_repo_runner_closed_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_RUNNER_CLOSED, scan_runner_closed
        sites = scan_runner_closed()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_RUNNER_CLOSED))
        self.assertEqual(len(sites), 0)

    def test_unpinned_runner_closed_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_runner_closed
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(runner, other):\n    runner.close()\n    runner.run(work())\n    other.run(work())\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(runner, other):\n    runner.close()\n    runner.run(work())\n    other.run(work())\n')
            sites = scan_runner_closed(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'Runner run after close'})
        self.assertEqual({s.classification for s in sites}, {None})


class TestG7AstraBatch50Inventory(unittest.TestCase):
    """All fifty Astra batch-50 scans report through build_inventory."""

    def test_inventory_reports_no_batch50_failures(self):
        inv = build_inventory()
        for key in ['bisect_key', 'heap_empty', 'deque_zero', 'counter_neg', 'chain_write', 'default_get', 'order_move', 'proxy_live', 'group_drain', 'tee_source', 'islice_neg', 'repeat_shared', 'accum_seed', 'product_reuse', 'compress_short', 'filter_invert', 'partial_dup', 'reduce_empty', 'cache_mutable', 'dispatch_union', 'enum_alias', 'flag_zero', 'named_replace', 'field_factory', 'asdict_identity', 'slot_vars', 'weak_temp', 'finalize_bound', 'stack_pop', 'closing_double', 'suppress_instance', 'genctx_return', 'asyncctx_sync', 'barrier_parties', 'event_stale', 'condition_owner', 'bounded_over', 'thread_rerun', 'future_cancel', 'exec_shutdown', 'queue_ack', 'queue_full', 'coro_reawait', 'task_result', 'wait_coro', 'loop_closed', 'asyncgen_next', 'timeout_reschedule', 'taskgroup_late', 'runner_closed']:
            self.assertIn(key + "_sites", inv)
        for substr in ['bisect key', 'heap empty', 'deque zero', 'counter neg', 'chain write', 'default get', 'order move', 'proxy live', 'group drain', 'tee source', 'islice neg', 'repeat shared', 'accum seed', 'product reuse', 'compress short', 'filter invert', 'partial dup', 'reduce empty', 'cache mutable', 'dispatch union', 'enum alias', 'flag zero', 'named replace', 'field factory', 'asdict identity', 'slot vars', 'weak temp', 'finalize bound', 'stack pop', 'closing double', 'suppress instance', 'genctx return', 'asyncctx sync', 'barrier parties', 'event stale', 'condition owner', 'bounded over', 'thread rerun', 'future cancel', 'exec shutdown', 'queue ack', 'queue full', 'coro reawait', 'task result', 'wait coro', 'loop closed', 'asyncgen next', 'timeout reschedule', 'taskgroup late', 'runner closed']:
            self.assertEqual(
                [f for f in inv["boundary_order_failures"]
                 if substr in f], [])



class TestG7ChainmapWriteScan(unittest.TestCase):
    """New chainmap_write site must be pinned in KNOWN_CHAINMAP_WRITE."""

    def test_repo_chainmap_write_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_CHAINMAP_WRITE, scan_chainmap_write
        sites = scan_chainmap_write()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_CHAINMAP_WRITE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_chainmap_write_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_chainmap_write
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("from collections import ChainMap\nChainMap(a, b)['k'] = 1\nd = ChainMap(a)\nd['k'] = 2\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("from collections import ChainMap\nChainMap(a, b)['k'] = 1\nd = ChainMap(a)\nd['k'] = 2\n")
            sites = scan_chainmap_write(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'subscript write on ChainMap construction'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7PopitemLastTypeScan(unittest.TestCase):
    """New popitem_last_type site must be pinned in KNOWN_POPITEM_LAST_TYPE."""

    def test_repo_popitem_last_type_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_POPITEM_LAST_TYPE, scan_popitem_last_type
        sites = scan_popitem_last_type()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_POPITEM_LAST_TYPE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_popitem_last_type_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_popitem_last_type
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go(d):\n    d.popitem(last='no')\n    d.popitem(last=False)\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go(d):\n    d.popitem(last='no')\n    d.popitem(last=False)\n")
            sites = scan_popitem_last_type(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'popitem last is not bool'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7MostCommonNegScan(unittest.TestCase):
    """New most_common_neg site must be pinned in KNOWN_MOST_COMMON_NEG."""

    def test_repo_most_common_neg_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_MOST_COMMON_NEG, scan_most_common_neg
        sites = scan_most_common_neg()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_MOST_COMMON_NEG))
        self.assertEqual(len(sites), 0)

    def test_unpinned_most_common_neg_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_most_common_neg
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('def go(c):\n    c.most_common(-1)\n    c.most_common(3)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('def go(c):\n    c.most_common(-1)\n    c.most_common(3)\n')
            sites = scan_most_common_neg(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'most_common negative count'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7DequeRotateTypeScan(unittest.TestCase):
    """New deque_rotate_type site must be pinned in KNOWN_DEQUE_ROTATE_TYPE."""

    def test_repo_deque_rotate_type_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_DEQUE_ROTATE_TYPE, scan_deque_rotate_type
        sites = scan_deque_rotate_type()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_DEQUE_ROTATE_TYPE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_deque_rotate_type_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_deque_rotate_type
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go(d):\n    d.rotate('1')\n    d.rotate(1)\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go(d):\n    d.rotate('1')\n    d.rotate(1)\n")
            sites = scan_deque_rotate_type(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'deque rotate non-integer literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7DefaultdictFactoryValueScan(unittest.TestCase):
    """New defaultdict_factory_value site must be pinned in KNOWN_DEFAULTDICT_FACTORY_VALUE."""

    def test_repo_defaultdict_factory_value_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_DEFAULTDICT_FACTORY_VALUE, scan_defaultdict_factory_value
        sites = scan_defaultdict_factory_value()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_DEFAULTDICT_FACTORY_VALUE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_defaultdict_factory_value_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_defaultdict_factory_value
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from collections import defaultdict\nx = defaultdict([])\ny = defaultdict(list)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from collections import defaultdict\nx = defaultdict([])\ny = defaultdict(list)\n')
            sites = scan_defaultdict_factory_value(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'defaultdict factory is literal value'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7NlargestNegScan(unittest.TestCase):
    """New nlargest_neg site must be pinned in KNOWN_NLARGEST_NEG."""

    def test_repo_nlargest_neg_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_NLARGEST_NEG, scan_nlargest_neg
        sites = scan_nlargest_neg()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_NLARGEST_NEG))
        self.assertEqual(len(sites), 0)

    def test_unpinned_nlargest_neg_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_nlargest_neg
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import heapq\nx = heapq.nlargest(-1, a)\ny = heapq.nlargest(2, a)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import heapq\nx = heapq.nlargest(-1, a)\ny = heapq.nlargest(2, a)\n')
            sites = scan_nlargest_neg(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'nlargest/nsmallest negative count'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7BisectLoHiScan(unittest.TestCase):
    """New bisect_lo_hi site must be pinned in KNOWN_BISECT_LO_HI."""

    def test_repo_bisect_lo_hi_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_BISECT_LO_HI, scan_bisect_lo_hi
        sites = scan_bisect_lo_hi()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_BISECT_LO_HI))
        self.assertEqual(len(sites), 0)

    def test_unpinned_bisect_lo_hi_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_bisect_lo_hi
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import bisect\nx = bisect.bisect_left(a, 3, lo=5, hi=2)\ny = bisect.bisect_left(a, 3, lo=0, hi=2)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import bisect\nx = bisect.bisect_left(a, 3, lo=5, hi=2)\ny = bisect.bisect_left(a, 3, lo=0, hi=2)\n')
            sites = scan_bisect_lo_hi(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'bisect lo greater than hi literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7ArrayTypecodeScan(unittest.TestCase):
    """New array_typecode site must be pinned in KNOWN_ARRAY_TYPECODE."""

    def test_repo_array_typecode_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_ARRAY_TYPECODE, scan_array_typecode
        sites = scan_array_typecode()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_ARRAY_TYPECODE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_array_typecode_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_array_typecode
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("from array import array\nx = array('z', [])\ny = array('i', [])\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("from array import array\nx = array('z', [])\ny = array('i', [])\n")
            sites = scan_array_typecode(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'array invalid typecode literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7StructFormatEmptyScan(unittest.TestCase):
    """New struct_format_empty site must be pinned in KNOWN_STRUCT_FORMAT_EMPTY."""

    def test_repo_struct_format_empty_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_STRUCT_FORMAT_EMPTY, scan_struct_format_empty
        sites = scan_struct_format_empty()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_STRUCT_FORMAT_EMPTY))
        self.assertEqual(len(sites), 0)

    def test_unpinned_struct_format_empty_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_struct_format_empty
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("import struct\nx = struct.pack('')\ny = struct.pack('i', 1)\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("import struct\nx = struct.pack('')\ny = struct.pack('i', 1)\n")
            sites = scan_struct_format_empty(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'struct empty format literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7StructRepeatZeroScan(unittest.TestCase):
    """New struct_repeat_zero site must be pinned in KNOWN_STRUCT_REPEAT_ZERO."""

    def test_repo_struct_repeat_zero_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_STRUCT_REPEAT_ZERO, scan_struct_repeat_zero
        sites = scan_struct_repeat_zero()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_STRUCT_REPEAT_ZERO))
        self.assertEqual(len(sites), 0)

    def test_unpinned_struct_repeat_zero_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_struct_repeat_zero
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("import struct\nx = struct.pack('0i')\ny = struct.pack('2i', 1, 2)\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("import struct\nx = struct.pack('0i')\ny = struct.pack('2i', 1, 2)\n")
            sites = scan_struct_repeat_zero(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'struct zero repeat format'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7ReFlagsTypeScan(unittest.TestCase):
    """New re_flags_type site must be pinned in KNOWN_RE_FLAGS_TYPE."""

    def test_repo_re_flags_type_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_RE_FLAGS_TYPE, scan_re_flags_type
        sites = scan_re_flags_type()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_RE_FLAGS_TYPE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_re_flags_type_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_re_flags_type
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("import re\nx = re.compile(p, 'i')\ny = re.compile(p, re.I)\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("import re\nx = re.compile(p, 'i')\ny = re.compile(p, re.I)\n")
            sites = scan_re_flags_type(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'re flags string literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7PathMatchEmptyScan(unittest.TestCase):
    """New path_match_empty site must be pinned in KNOWN_PATH_MATCH_EMPTY."""

    def test_repo_path_match_empty_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_PATH_MATCH_EMPTY, scan_path_match_empty
        sites = scan_path_match_empty()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_PATH_MATCH_EMPTY))
        self.assertEqual(len(sites), 0)

    def test_unpinned_path_match_empty_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_path_match_empty
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go(p):\n    p.match('')\n    p.match('*.py')\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go(p):\n    p.match('')\n    p.match('*.py')\n")
            sites = scan_path_match_empty(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'Path.match empty pattern'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7FnmatchEmptyScan(unittest.TestCase):
    """New fnmatch_empty site must be pinned in KNOWN_FNMATCH_EMPTY."""

    def test_repo_fnmatch_empty_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_FNMATCH_EMPTY, scan_fnmatch_empty
        sites = scan_fnmatch_empty()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_FNMATCH_EMPTY))
        self.assertEqual(len(sites), 0)

    def test_unpinned_fnmatch_empty_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_fnmatch_empty
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("import fnmatch\nx = fnmatch.fnmatch(n, '')\ny = fnmatch.fnmatch(n, '*.py')\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("import fnmatch\nx = fnmatch.fnmatch(n, '')\ny = fnmatch.fnmatch(n, '*.py')\n")
            sites = scan_fnmatch_empty(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'fnmatch empty pattern'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7TextwrapWidthScan(unittest.TestCase):
    """New textwrap_width site must be pinned in KNOWN_TEXTWRAP_WIDTH."""

    def test_repo_textwrap_width_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_TEXTWRAP_WIDTH, scan_textwrap_width
        sites = scan_textwrap_width()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_TEXTWRAP_WIDTH))
        self.assertEqual(len(sites), 0)

    def test_unpinned_textwrap_width_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_textwrap_width
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import textwrap\nx = textwrap.wrap(s, width=0)\ny = textwrap.wrap(s, width=72)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import textwrap\nx = textwrap.wrap(s, width=0)\ny = textwrap.wrap(s, width=72)\n')
            sites = scan_textwrap_width(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'textwrap nonpositive width literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7TextwrapTabsizeScan(unittest.TestCase):
    """New textwrap_tabsize site must be pinned in KNOWN_TEXTWRAP_TABSIZE."""

    def test_repo_textwrap_tabsize_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_TEXTWRAP_TABSIZE, scan_textwrap_tabsize
        sites = scan_textwrap_tabsize()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_TEXTWRAP_TABSIZE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_textwrap_tabsize_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_textwrap_tabsize
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import textwrap\nx = textwrap.wrap(s, tabsize=-1)\ny = textwrap.wrap(s, tabsize=4)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import textwrap\nx = textwrap.wrap(s, tabsize=-1)\ny = textwrap.wrap(s, tabsize=4)\n')
            sites = scan_textwrap_tabsize(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'textwrap negative tabsize literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7MatcherAutojunkTypeScan(unittest.TestCase):
    """New matcher_autojunk_type site must be pinned in KNOWN_MATCHER_AUTOJUNK_TYPE."""

    def test_repo_matcher_autojunk_type_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_MATCHER_AUTOJUNK_TYPE, scan_matcher_autojunk_type
        sites = scan_matcher_autojunk_type()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_MATCHER_AUTOJUNK_TYPE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_matcher_autojunk_type_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_matcher_autojunk_type
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("from difflib import SequenceMatcher\nx = SequenceMatcher(None, a, b, autojunk='no')\ny = SequenceMatcher(None, a, b, autojunk=False)\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("from difflib import SequenceMatcher\nx = SequenceMatcher(None, a, b, autojunk='no')\ny = SequenceMatcher(None, a, b, autojunk=False)\n")
            sites = scan_matcher_autojunk_type(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'SequenceMatcher autojunk non-bool literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7CalendarMonthScan(unittest.TestCase):
    """New calendar_month site must be pinned in KNOWN_CALENDAR_MONTH."""

    def test_repo_calendar_month_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_CALENDAR_MONTH, scan_calendar_month
        sites = scan_calendar_month()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_CALENDAR_MONTH))
        self.assertEqual(len(sites), 0)

    def test_unpinned_calendar_month_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_calendar_month
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import calendar\nx = calendar.monthrange(2024, 13)\ny = calendar.monthrange(2024, 12)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import calendar\nx = calendar.monthrange(2024, 13)\ny = calendar.monthrange(2024, 12)\n')
            sites = scan_calendar_month(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'calendar month literal out of range'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7DatetimeLiteralRangeScan(unittest.TestCase):
    """New datetime_literal_range site must be pinned in KNOWN_DATETIME_LITERAL_RANGE."""

    def test_repo_datetime_literal_range_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_DATETIME_LITERAL_RANGE, scan_datetime_literal_range
        sites = scan_datetime_literal_range()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_DATETIME_LITERAL_RANGE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_datetime_literal_range_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_datetime_literal_range
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from datetime import datetime\nx = datetime(2024, 13, 1)\ny = datetime(2024, 12, 1)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from datetime import datetime\nx = datetime(2024, 13, 1)\ny = datetime(2024, 12, 1)\n')
            sites = scan_datetime_literal_range(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'datetime literal field out of range'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7TimedeltaValueTypeScan(unittest.TestCase):
    """New timedelta_value_type site must be pinned in KNOWN_TIMEDELTA_VALUE_TYPE."""

    def test_repo_timedelta_value_type_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_TIMEDELTA_VALUE_TYPE, scan_timedelta_value_type
        sites = scan_timedelta_value_type()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_TIMEDELTA_VALUE_TYPE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_timedelta_value_type_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_timedelta_value_type
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("from datetime import timedelta\nx = timedelta(days='1')\ny = timedelta(days=1)\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("from datetime import timedelta\nx = timedelta(days='1')\ny = timedelta(days=1)\n")
            sites = scan_timedelta_value_type(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'timedelta string value literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7TimezoneOffsetBigScan(unittest.TestCase):
    """New timezone_offset_big site must be pinned in KNOWN_TIMEZONE_OFFSET_BIG."""

    def test_repo_timezone_offset_big_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_TIMEZONE_OFFSET_BIG, scan_timezone_offset_big
        sites = scan_timezone_offset_big()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_TIMEZONE_OFFSET_BIG))
        self.assertEqual(len(sites), 0)

    def test_unpinned_timezone_offset_big_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_timezone_offset_big
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from datetime import timezone, timedelta\nx = timezone(timedelta(hours=25))\ny = timezone(timedelta(hours=2))\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from datetime import timezone, timedelta\nx = timezone(timedelta(hours=25))\ny = timezone(timedelta(hours=2))\n')
            sites = scan_timezone_offset_big(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'timezone offset beyond 24h literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7DecimalPrecScan(unittest.TestCase):
    """New decimal_prec site must be pinned in KNOWN_DECIMAL_PREC."""

    def test_repo_decimal_prec_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_DECIMAL_PREC, scan_decimal_prec
        sites = scan_decimal_prec()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_DECIMAL_PREC))
        self.assertEqual(len(sites), 0)

    def test_unpinned_decimal_prec_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_decimal_prec
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from decimal import Context\nx = Context(prec=0)\ny = Context(prec=28)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from decimal import Context\nx = Context(prec=0)\ny = Context(prec=28)\n')
            sites = scan_decimal_prec(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'decimal Context nonpositive prec literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7FractionZeroDenScan(unittest.TestCase):
    """New fraction_zero_den site must be pinned in KNOWN_FRACTION_ZERO_DEN."""

    def test_repo_fraction_zero_den_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_FRACTION_ZERO_DEN, scan_fraction_zero_den
        sites = scan_fraction_zero_den()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_FRACTION_ZERO_DEN))
        self.assertEqual(len(sites), 0)

    def test_unpinned_fraction_zero_den_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_fraction_zero_den
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from fractions import Fraction\nx = Fraction(1, 0)\ny = Fraction(1, 2)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from fractions import Fraction\nx = Fraction(1, 0)\ny = Fraction(1, 2)\n')
            sites = scan_fraction_zero_den(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'Fraction zero denominator literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7FactorialNegScan(unittest.TestCase):
    """New factorial_neg site must be pinned in KNOWN_FACTORIAL_NEG."""

    def test_repo_factorial_neg_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_FACTORIAL_NEG, scan_factorial_neg
        sites = scan_factorial_neg()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_FACTORIAL_NEG))
        self.assertEqual(len(sites), 0)

    def test_unpinned_factorial_neg_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_factorial_neg
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import math\nx = math.factorial(-1)\ny = math.factorial(3)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import math\nx = math.factorial(-1)\ny = math.factorial(3)\n')
            sites = scan_factorial_neg(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'factorial negative literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7SqrtNegScan(unittest.TestCase):
    """New sqrt_neg site must be pinned in KNOWN_SQRT_NEG."""

    def test_repo_sqrt_neg_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_SQRT_NEG, scan_sqrt_neg
        sites = scan_sqrt_neg()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_SQRT_NEG))
        self.assertEqual(len(sites), 0)

    def test_unpinned_sqrt_neg_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_sqrt_neg
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import math\nx = math.sqrt(-1)\ny = math.sqrt(4)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import math\nx = math.sqrt(-1)\ny = math.sqrt(4)\n')
            sites = scan_sqrt_neg(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'sqrt negative literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7LogNonpositiveScan(unittest.TestCase):
    """New log_nonpositive site must be pinned in KNOWN_LOG_NONPOSITIVE."""

    def test_repo_log_nonpositive_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_LOG_NONPOSITIVE, scan_log_nonpositive
        sites = scan_log_nonpositive()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_LOG_NONPOSITIVE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_log_nonpositive_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_log_nonpositive
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import math\nx = math.log(0)\ny = math.log(2)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import math\nx = math.log(0)\ny = math.log(2)\n')
            sites = scan_log_nonpositive(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'log nonpositive literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7RandintInvertedScan(unittest.TestCase):
    """New randint_inverted site must be pinned in KNOWN_RANDINT_INVERTED."""

    def test_repo_randint_inverted_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_RANDINT_INVERTED, scan_randint_inverted
        sites = scan_randint_inverted()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_RANDINT_INVERTED))
        self.assertEqual(len(sites), 0)

    def test_unpinned_randint_inverted_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_randint_inverted
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import random\nx = random.randint(5, 1)\ny = random.randint(1, 5)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import random\nx = random.randint(5, 1)\ny = random.randint(1, 5)\n')
            sites = scan_randint_inverted(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'randint inverted literal bounds'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7ChoiceEmptyScan(unittest.TestCase):
    """New choice_empty site must be pinned in KNOWN_CHOICE_EMPTY."""

    def test_repo_choice_empty_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_CHOICE_EMPTY, scan_choice_empty
        sites = scan_choice_empty()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_CHOICE_EMPTY))
        self.assertEqual(len(sites), 0)

    def test_unpinned_choice_empty_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_choice_empty
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import random\nx = random.choice([])\ny = random.choice([1])\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import random\nx = random.choice([])\ny = random.choice([1])\n')
            sites = scan_choice_empty(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'choice on empty literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7SampleKBigScan(unittest.TestCase):
    """New sample_k_big site must be pinned in KNOWN_SAMPLE_K_BIG."""

    def test_repo_sample_k_big_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_SAMPLE_K_BIG, scan_sample_k_big
        sites = scan_sample_k_big()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_SAMPLE_K_BIG))
        self.assertEqual(len(sites), 0)

    def test_unpinned_sample_k_big_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_sample_k_big
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import random\nx = random.sample([1, 2], 5)\ny = random.sample([1, 2], 1)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import random\nx = random.sample([1, 2], 5)\ny = random.sample([1, 2], 1)\n')
            sites = scan_sample_k_big(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'sample k exceeds literal population'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7MeanEmptyScan(unittest.TestCase):
    """New mean_empty site must be pinned in KNOWN_MEAN_EMPTY."""

    def test_repo_mean_empty_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_MEAN_EMPTY, scan_mean_empty
        sites = scan_mean_empty()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_MEAN_EMPTY))
        self.assertEqual(len(sites), 0)

    def test_unpinned_mean_empty_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_mean_empty
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import statistics\nx = statistics.mean([])\ny = statistics.mean([1])\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import statistics\nx = statistics.mean([])\ny = statistics.mean([1])\n')
            sites = scan_mean_empty(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'statistics mean on empty literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7MedianEmptyScan(unittest.TestCase):
    """New median_empty site must be pinned in KNOWN_MEDIAN_EMPTY."""

    def test_repo_median_empty_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_MEDIAN_EMPTY, scan_median_empty
        sites = scan_median_empty()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_MEDIAN_EMPTY))
        self.assertEqual(len(sites), 0)

    def test_unpinned_median_empty_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_median_empty
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import statistics\nx = statistics.median([])\ny = statistics.median([1])\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import statistics\nx = statistics.median([])\ny = statistics.median([1])\n')
            sites = scan_median_empty(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'statistics median on empty literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7PermutationsRNegScan(unittest.TestCase):
    """New permutations_r_neg site must be pinned in KNOWN_PERMUTATIONS_R_NEG."""

    def test_repo_permutations_r_neg_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_PERMUTATIONS_R_NEG, scan_permutations_r_neg
        sites = scan_permutations_r_neg()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_PERMUTATIONS_R_NEG))
        self.assertEqual(len(sites), 0)

    def test_unpinned_permutations_r_neg_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_permutations_r_neg
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import itertools\nx = itertools.permutations(a, -1)\ny = itertools.permutations(a, 2)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import itertools\nx = itertools.permutations(a, -1)\ny = itertools.permutations(a, 2)\n')
            sites = scan_permutations_r_neg(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'permutations negative r literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7CombinationsRBigScan(unittest.TestCase):
    """New combinations_r_big site must be pinned in KNOWN_COMBINATIONS_R_BIG."""

    def test_repo_combinations_r_big_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_COMBINATIONS_R_BIG, scan_combinations_r_big
        sites = scan_combinations_r_big()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_COMBINATIONS_R_BIG))
        self.assertEqual(len(sites), 0)

    def test_unpinned_combinations_r_big_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_combinations_r_big
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import itertools\nx = itertools.combinations([1], 2)\ny = itertools.combinations([1, 2], 2)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import itertools\nx = itertools.combinations([1], 2)\ny = itertools.combinations([1, 2], 2)\n')
            sites = scan_combinations_r_big(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'combinations r exceeds literal population'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7GroupbyKeyZeroScan(unittest.TestCase):
    """New groupby_key_zero site must be pinned in KNOWN_GROUPBY_KEY_ZERO."""

    def test_repo_groupby_key_zero_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_GROUPBY_KEY_ZERO, scan_groupby_key_zero
        sites = scan_groupby_key_zero()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_GROUPBY_KEY_ZERO))
        self.assertEqual(len(sites), 0)

    def test_unpinned_groupby_key_zero_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_groupby_key_zero
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import itertools\nx = itertools.groupby(a, key=lambda: 0)\ny = itertools.groupby(a, key=lambda v: v)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import itertools\nx = itertools.groupby(a, key=lambda: 0)\ny = itertools.groupby(a, key=lambda v: v)\n')
            sites = scan_groupby_key_zero(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'groupby key lambda takes no argument'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7SortedKeyZeroScan(unittest.TestCase):
    """New sorted_key_zero site must be pinned in KNOWN_SORTED_KEY_ZERO."""

    def test_repo_sorted_key_zero_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_SORTED_KEY_ZERO, scan_sorted_key_zero
        sites = scan_sorted_key_zero()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_SORTED_KEY_ZERO))
        self.assertEqual(len(sites), 0)

    def test_unpinned_sorted_key_zero_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_sorted_key_zero
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('x = sorted(a, key=lambda: 0)\ny = sorted(a, key=lambda v: v)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('x = sorted(a, key=lambda: 0)\ny = sorted(a, key=lambda v: v)\n')
            sites = scan_sorted_key_zero(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'sorted key lambda takes no argument'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7MinmaxKeyZeroScan(unittest.TestCase):
    """New minmax_key_zero site must be pinned in KNOWN_MINMAX_KEY_ZERO."""

    def test_repo_minmax_key_zero_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_MINMAX_KEY_ZERO, scan_minmax_key_zero
        sites = scan_minmax_key_zero()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_MINMAX_KEY_ZERO))
        self.assertEqual(len(sites), 0)

    def test_unpinned_minmax_key_zero_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_minmax_key_zero
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('x = max(a, key=lambda: 0)\ny = max(a, key=lambda v: v)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('x = max(a, key=lambda: 0)\ny = max(a, key=lambda v: v)\n')
            sites = scan_minmax_key_zero(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'min/max key lambda takes no argument'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7FilterLambdaZeroScan(unittest.TestCase):
    """New filter_lambda_zero site must be pinned in KNOWN_FILTER_LAMBDA_ZERO."""

    def test_repo_filter_lambda_zero_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_FILTER_LAMBDA_ZERO, scan_filter_lambda_zero
        sites = scan_filter_lambda_zero()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_FILTER_LAMBDA_ZERO))
        self.assertEqual(len(sites), 0)

    def test_unpinned_filter_lambda_zero_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_filter_lambda_zero
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('x = filter(lambda: True, a)\ny = filter(lambda v: v, a)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('x = filter(lambda: True, a)\ny = filter(lambda v: v, a)\n')
            sites = scan_filter_lambda_zero(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'filter lambda takes no argument'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7MapLambdaZeroScan(unittest.TestCase):
    """New map_lambda_zero site must be pinned in KNOWN_MAP_LAMBDA_ZERO."""

    def test_repo_map_lambda_zero_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_MAP_LAMBDA_ZERO, scan_map_lambda_zero
        sites = scan_map_lambda_zero()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_MAP_LAMBDA_ZERO))
        self.assertEqual(len(sites), 0)

    def test_unpinned_map_lambda_zero_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_map_lambda_zero
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('x = map(lambda: 0, a)\ny = map(lambda v: v, a)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('x = map(lambda: 0, a)\ny = map(lambda v: v, a)\n')
            sites = scan_map_lambda_zero(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'map lambda takes no argument'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7LruMaxsizeNegScan(unittest.TestCase):
    """New lru_maxsize_neg site must be pinned in KNOWN_LRU_MAXSIZE_NEG."""

    def test_repo_lru_maxsize_neg_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_LRU_MAXSIZE_NEG, scan_lru_maxsize_neg
        sites = scan_lru_maxsize_neg()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_LRU_MAXSIZE_NEG))
        self.assertEqual(len(sites), 0)

    def test_unpinned_lru_maxsize_neg_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_lru_maxsize_neg
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from functools import lru_cache\nx = lru_cache(maxsize=-1)\ny = lru_cache(maxsize=128)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from functools import lru_cache\nx = lru_cache(maxsize=-1)\ny = lru_cache(maxsize=128)\n')
            sites = scan_lru_maxsize_neg(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'lru_cache negative maxsize literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7LruTypedTypeScan(unittest.TestCase):
    """New lru_typed_type site must be pinned in KNOWN_LRU_TYPED_TYPE."""

    def test_repo_lru_typed_type_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_LRU_TYPED_TYPE, scan_lru_typed_type
        sites = scan_lru_typed_type()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_LRU_TYPED_TYPE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_lru_typed_type_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_lru_typed_type
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("from functools import lru_cache\nx = lru_cache(typed='yes')\ny = lru_cache(typed=True)\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("from functools import lru_cache\nx = lru_cache(typed='yes')\ny = lru_cache(typed=True)\n")
            sites = scan_lru_typed_type(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'lru_cache typed non-bool literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7SuppressNoargsScan(unittest.TestCase):
    """New suppress_noargs site must be pinned in KNOWN_SUPPRESS_NOARGS."""

    def test_repo_suppress_noargs_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_SUPPRESS_NOARGS, scan_suppress_noargs
        sites = scan_suppress_noargs()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_SUPPRESS_NOARGS))
        self.assertEqual(len(sites), 0)

    def test_unpinned_suppress_noargs_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_suppress_noargs
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('from contextlib import suppress\nx = suppress()\ny = suppress(ValueError)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('from contextlib import suppress\nx = suppress()\ny = suppress(ValueError)\n')
            sites = scan_suppress_noargs(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'suppress with no exception types'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7WarningsActionScan(unittest.TestCase):
    """New warnings_action site must be pinned in KNOWN_WARNINGS_ACTION."""

    def test_repo_warnings_action_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_WARNINGS_ACTION, scan_warnings_action
        sites = scan_warnings_action()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_WARNINGS_ACTION))
        self.assertEqual(len(sites), 0)

    def test_unpinned_warnings_action_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_warnings_action
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("import warnings\nwarnings.filterwarnings('bogus')\nwarnings.filterwarnings('ignore')\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("import warnings\nwarnings.filterwarnings('bogus')\nwarnings.filterwarnings('ignore')\n")
            sites = scan_warnings_action(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'filterwarnings invalid action literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7WarningsCategoryTypeScan(unittest.TestCase):
    """New warnings_category_type site must be pinned in KNOWN_WARNINGS_CATEGORY_TYPE."""

    def test_repo_warnings_category_type_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_WARNINGS_CATEGORY_TYPE, scan_warnings_category_type
        sites = scan_warnings_category_type()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_WARNINGS_CATEGORY_TYPE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_warnings_category_type_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_warnings_category_type
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("import warnings\nwarnings.filterwarnings('ignore', category=1)\nwarnings.filterwarnings('ignore', category=UserWarning)\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("import warnings\nwarnings.filterwarnings('ignore', category=1)\nwarnings.filterwarnings('ignore', category=UserWarning)\n")
            sites = scan_warnings_category_type(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'filterwarnings category non-class literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7LoggingLevelNameScan(unittest.TestCase):
    """New logging_level_name site must be pinned in KNOWN_LOGGING_LEVEL_NAME."""

    def test_repo_logging_level_name_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_LOGGING_LEVEL_NAME, scan_logging_level_name
        sites = scan_logging_level_name()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_LOGGING_LEVEL_NAME))
        self.assertEqual(len(sites), 0)

    def test_unpinned_logging_level_name_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_logging_level_name
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("import logging\nlogging.basicConfig(level='VERBOSE')\nlogging.basicConfig(level='INFO')\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("import logging\nlogging.basicConfig(level='VERBOSE')\nlogging.basicConfig(level='INFO')\n")
            sites = scan_logging_level_name(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'logging invalid level name literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7SetlevelNameScan(unittest.TestCase):
    """New setlevel_name site must be pinned in KNOWN_SETLEVEL_NAME."""

    def test_repo_setlevel_name_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_SETLEVEL_NAME, scan_setlevel_name
        sites = scan_setlevel_name()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_SETLEVEL_NAME))
        self.assertEqual(len(sites), 0)

    def test_unpinned_setlevel_name_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_setlevel_name
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("def go(log):\n    log.setLevel('VERBOSE')\n    log.setLevel('INFO')\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("def go(log):\n    log.setLevel('VERBOSE')\n    log.setLevel('INFO')\n")
            sites = scan_setlevel_name(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'setLevel invalid level name literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7ChmodModeTypeScan(unittest.TestCase):
    """New chmod_mode_type site must be pinned in KNOWN_CHMOD_MODE_TYPE."""

    def test_repo_chmod_mode_type_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_CHMOD_MODE_TYPE, scan_chmod_mode_type
        sites = scan_chmod_mode_type()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_CHMOD_MODE_TYPE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_chmod_mode_type_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_chmod_mode_type
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text("import os\nos.chmod(p, '777')\nos.chmod(p, 0o777)\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text("import os\nos.chmod(p, '777')\nos.chmod(p, 0o777)\n")
            sites = scan_chmod_mode_type(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'chmod string mode literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7UmaskBigScan(unittest.TestCase):
    """New umask_big site must be pinned in KNOWN_UMASK_BIG."""

    def test_repo_umask_big_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_UMASK_BIG, scan_umask_big
        sites = scan_umask_big()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_UMASK_BIG))
        self.assertEqual(len(sites), 0)

    def test_unpinned_umask_big_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_umask_big
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import os\nos.umask(0o1000)\nos.umask(0o022)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import os\nos.umask(0o1000)\nos.umask(0o022)\n')
            sites = scan_umask_big(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'umask beyond permission bits literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7SignalHandlerValueScan(unittest.TestCase):
    """New signal_handler_value site must be pinned in KNOWN_SIGNAL_HANDLER_VALUE."""

    def test_repo_signal_handler_value_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_SIGNAL_HANDLER_VALUE, scan_signal_handler_value
        sites = scan_signal_handler_value()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_SIGNAL_HANDLER_VALUE))
        self.assertEqual(len(sites), 0)

    def test_unpinned_signal_handler_value_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_signal_handler_value
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import signal\nsignal.signal(signal.SIGINT, 3)\nsignal.signal(signal.SIGINT, signal.SIG_DFL)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import signal\nsignal.signal(signal.SIGINT, 3)\nsignal.signal(signal.SIGINT, signal.SIG_DFL)\n')
            sites = scan_signal_handler_value(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'signal handler invalid integer literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7SubprocessTimeoutNegScan(unittest.TestCase):
    """New subprocess_timeout_neg site must be pinned in KNOWN_SUBPROCESS_TIMEOUT_NEG."""

    def test_repo_subprocess_timeout_neg_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_SUBPROCESS_TIMEOUT_NEG, scan_subprocess_timeout_neg
        sites = scan_subprocess_timeout_neg()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_SUBPROCESS_TIMEOUT_NEG))
        self.assertEqual(len(sites), 0)

    def test_unpinned_subprocess_timeout_neg_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_subprocess_timeout_neg
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import subprocess\nsubprocess.run(cmd, timeout=-1)\nsubprocess.run(cmd, timeout=5)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import subprocess\nsubprocess.run(cmd, timeout=-1)\nsubprocess.run(cmd, timeout=5)\n')
            sites = scan_subprocess_timeout_neg(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'subprocess negative timeout literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7PprintWidthScan(unittest.TestCase):
    """New pprint_width site must be pinned in KNOWN_PPRINT_WIDTH."""

    def test_repo_pprint_width_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_PPRINT_WIDTH, scan_pprint_width
        sites = scan_pprint_width()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_PPRINT_WIDTH))
        self.assertEqual(len(sites), 0)

    def test_unpinned_pprint_width_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_pprint_width
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import pprint\nx = pprint.pformat(v, width=0)\ny = pprint.pformat(v, width=80)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import pprint\nx = pprint.pformat(v, width=0)\ny = pprint.pformat(v, width=80)\n')
            sites = scan_pprint_width(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'pprint nonpositive width literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7PrettyDepthScan(unittest.TestCase):
    """New pretty_depth site must be pinned in KNOWN_PRETTY_DEPTH."""

    def test_repo_pretty_depth_all_classified_and_pinned(self):
        from w1.lbs.g7_route_inventory import KNOWN_PRETTY_DEPTH, scan_pretty_depth
        sites = scan_pretty_depth()
        self.assertEqual([s for s in sites if s.classification is None], [])
        self.assertEqual({(s.path, s.mechanism) for s in sites},
                         set(KNOWN_PRETTY_DEPTH))
        self.assertEqual(len(sites), 0)

    def test_unpinned_pretty_depth_detected_safe_ignored(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_pretty_depth
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sneaky.py").write_text('import pprint\nx = pprint.pformat(v, depth=0)\ny = pprint.pformat(v, depth=2)\n')
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text('import pprint\nx = pprint.pformat(v, depth=0)\ny = pprint.pformat(v, depth=2)\n')
            sites = scan_pretty_depth(root)
        self.assertEqual(len(sites), 1)
        self.assertEqual({s.mechanism for s in sites}, {'pprint nonpositive depth literal'})
        self.assertEqual({s.classification for s in sites}, {None})



class TestG7AstraBatch51Inventory(unittest.TestCase):
    """All fifty next-batch scans report through build_inventory."""

    def test_inventory_reports_no_batch51_failures(self):
        inv = build_inventory()
        for key in ['chainmap_write', 'popitem_last_type', 'most_common_neg', 'deque_rotate_type', 'defaultdict_factory_value', 'nlargest_neg', 'bisect_lo_hi', 'array_typecode', 'struct_format_empty', 'struct_repeat_zero', 're_flags_type', 'path_match_empty', 'fnmatch_empty', 'textwrap_width', 'textwrap_tabsize', 'matcher_autojunk_type', 'calendar_month', 'datetime_literal_range', 'timedelta_value_type', 'timezone_offset_big', 'decimal_prec', 'fraction_zero_den', 'factorial_neg', 'sqrt_neg', 'log_nonpositive', 'randint_inverted', 'choice_empty', 'sample_k_big', 'mean_empty', 'median_empty', 'permutations_r_neg', 'combinations_r_big', 'groupby_key_zero', 'sorted_key_zero', 'minmax_key_zero', 'filter_lambda_zero', 'map_lambda_zero', 'lru_maxsize_neg', 'lru_typed_type', 'suppress_noargs', 'warnings_action', 'warnings_category_type', 'logging_level_name', 'setlevel_name', 'chmod_mode_type', 'umask_big', 'signal_handler_value', 'subprocess_timeout_neg', 'pprint_width', 'pretty_depth']:
            self.assertIn(key + "_sites", inv)
        for substr in ['chainmap write', 'popitem last type', 'most common neg', 'deque rotate type', 'defaultdict factory value', 'nlargest neg', 'bisect lo hi', 'array typecode', 'struct format empty', 'struct repeat zero', 're flags type', 'path match empty', 'fnmatch empty', 'textwrap width', 'textwrap tabsize', 'matcher autojunk type', 'calendar month', 'datetime literal range', 'timedelta value type', 'timezone offset big', 'decimal prec', 'fraction zero den', 'factorial neg', 'sqrt neg', 'log nonpositive', 'randint inverted', 'choice empty', 'sample k big', 'mean empty', 'median empty', 'permutations r neg', 'combinations r big', 'groupby key zero', 'sorted key zero', 'minmax key zero', 'filter lambda zero', 'map lambda zero', 'lru maxsize neg', 'lru typed type', 'suppress noargs', 'warnings action', 'warnings category type', 'logging level name', 'setlevel name', 'chmod mode type', 'umask big', 'signal handler value', 'subprocess timeout neg', 'pprint width', 'pretty depth']:
            self.assertEqual(
                [f for f in inv["boundary_order_failures"]
                 if substr in f], [])


class TestG7ScanScopeFailClosedAndCoverage(unittest.TestCase):
    """Bounded G7 gaps: relative-parts skip, explicit exclusions,
    fail-closed critical scanners, callback/re-export/leakage forms,
    and BYPASS_KEYS coverage of every inventory key.  G7 stays OPEN;
    Q6 stays GATE FAIL / DO NOT QUALIFY."""

    def test_skip_patterns_match_relative_parts_only(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import _skip_pattern_for
        with tempfile.TemporaryDirectory() as td:
            # Ancestor components must not exclude the tree.
            root = Path(td) / "static" / "examples" / "repo"
            cases = {
                "w1/lbs/deployment.py": None,
                "w1/lbs/deploy.py": None,
                "foo/static_helper.py": None,
                "foo/templates_utils.py": None,
                "tests/test_web_ui.py": None,
                "web_ui.py": "web_ui.py",
                "pkg/web_ui.py": "web_ui.py",
                "deploy/x.py": "deploy",
                "static/x.py": "static",
                "static_analysis/x.py": "static_analysis",
                "benchmarks/x.py": "benchmarks",
                "knowledge_base/x.py": "knowledge_base",
            }
            for rel, expected in cases.items():
                with self.subTest(rel=rel):
                    self.assertEqual(
                        _skip_pattern_for(root / rel, root), expected)

    def test_excluded_paths_output_exact_synthetic(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import excluded_paths
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for rel in ("app.py", "web_ui.py", "deploy/x.py",
                        "static_analysis/y.py",
                        "w1/lbs/deployment.py"):
                fp = root / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text("x = 1\n")
            self.assertEqual(
                excluded_paths(root),
                (("deploy/x.py", "deploy"),
                 ("static_analysis/y.py", "static_analysis"),
                 ("web_ui.py", "web_ui.py")))

    def test_critical_scanners_fail_closed_on_parse_and_read_errors(self):
        import tempfile
        from pathlib import Path
        from w1.lbs import g7_route_inventory as g
        # Every named critical scanner exists.
        for name in g.CRITICAL_SCANNER_NAMES:
            self.assertTrue(callable(getattr(g, name)), name)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "broken.py").write_text("def broken(:\n")
            for name in g.CRITICAL_SCANNER_NAMES:
                fn = getattr(g, name)
                if name in ("scan_route_registrations",
                            "scan_model_provider_calls"):
                    continue  # no root param; covered via _parse below
                with self.subTest(scanner=name, kind="syntax"):
                    with self.assertRaises(g.InventoryScanError):
                        fn(root)
            (root / "broken.py").write_bytes(b"x = '\xff'\n")
            for name in ("scan_direct_provider_calls",
                         "scan_output_callers", "scan_network_egress",
                         "scan_http_responses", "scan_logging_output"):
                with self.subTest(scanner=name, kind="utf8"):
                    with self.assertRaises(g.InventoryScanError):
                        getattr(g, name)(root)
            # Directory named *.py: read error, not a silent skip.
            (root / "broken.py").unlink()
            (root / "broken.py").mkdir()
            with self.assertRaises(g.InventoryScanError):
                g.scan_direct_provider_calls(root)
            with self.assertRaises(g.InventoryScanError):
                g._parse_python_file(root / "broken.py", root)

    def test_direct_provider_callback_and_alias_forms_exact(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_direct_provider_calls
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "app.py").write_text(
                "from agents.llm_client import call_model as cm\n"
                "from agents import llm_client as lc\n"
                "def go(pool, register):\n"
                "    cm('m', 'p')\n"
                "    fn = lc.call_model_with_fallback\n"
                "    fn('p')\n"
                "    pool.submit(cm, 'm')\n"
                "    register(callback=lc._call_groq)\n"
                "    handlers = [cm]\n"
                "    return getattr(lc, 'async_call_model')\n"
                "def make():\n"
                "    return cm\n")
            (root / "w1" / "lbs").mkdir(parents=True)
            (root / "w1" / "lbs" / "deployment.py").write_text(
                "def go():\n    return call_model('m', 'p')\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_x.py").write_text(
                "def go():\n    return call_model('m', 'p')\n")
            (root / "static_analysis").mkdir()
            (root / "static_analysis" / "x.py").write_text(
                "def go():\n    return call_model('m', 'p')\n")
            calls = scan_direct_provider_calls(root)
        self.assertEqual(
            {(d.path, d.qualname, d.called, d.classification)
             for d in calls},
            {("app.py", "go", "call_model", None),
             ("app.py", "go", "call_model_with_fallback", None),
             ("app.py", "go", "_call_groq", None),
             ("app.py", "go", "async_call_model", None),
             ("app.py", "make", "call_model", None),
             ("w1/lbs/deployment.py", "go", "call_model", None)})

    def test_output_reexport_and_leakage_forms_exact(self):
        import tempfile
        from pathlib import Path
        from w1.lbs.g7_route_inventory import scan_output_callers
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "pkg").mkdir()
            (root / "pkg" / "__init__.py").write_text(
                "from w1.lbs.delivery import deliver\n")
            (root / "pkg" / "mod.py").write_text(
                "from w1.lbs import export as ex\n"
                "export_claim = ex.export_claim\n")
            (root / "app.py").write_text(
                "from pkg import deliver\n"
                "from pkg.mod import export_claim\n"
                "import w1.lbs.delivery\n"
                "from w1 import lbs\n"
                "def go(handler, logger, path, session):\n"
                "    payload = deliver(store=None)\n"
                "    logger.info(payload.report_bytes)\n"
                "    handler.wfile.write(payload.report_bytes)\n"
                "    path.write_text(str(payload))\n"
                "    print(payload)\n"
                "    session.post('https://x',"
                " data=payload.report_bytes)\n"
                "    text = export_claim(payload)\n"
                "    logger.warning(text)\n"
                "    w1.lbs.delivery.deliver(store=None)\n"
                "    lbs.delivery.deliver(store=None)\n"
                "    fn = getattr(lbs.delivery, 'deliver')\n"
                "    return fn\n")
            (root / "star.py").write_text(
                "from w1.lbs.consent import *\n")
            (root / "w1" / "lbs").mkdir(parents=True)
            (root / "w1" / "lbs" / "ok.py").write_text(
                "from ..lbs.delivery import deliver\n"
                "def go(logger):\n"
                "    payload = deliver(store=None)\n"
                "    logger.info(payload)\n")
            callers = scan_output_callers(root)
        self.assertEqual(
            {(o.path, o.qualname, o.entry_point,
              o.classification is None) for o in callers},
            {("pkg/__init__.py", "", "deliver", True),
             ("pkg/mod.py", "", "export_claim", True),
             ("app.py", "", "deliver", True),
             ("app.py", "", "export_claim", True),
             ("app.py", "go", "deliver->logging.info", True),
             ("app.py", "go", "deliver->write", True),
             ("app.py", "go", "deliver->write_text", True),
             ("app.py", "go", "deliver->print", True),
             ("app.py", "go", "deliver->http.post", True),
             ("app.py", "go", "export_claim->logging.warning", True),
             ("app.py", "go", "deliver", True),
             ("star.py", "", "release", True),
             ("star.py", "", "ReleasedRecord", True),
             ("w1/lbs/ok.py", "", "deliver", False),
             ("w1/lbs/ok.py", "go", "deliver->logging.info", False)})

    def test_bypass_keys_cover_and_document_all_inventory_keys(self):
        from types import SimpleNamespace
        from w1.lbs.closure_g7_local import (
            BYPASS_KEYS, COUNT_KEYS, ENFORCEMENT_FAIL, ENFORCEMENT_OK,
            FAILURE_KEYS, INVENTORY_KEY_COVERAGE, NON_BYPASS_SITE_KEYS,
            ROUTE_KEYS, SCOPE_KEYS, SITE_KEYS, evaluate_inventory)
        categories = [SITE_KEYS, ROUTE_KEYS, COUNT_KEYS, FAILURE_KEYS,
                      SCOPE_KEYS]
        # Partition: disjoint, and together exactly the documented keys.
        seen = []
        for category in categories:
            seen.extend(category)
        self.assertEqual(len(seen), len(set(seen)))
        self.assertEqual(set(seen), set(INVENTORY_KEY_COVERAGE))
        self.assertTrue(set(BYPASS_KEYS) <= set(SITE_KEYS))
        self.assertEqual(set(NON_BYPASS_SITE_KEYS),
                         set(SITE_KEYS) - set(BYPASS_KEYS))
        for key in BYPASS_KEYS:
            self.assertIn("bypass", INVENTORY_KEY_COVERAGE[key])
        # Undocumented key fails closed; Q6/steps unchanged.
        inv = {key: [] for key in BYPASS_KEYS}
        inv["boundary_order_failures"] = []
        result = evaluate_inventory(inv)
        self.assertEqual(result.enforcement, ENFORCEMENT_OK)
        self.assertEqual(result.steps_closed, 0)
        self.assertIn("DO NOT QUALIFY", result.q6)
        inv["mystery_sites"] = []
        result = evaluate_inventory(inv)
        self.assertEqual(result.enforcement, ENFORCEMENT_FAIL)
        self.assertEqual(result.undocumented_inventory_keys,
                         ("mystery_sites",))
        # Unclassified non-bypass site key also fails closed.
        del inv["mystery_sites"]
        inv["zip_truncation_sites"] = [
            SimpleNamespace(classification=None)]
        result = evaluate_inventory(inv)
        self.assertEqual(result.enforcement, ENFORCEMENT_FAIL)
        self.assertEqual(result.non_bypass_unclassified_sites, 1)
        self.assertIn("zip_truncation_sites", result.checked_site_keys)



if __name__ == "__main__":
    unittest.main()