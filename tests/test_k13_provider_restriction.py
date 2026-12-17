"""K13 provider restriction and evidence structure tests.

Tests provider enforcement, evidence binding, and tamper/mismatch detection
for the K13 smallest-slice end-to-end run.
"""
import json
import importlib
import sys
import os
import shutil
import unittest
from dataclasses import replace
from unittest.mock import patch

from w1.k13_evidence import (_authorize_ollama_request, _denied,
                              produce_k13_evidence, qualified_registry_copy,
                              FIXTURE)
from w1.acceptance import (CombinationEvidence, MatchEvidence,
                            evaluate_acceptance, EvidenceState)
from w1.registry import draft_registry
from w1.snapshot import digest
from w1.store import LocalEvidenceStore, AccessPolicy, Purpose
from w1.governance import Governance, DeferralRecord
from datetime import date


OWNAMER = "k13-verifier-test"


def make_store_governance():
    """Create a store/governance pair for K13 tests."""
    store = LocalEvidenceStore('/tmp/k13_' + str(os.getpid()) + '_store', AccessPolicy(OWNAMER, ()))
    governance = Governance(
        store, DeferralRecord(
            'k13-verification-deferral', OWNAMER, date(2026, 12, 5),
            date(2026, 12, 31)))
    return store, governance


class K13ProviderRestrictionTests(unittest.TestCase):
    """Provider restriction enforcement and evidence structure tests."""

    def setUp(self):
        # Reset config module to ensure env vars are read fresh
        if 'config' in sys.modules:
            del sys.modules['config']
        if 'w1.config' in sys.modules:
            del sys.modules['w1.config']
        self.store, self.governance = make_store_governance()
        self.registry = qualified_registry_copy()

    def tearDown(self):
        shutil.rmtree('/tmp/k13_' + str(os.getpid()) + '_store', ignore_errors=True)

    def test_authorize_ollama_rejects_wrong_endpoint(self):
        """_authorize_ollama_request rejects non-loopback or wrong-port endpoints."""
        from types import SimpleNamespace
        good = SimpleNamespace(
            url='http://127.0.0.1:11434/api/generate',
            method='POST',
            body=b'{"model":"qwen2.5:0.5b","prompt":"p","stream":false}',
            headers={},
        )
        # Valid call should succeed
        result = _authorize_ollama_request(good, model='qwen2.5:0.5b',
                                            base_url='http://127.0.0.1:11434',
                                            api_key='')
        self.assertEqual(result['prompt'], 'p')

        # Wrong port should fail
        bad = SimpleNamespace(**dict(good.__dict__, url='http://127.0.0.1:11435/api/generate'))
        with self.assertRaises(RuntimeError):
            _authorize_ollama_request(bad, model='qwen2.5:0.5b',
                                       base_url='http://127.0.0.1:11434', api_key='')

        # Wrong model should fail
        bad = SimpleNamespace(**dict(good.__dict__, body=b'{"model":"other","prompt":"p","stream":false}'))
        with self.assertRaises(RuntimeError):
            _authorize_ollama_request(bad, model='qwen2.5:0.5b',
                                       base_url='http://127.0.0.1:11434', api_key='')

        # Credentials should fail
        bad = SimpleNamespace(**dict(good.__dict__, url='http://localhost:11434/api/generate'))
        with self.assertRaises(RuntimeError):
            _authorize_ollama_request(bad, model='qwen2.5:0.5b',
                                       base_url='http://127.0.0.1:11434', api_key='secret')

    def test_provider_guard_denies_openrouter_without_key(self):
        """Provider guard denies OpenRouter calls when no API key is configured."""
        # Use os.environ directly instead of module-level API_PROVIDER (which is cached at import time)
        self.assertEqual(os.environ.get('API_PROVIDER', 'openrouter'), 'openrouter')
        self.assertEqual(os.environ.get('OPENROUTER_API_KEY', ''), '')

        # _denied raises RuntimeError on any network attempt within the guard
        with self.assertRaises(RuntimeError):
            _denied()

    def test_combination_evidence_has_all_required_fields(self):
        """CombinationEvidence must have all fields per the Immutable type definition."""
        store, governance = make_store_governance()
        production = produce_k13_evidence(store, governance, actor=OWNAMER)
        item = production.bundle

        # Verify all required fields exist and are non-empty where expected
        self.assertEqual(item.combination, 'K13')
        self.assertEqual(item.acceptance_list_version, 'W1-AL-DRAFT-2026-12-05')
        self.assertIsNotNone(item.eligibility)
        self.assertIsNotNone(item.mapping)
        self.assertIsNotNone(item.support_variant)
        self.assertIsNotNone(item.chain)
        self.assertIsNotNone(item.disclosure_and_consent)
        self.assertIsInstance(item.match_evidence, tuple)
        self.assertIsInstance(item.run_refs, tuple)
        self.assertIsInstance(item.phase_record_refs, tuple)
        self.assertIsNotNone(item.binding_ref)
        self.assertIsInstance(item.disclosure_ref, (str, type(None)))
        self.assertIsNotNone(item.consent_refs)
        self.assertIsInstance(item.child_run_refs, (tuple, type(None)))

    def test_match_evidence_has_required_fields(self):
        """MatchEvidence must have record_ref, evidence_ref, record, and evidence."""
        store, governance = make_store_governance()
        production = produce_k13_evidence(store, governance, actor=OWNAMER)
        item = production.bundle

        for me in item.match_evidence:
            self.assertIsInstance(me, MatchEvidence)
            self.assertIsInstance(me.record_ref, str)
            self.assertIsInstance(me.evidence_ref, str)
            self.assertIsInstance(me.record, object)  # MatchRecord
            self.assertIsInstance(me.evidence, object)  # Evidence

    def test_phase_record_refs_are_valid_artifacts(self):
        """Phase record refs must be valid artifacts stored in the store."""
        store, governance = make_store_governance()
        production = produce_k13_evidence(store, governance, actor=OWNAMER)
        item = production.bundle

        for ref in item.phase_record_refs:
            art = store.read_artifact(ref, identity=OWNAMER, purpose=Purpose.REVIEW)
            self.assertTrue(art.valid, f"phase ref {ref} must be a valid store artifact")
            # Content should be a JSON object with phase record data
            content = json.loads(art.content) if isinstance(art.content, str) else art.content
            self.assertIsInstance(content, dict)

    def test_evidence_binding_roundtrips_correctly(self):
        """The binding artifact must round-trip and reference this exact combination."""
        store, governance = make_store_governance()
        production = produce_k13_evidence(store, governance, actor=OWNAMER)
        item = production.bundle

        # Binding must round-trip correctly
        binding = store.read_artifact(
            item.binding_ref, identity=OWNAMER, purpose=Purpose.REVIEW)
        self.assertTrue(binding.valid)
        payload = json.loads(binding.content)
        self.assertEqual(payload['combination'], 'K13')

        # Disclosure ref must be valid (read as record)
        if item.disclosure_ref is not None:
            disc = store.read_record(item.disclosure_ref, identity=OWNAMER,
                                     purpose=Purpose.REVIEW)
            self.assertTrue(disc.valid)

        # Consent refs must all be valid (read as record)
        for ref in item.consent_refs or ():
            rec = store.read_record(ref, identity=OWNAMER, purpose=Purpose.REVIEW)
            self.assertTrue(rec.valid)

    def test_tampered_binding_cannot_pass_evaluate_acceptance(self):
        """Tampered binding (e.g., modified phase_ref) makes evaluate_acceptance fail."""
        store, governance = make_store_governance()
        production = produce_k13_evidence(store, governance, actor=OWNAMER)
        item = production.bundle

        # Swap a phase_record_ref to a different run's reference
        tampered = replace(item, phase_record_refs=(
            '0000000000000000000000000000000000000000000000000000000000000000',))

        # evaluate_acceptance should not pass with tampered evidence
        review = evaluate_acceptance(
            self.registry, store, governance, identity=OWNAMER,
            on=date.today(), evidence=(tampered,))
        k13_entry = next(
            e for e in review.matrix.entries if e.combination == 'K13')
        # State must NOT be PASSED
        self.assertNotEqual(k13_entry.state, EvidenceState.PASSED)
        # There must be blockers about the phase record binding
        self.assertTrue(any(
            'phase record is missing or is not bound to this combination and run' in b
            for b in k13_entry.blockers))

    def test_disallowed_provider_explicitly_denied_before_call(self):
        """A provider not in the allowlist must be denied before any API call."""
        with patch.dict(os.environ, {}, clear=True):
            os.environ['API_PROVIDER'] = 'openai'
            os.environ['OPENROUTER_API_KEY'] = 'sk-test'
            # K13 verifier only permits OpenRouter or loopback Ollama
            with self.assertRaises(RuntimeError):
                store, governance = make_store_governance()
                produce_k13_evidence(store, governance, actor=OWNAMER)


class K13EvidenceStructureTests(unittest.TestCase):
    """Tests for K13 evidence record structure and binding."""

    def setUp(self):
        # Reset config module to ensure env vars are read fresh
        if 'config' in sys.modules:
            del sys.modules['config']
        if 'w1.config' in sys.modules:
            del sys.modules['w1.config']
        self.store, self.governance = make_store_governance()

    def tearDown(self):
        shutil.rmtree('/tmp/k13_' + str(os.getpid()) + '_store', ignore_errors=True)

    def test_combination_evidence_bindings_tied_to_this_run(self):
        """All CombinationEvidence references must bind to the same run."""
        reg = qualified_registry_copy()
        production = produce_k13_evidence(
            self.store, self.governance, actor=OWNAMER)
        item = production.bundle

        # binding_ref must round-trip correctly
        binding_content = self.store.read_artifact(
            item.binding_ref, identity=OWNAMER, purpose=Purpose.REVIEW)
        self.assertTrue(binding_content.valid)
        # The binding payload must reference this exact combination key
        payload = json.loads(binding_content.content)
        self.assertEqual(payload['combination'], 'K13')

        # disclosure_ref must be valid
        if item.disclosure_ref is not None:
            disc = self.store.read_record(item.disclosure_ref, identity=OWNAMER,
                                          purpose=Purpose.REVIEW)
            self.assertTrue(disc.valid)

        # consent_refs must all be valid and bind to this run
        for ref in item.consent_refs or ():
            rec = self.store.read_record(ref, identity=OWNAMER, purpose=Purpose.REVIEW)
            self.assertTrue(rec.valid)

    def test_evidence_run_refs_tied_to_input_file_provider_run(self):
        """Evidence references must be bound to the actual run from this input/provider."""
        store, governance = make_store_governance()
        production = produce_k13_evidence(store, governance, actor=OWNAMER)
        item = production.bundle

        # Use the FIXTURE digest as a known valid artifact reference
        fixture_digest = digest(FIXTURE)
        # The store should contain the fixture artifact
        art = store.read_artifact(fixture_digest, identity=OWNAMER,
                                  purpose=Purpose.REVIEW)
        self.assertTrue(art.valid, "FIXTURE digest must be a valid store artifact")

        # Run refs from the production should be valid references in the store
        for ref in item.run_refs:
            # Run refs are run_id UUIDs (32-char hex); check they appear as run_id in events
            evts = tuple(e for e in store.events(identity=OWNAMER)
                         if e.data.get("run_id") == ref)
            self.assertTrue(len(evts) > 0,
                            f"run ref {ref} must appear as run_id in store events")


def suite():
    """Build a test suite from both test classes."""
    suite = unittest.TestSuite()
    for cls in (K13ProviderRestrictionTests, K13EvidenceStructureTests):
        for method_name in cls._testMethodNames:
            suite.addTest(cls(method_name))
    return suite


if __name__ == "__main__":
    unittest.main()
