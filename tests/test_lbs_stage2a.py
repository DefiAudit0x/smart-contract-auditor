"""Deterministic Stage 2A fixtures; all identities below are synthetic test data."""
import ast
from dataclasses import FrozenInstanceError, replace
import inspect
from pathlib import Path
import unittest

from w1.lbs import evidence as e
from w1.lbs import observer
from w1.lbs.outcomes import (
    StageStatus, check_submission, Gate, GateName, GateState, RunDecision,
    unknown_gates, ClaimReferences, render_claim,
)

# Approved A3 verbatim limitation, pinned as a literal (approved design
# LBS-STANDARD-1.0.0-DESIGN-2026-12-07.md, SHA-256 96b2b840e5a0...).
# The test must not read the uncommitted design file from the repo root:
# that dependency would pass locally and fail in CI once the reference
# file is removed (same hazard as the Phase 6 hash test).
APPROVED_A3 = (
    "Verified scope: client-observed submission of the identified input to the\n"
    "qualified loopback HTTP endpoint, with local JSON and result-text bindings.\n"
    "Provider-side parsing, prompt templating, tokenization or normalization,\n"
    "truncation, context admission or shifting, internal routing, and actual model\n"
    "input are unobserved. Pinning deployment and weights identity does not prove\n"
    "execution of those weights for this request. The model-analyzed subset and\n"
    "actual downstream preservation remain unknown. This is no W1 PASSED or K13\n"
    "closure claim; K13 remains UNRESOLVED under W1."
)


def ref(label):
    return e.digest(('offline synthetic fixture: ' + label).encode())


def fixture(stage_id='audit', attempt_id='fixture-attempt', run_id='fixture-run', **changes):
    snapshot = e.Snapshot(snapshot_id='fixture-snapshot', source_bytes=b'contract C {}')
    run = e.Run(run_id=run_id, snapshot=snapshot, stage_roster=('audit', 'validation'),
                admission_ref=ref('admission'))
    stage = e.Stage(stage_id=stage_id, run=run, duty_ref=ref('duty ' + stage_id),
                    obligations=(ref('source obligation'), ref('context'), ref('upstream')))
    binding = e.Binding(stage=stage, attempt_id=attempt_id)
    authority = e.ObserverAuthority(observer_id='fixture-observer', implementation_version='fixture-v1',
        implementation_digest=ref('implementation'), configuration_digest=ref('observer config'),
        evidence_method='fixture client send capture', scope_ref=ref('scope'),
        trust_basis_ref=ref('trust'), effective_rules_ref=ref('effective'),
        revocation_rules_ref=ref('revocation'), approval_ref=ref('synthetic authority'))
    deployment = e.Deployment(deployment_id='fixture-deployment', runtime_build_ref=ref('runtime'),
        configuration_digest=ref('deployment config'), requested_model_tag='fixture:model',
        manifest_digest=ref('manifest'), weight_blob_digests=(ref('weights one'), ref('weights two')),
        complete_weights_inventory_ref=ref('complete inventory'), tokenizer_ref=ref('tokenizer'),
        template_ref=ref('template'), adapters_ref=ref('no adapters'), quantization_ref=ref('quantization'),
        qualification_ref=ref('synthetic qualification'), operating_envelope_ref=ref('envelope'),
        invocation_identity_proof_ref=ref('invocation'), drift_controls_ref=ref('drift'))
    connection = e.Connection(binding=binding,
        configured_url='http://127.0.0.1:11434/api/generate',
        requested_destination='127.0.0.1:11434', actual_peer='127.0.0.1:11434',
        connection_id='fixture-connection', listener_ref=ref('listener'), process_ref=ref('process'),
        network_namespace_ref=ref('namespace'), same_host_loopback_only_proof_ref=ref('same host'),
        attempt_handoff_response_proof_ref=ref('socket handoff response'),
        disabled_routes_proof_ref=ref('disabled routes'), proxies_disabled=True,
        redirects_disabled=True, dns_aliases_disabled=True, fallback_disabled=True)
    prompt = b'contract C {}'
    entity = b'{"model":"fixture:model","prompt":"contract C {}","stream":false}'
    raw = b'{"response":"fixture result","done":true}'
    result = e.Result(binding=binding, request_entity_digest=e.digest(entity),
        connection_ref=connection.integrity_digest, raw_response=raw, raw_response_digest=e.digest(raw),
        raw_capture_point='client-response-entity-before-json',
        byte_representation='HTTP entity bytes after transfer framing; no content encoding',
        status_code=200, result_text='fixture result', result_text_digest=e.digest(b'fixture result'),
        extraction_method='strict-utf8-json-response-v1')
    proof = e.RoundTripProof(binding=binding, request_entity_digest=e.digest(entity),
        prepared_prompt_digest=e.digest(prompt), decoded_prompt_digest=e.digest(prompt),
        requested_model_tag=deployment.requested_model_tag, raw_response_digest=result.raw_response_digest,
        result_text_digest=result.result_text_digest)
    submission = e.Submission(binding=binding, observer=authority, deployment=deployment,
        connection=connection, prepared_prompt=prompt, prepared_entity=entity, delivered_entity=entity,
        decoded_prompt=prompt.decode(), preparation_change_ref=None,
        capture_point='producer-http-client-send', capture_method_ref=ref('capture method'),
        capture_kind='DELIVERED', send_outcome='complete', handoff_order=1, response_order=2,
        send_evidence_ref=ref('send'), method='POST', path='/api/generate', authenticated=False,
        fresh_invocation=True, round_trip_proof=proof, result=result)
    if changes:
        submission = replace(submission, **changes)
    event = e.HistoryEvent(binding=binding, sequence=0, kind='created', actor_ref=ref('actor'),
        occurred_at='2026-12-07T00:00:00Z', reason_ref=ref('event reason'),
        evidence_ref=ref('created'), previous_ref=None, prior_attempt_ref=None,
        invalidated_grant_refs=(), replacement_disclosure_ref=None)
    completed = replace(event, sequence=1, kind='completed', previous_ref=event.integrity_digest)
    return observer.LBSObserver(authority=authority).record(binding=binding, submission=submission,
        history=(event, completed), disclosure_ref=ref('disclosure'), prework_election_ref=ref('prework'),
        selection_reason_ref=ref('selection'))


def accepted(run_id='fixture-run'):
    stages = tuple(check_submission(fixture(s, 'fixture-' + s, run_id=run_id)) for s in ('audit', 'validation'))
    gates = tuple(Gate(name=n, state=GateState.PASS, evidence_ref=ref('gate ' + n)) for n in GateName)
    return RunDecision(stages=stages, gates=gates)


def claim(**changes):
    values = dict(acceptance=accepted(), per_stage_subset_refs=(ref('audit subset'), ref('validation subset')),
                  common_subset_ref=ref('common subset'), findings_ref=ref('findings'), report_ref=ref('report'))
    values.update(changes)
    return ClaimReferences(**values)


class EvidenceTests(unittest.TestCase):
    def test_complete_chain_and_every_binding(self):
        a = fixture()
        a.verify_integrity()
        s = a.submission
        for node in (a, a.binding, a.binding.stage, a.binding.stage.run,
                     a.binding.stage.run.snapshot, s, s.observer, s.deployment,
                     s.connection, s.round_trip_proof, s.result, *a.history):
            node.verify_integrity()
            self.assertEqual(node.standard, e.STANDARD)
            self.assertEqual(node.boundary_basis, e.BOUNDARY)
            self.assertEqual(node.policy_digest, e.POLICY_DIGEST)
            self.assertEqual(node.limitation, e.A3_LIMITATION)
        for node in (s, s.connection, s.round_trip_proof, s.result, *a.history):
            self.assertEqual(node.binding, a.binding)
        self.assertEqual(s.result.request_entity_digest, e.digest(s.delivered_entity))
        self.assertEqual(s.result.connection_ref, s.connection.integrity_digest)
        self.assertEqual(s.result.raw_response_digest, e.digest(s.result.raw_response))
        self.assertEqual(s.result.result_text_digest, e.digest(s.result.result_text.encode()))
        self.assertNotEqual(s.result.raw_response_digest, s.result.result_text_digest)
        self.assertEqual(s.prepared_prompt, s.decoded_prompt.encode())
        self.assertEqual(check_submission(a).status, StageStatus.SUBMISSION_VERIFIED)
        with self.assertRaises(FrozenInstanceError):
            a.disclosure_ref = ref('changed')

    def test_reject_unknown_versions_and_policy(self):
        a = fixture()
        for field in ('standard', 'boundary_basis', 'evidence_version', 'schema_version',
                      'verifier_version', 'policy_digest'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                replace(a, **{field: ref('unknown')})

    def test_reject_mixed_standard_dependency(self):
        a = fixture()
        object.__setattr__(a.submission.observer, 'standard', 'W1')
        with self.assertRaises(ValueError):
            replace(a)

    def test_reject_unexplained_prepared_delivered_difference(self):
        with self.assertRaises(ValueError):
            fixture(prepared_entity=b'different serialization')
        self.assertEqual(check_submission(fixture(prepared_entity=b'old buffer',
            preparation_change_ref=ref('serialization explanation'))).status, StageStatus.SUBMISSION_VERIFIED)

    def test_reject_missing_or_partial_weights(self):
        d = fixture().submission.deployment
        for value in ((), ('partial-digest',), (None,)):
            with self.subTest(value=value), self.assertRaises(ValueError):
                replace(d, weight_blob_digests=value)
        with self.assertRaises(ValueError):
            replace(d, complete_weights_inventory_ref='UNKNOWN')

    def test_missing_actual_peer_and_alternate_routes(self):
        c = fixture().submission.connection
        for field, value in (('actual_peer', ''), ('actual_peer', 'localhost:11434'),
                             ('actual_peer', None), ('process_ref', ''),
                             ('proxies_disabled', False), ('redirects_disabled', False),
                             ('dns_aliases_disabled', False), ('fallback_disabled', False)):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                replace(c, **{field: value})

    def test_reject_cross_attempt_and_stage_bindings(self):
        a, b = fixture(), fixture('validation', 'other')
        for field, value in (('result', b.submission.result), ('connection', b.submission.connection),
                             ('round_trip_proof', b.submission.round_trip_proof)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                replace(a.submission, **{field: value})

    def test_history_is_ordered_append_only_and_retains_failures(self):
        a = fixture()
        failed = replace(a.history[0], sequence=1, kind='failure', previous_ref=a.history[0].integrity_digest)
        cancelled = replace(failed, sequence=2, kind='cancellation', previous_ref=failed.integrity_digest)
        updated = replace(a, history=(a.history[0], failed, cancelled))
        self.assertEqual(len(a.history), 2)
        self.assertEqual(check_submission(updated).status, StageStatus.INCONCLUSIVE)
        with self.assertRaises(ValueError):
            replace(a, history=(a.history[1], a.history[0]))

    def test_retries_require_a_new_attempt_and_retained_prior_evidence(self):
        old = fixture(attempt_id='old-attempt')
        failed = replace(old.history[1], kind='failure')
        old = replace(old, history=(old.history[0], failed))
        completed = replace(failed, sequence=2, kind='completed', previous_ref=failed.integrity_digest)
        self.assertEqual(check_submission(replace(old, history=(*old.history, completed))).status,
                         StageStatus.INCONCLUSIVE)
        new = fixture(attempt_id='new-attempt')
        retry = replace(new.history[1], kind='retry', prior_attempt_ref=old.integrity_digest)
        completed = replace(retry, sequence=2, kind='completed', previous_ref=retry.integrity_digest)
        with self.assertRaises(ValueError):
            replace(new, history=(new.history[0], retry, completed))
        new = replace(new, history=(new.history[0], retry, completed),
                      retained_attempt_refs=(old.integrity_digest,))
        self.assertNotEqual(old.binding.attempt_id, new.binding.attempt_id)
        self.assertEqual(check_submission(new).status, StageStatus.SUBMISSION_VERIFIED)
        with self.assertRaises(ValueError):
            replace(retry, prior_attempt_ref=None)

    def test_reject_mutable_nested_values(self):
        with self.assertRaises(ValueError):
            replace(fixture().submission.deployment, weight_blob_digests=[ref('blob')])


class ObserverIsolationTests(unittest.TestCase):
    def test_import_and_capability_isolation(self):
        tree = ast.parse(inspect.getsource(observer))
        imports = [n for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))]
        self.assertEqual({n.module for n in imports if isinstance(n, ast.ImportFrom)},
                         {'dataclasses', 'evidence'})
        self.assertFalse(any(isinstance(n, ast.Import) for n in imports))
        forbidden = ('downstream_preserved', 'match', 'subset', 'consent', 'acceptance',
                     'evaluate', 'registry', 'reconcile')
        for container in (observer, observer.LBSObserver):
            for name in vars(container):
                if name.startswith('__'):
                    continue
                self.assertFalse(any(word in name.lower() for word in forbidden), name)
        self.assertEqual(set(observer.__all__), {'LBSObserver'})
        for path in Path(e.__file__).parent.glob('*.py'):
            source = path.read_text()
            for module in ('w1.reconcile', 'w1.acceptance', 'w1.consent', 'w1.registry', 'w1.api'):
                self.assertNotIn(module, source)

    def test_authority_change_rejected(self):
        a = fixture()
        changed = replace(a.submission.observer, observer_id='other-observer')
        with self.assertRaises(ValueError):
            observer.LBSObserver(authority=changed).record(binding=a.binding, submission=a.submission,
                history=a.history, disclosure_ref=a.disclosure_ref, prework_election_ref=a.prework_election_ref,
                selection_reason_ref=a.selection_reason_ref)


class OutcomeTests(unittest.TestCase):
    def test_valid_evidence(self):
        self.assertEqual(check_submission(fixture()).status, StageStatus.SUBMISSION_VERIFIED)

    def test_digest_tampering_is_mismatch(self):
        a = fixture()
        object.__setattr__(a.submission.result, 'raw_response', b'tampered')
        decision = check_submission(a)
        self.assertEqual(decision.status, StageStatus.MISMATCH)
        self.assertEqual(decision.evidence_refs, (a.integrity_digest,))

    def test_corrupted_integrity_reference_is_mismatch(self):
        a = fixture()
        object.__setattr__(a, 'integrity_digest', 'invalid-digest')
        self.assertEqual(check_submission(a).status, StageStatus.MISMATCH)

    def test_missing_proof_prepared_only_and_uncertain_sends(self):
        for changes in ({'round_trip_proof': None}, {'capture_kind': 'PREPARED'},
                        {'send_outcome': 'partial'}, {'send_outcome': 'failure'},
                        {'send_outcome': 'timeout'}, {'send_outcome': 'uncertain'},
                        {'fresh_invocation': False}, {'result': None}):
            with self.subTest(changes=changes):
                self.assertEqual(check_submission(fixture(**changes)).status, StageStatus.INCONCLUSIVE)

    def test_demonstrated_loss_and_forged_proof_are_mismatches(self):
        self.assertEqual(check_submission(fixture(prepared_prompt=b'longer required prompt')).status,
                         StageStatus.MISMATCH)
        a = fixture()
        proof = replace(a.submission.round_trip_proof, raw_response_digest=ref('other result'))
        self.assertEqual(check_submission(fixture(round_trip_proof=proof)).status, StageStatus.MISMATCH)

    def test_extraction_binding_and_unsupported_boundary(self):
        a = fixture()
        r = replace(a.submission.result, result_text='substitution', result_text_digest=e.digest(b'substitution'))
        self.assertEqual(check_submission(fixture(result=r)).status, StageStatus.MISMATCH)
        r = replace(a.submission.result, raw_capture_point='server-side')
        self.assertEqual(check_submission(fixture(result=r)).status, StageStatus.INCONCLUSIVE)

    def test_ambiguous_or_missing_json_is_inconclusive(self):
        a = fixture()
        for raw in (b'{"response":"first","response":"second"}', b'{}', b'not-json'):
            r = replace(a.submission.result, raw_response=raw, raw_response_digest=e.digest(raw))
            self.assertEqual(check_submission(fixture(result=r)).status, StageStatus.INCONCLUSIVE)

    def test_incomplete_gates_never_accept(self):
        good = accepted()
        self.assertEqual(good.status, 'LBS_ACCEPTED')
        self.assertEqual(replace(good, gates=unknown_gates()).status, 'LBS_NOT_ACCEPTED')
        for name in GateName:
            for state in (GateState.FAIL, GateState.UNKNOWN):
                gates = tuple(replace(g, state=state) if g.name == name else g for g in good.gates)
                self.assertEqual(replace(good, gates=gates).status, 'LBS_NOT_ACCEPTED')
        self.assertEqual(replace(good, stages=good.stages[:1]).status, 'LBS_NOT_ACCEPTED')
        with self.assertRaises(ValueError):
            replace(good, gates=())

    def test_mismatch_and_inconclusive_cannot_accept(self):
        for a in (fixture(prepared_prompt=b'loss'), fixture(round_trip_proof=None)):
            good = accepted()
            stages = (check_submission(a), good.stages[1])
            self.assertEqual(replace(good, stages=stages).status, 'LBS_NOT_ACCEPTED')

    def test_claim_placeholders_and_missing_refs_fail_closed(self):
        for field in ('common_subset_ref', 'report_ref', 'findings_ref'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                render_claim(claim(**{field: '[unresolved]'}))
        with self.assertRaisesRegex(ValueError, 'unresolved claim placeholder'):
            render_claim(claim(acceptance=accepted(run_id='[unresolved]')))
        good = accepted()
        a = good.stages[0].attempt
        d = replace(a.submission.deployment, requested_model_tag='[unresolved]')
        # Arbitrary rendered identity placeholders are rejected even if sealed.
        s = replace(a.submission, deployment=d)
        decision = replace(good.stages[0], attempt=replace(a, submission=s))
        with self.assertRaises(ValueError):
            render_claim(claim(acceptance=replace(good, stages=(decision, good.stages[1]))))
        with self.assertRaises(ValueError):
            render_claim(claim(acceptance=replace(good, gates=unknown_gates())))

    def test_full_a3_and_a6_claim(self):
        rendered = render_claim(claim())
        self.assertTrue(rendered.startswith('LBS-1.0.0 — LIMITED LOOPBACK ANALYSIS'))
        self.assertIn('Model-analyzed subset: UNKNOWN', rendered)
        self.assertIn(e.A3_LIMITATION, rendered)
        self.assertEqual(e.A3_LIMITATION, APPROVED_A3)
        for field in ('per-stage', 'common subset', 'Findings', 'report', 'qualification',
                      'manifest', 'complete weights', 'operating envelope', e.BOUNDARY):
            self.assertIn(field, rendered)


if __name__ == '__main__':
    unittest.main()
