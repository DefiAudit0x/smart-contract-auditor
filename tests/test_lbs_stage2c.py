"""Entirely offline synthetic facts, actors, digests and approvals; none issued."""
import ast
from dataclasses import FrozenInstanceError, fields, replace
import inspect
import json
import unittest

from tests import test_lbs_stage2a as a2
from tests import test_lbs_stage2b as b2
from w1.lbs import evidence as e
from w1.lbs import verifier as v
from w1.lbs import subset as s
from w1.lbs import consent as c
from w1.lbs.outcomes import StageStatus as S, GateState

NOW, START = b2.NOW, b2.START


class Fixture(b2.Fixture):
    def __init__(self):
        super().__init__()
        self.actor = self.ref('synthetic authenticated actor')
        self.auth = self.ref('synthetic deployer actor mapping')
        self.terms = dict(service_limitations='Synthetic limited two-stage service; no analytical correctness guarantee',
            findings_limitations='Synthetic findings; no exhaustive discovery, exploit or dependency guarantee',
            trust_assumptions='Synthetic trusted operator and client observer only',
            actual_conditions_ref=self.ref('synthetic actual operating conditions'))
        self.work = c.disclose(admission=self.admission, issued_at=START-8, **self.terms)
        self.ledger = c.ConsentLedger()
        self.authorize(self.work, time=START-7, decision=self.admission.scope.prework_ref)
        self.attempts = tuple(replace(t, disclosure_ref=self.work.integrity_digest) for t in self.attempts)
        self.proofs = tuple(replace(p, attempt_ref=t.integrity_digest) for p, t in zip(self.proofs, self.attempts))
        self.receipts = self.make_receipts()
        self.remember(self.work, self.ledger, *self.attempts, *self.proofs, *self.receipts)
        self.verification = self.evaluate()
        self.final = c.disclose(admission=self.admission, issued_at=NOW, attempts=self.attempts,
            proofs=self.proofs, verification=self.verification, work_disclosure=self.work,
            report_digest=self.ref('synthetic final report'), **self.terms)
        self.authorize(self.final, time=NOW, decision=self.ref('synthetic final release decision'))
        self.remember(self.final, self.ledger)

    def event(self, disclosure, *, action='authorize', dimension=None, time=NOW, decision=None, **kw):
        self.ledger = self.ledger.append(occurred_at=time, actor_ref=self.actor,
            authentication_ref=self.auth, decision_ref=decision or self.ref('synthetic decision'),
            disclosure_ref=disclosure.integrity_digest, phase=disclosure.phase,
            action=action, dimension=dimension, **kw)

    def authorize(self, disclosure, *, time, decision):
        for dimension in ('scope', 'profile'):
            self.event(disclosure, dimension=dimension, time=time, decision=decision)

    def work_permit(self, **kw):
        args = dict(disclosure=self.work, admission=self.admission, ledger=self.ledger,
            expected_head=self.ledger.head, actor_ref=self.actor, authentication_ref=self.auth, now=NOW)
        args.update(kw)
        return c.permit_work(**args)

    def current(self):
        return self.verifier(), self.ledger, self.ledger.head

    def release(self, **kw):
        args = dict(disclosure=self.final, work_disclosure=self.work, attempts=self.attempts,
            proofs=self.proofs, receipts=self.receipts, now=NOW, actor_ref=self.actor,
            authentication_ref=self.auth, load_current=self.current)
        args.update(kw)
        return c.release(**args)


def map_fixture(f):
    return s.map_run(admission=f.admission, attempts=f.attempts, proofs=f.proofs)


def partial_stage(f, index, lo, hi):
    """Positive synthetic mapping of a slice, keeping prospective duties intact."""
    t, p = f.attempts[index], f.proofs[index]
    roots = p.artifacts[:-1]
    pieces = [(a.artifact_id, lo if a.artifact_id == 'source' else 0,
               hi if a.artifact_id == 'source' else len(a.data)) for a in roots]
    prompt = b''.join(a.data[start:end] for a, (_, start, end) in zip(roots, pieces))
    entity = json.dumps(dict(model=t.submission.deployment.requested_model_tag,
                             prompt=prompt.decode(), stream=False)).encode()
    result = replace(t.submission.result, request_entity_digest=e.digest(entity))
    proof = replace(t.submission.round_trip_proof, request_entity_digest=e.digest(entity),
                    prepared_prompt_digest=e.digest(prompt), decoded_prompt_digest=e.digest(prompt))
    f.change_attempt(index, prepared_prompt=prompt, prepared_entity=entity, delivered_entity=entity,
                     decoded_prompt=prompt.decode(), result=result, round_trip_proof=proof)
    mappings, cursor = [], 0
    for aid, start, end in pieces:
        if start == end:
            continue
        mappings.append(v.Mapping(source=b2.region(aid, start, end),
                                   target=b2.region('submitted', cursor, cursor+end-start)))
        cursor += end-start
    trans = replace(p.transformations[0], mappings=tuple(mappings))
    p = replace(p, attempt_ref=f.attempts[index].integrity_digest,
                artifacts=(*roots, b2.artifact('submitted', prompt)), transformations=(trans,))
    proofs = list(f.proofs)
    proofs[index] = p
    f.proofs = tuple(proofs)
    f.remember(*f.proofs)


class MappingTests(unittest.TestCase):
    def test_full_overlap_original_snapshot_attempt_coordinates(self):
        f = Fixture()
        mapped = map_fixture(f)
        self.assertEqual(mapped.state, 'KNOWN')
        self.assertEqual(mapped.common_interface_submitted_subset, f.admission.scope.admitted_scope)
        for i, stage in enumerate(mapped.stages):
            self.assertEqual(stage.snapshot_ref, f.admission.run.snapshot.integrity_digest)
            self.assertEqual(stage.attempt_ref, f.attempts[i].integrity_digest)
            self.assertEqual(stage.attempt_id, f.attempts[i].binding.attempt_id)
            self.assertEqual(stage.known_omissions, ())

    def test_partial_overlap(self):
        f = Fixture()
        partial_stage(f, 0, 0, 9)
        partial_stage(f, 1, 5, f.n)
        mapped = map_fixture(f)
        self.assertEqual(mapped.common_interface_submitted_subset, (b2.region('source', 5, 9),))
        self.assertTrue(mapped.stages[0].known_omissions)
        self.assertNotEqual(mapped.stages[0].source_duty_status, S.SUBMISSION_VERIFIED)

    def test_disjoint(self):
        f = Fixture()
        partial_stage(f, 0, 0, 4)
        partial_stage(f, 1, 6, f.n)
        self.assertEqual(map_fixture(f).common_interface_submitted_subset, ())

    def test_empty_positive_chain(self):
        f = Fixture()
        partial_stage(f, 0, 0, 0)
        self.assertEqual(map_fixture(f).stages[0].state, 'KNOWN')
        self.assertEqual(map_fixture(f).common_interface_submitted_subset, ())

    def test_unknown_missing_proof(self):
        f = Fixture()
        f.proofs = (None, f.proofs[1])
        self.assertEqual(map_fixture(f).state, 'UNKNOWN')
        self.assertEqual(map_fixture(f).common_interface_submitted_subset, ())

    def test_conflicting_proof(self):
        f = Fixture()
        f.proofs = (replace(f.proofs[0], attempt_ref=f.ref('synthetic other attempt')), f.proofs[1])
        self.assertEqual(map_fixture(f).state, 'CONFLICTING')

    def test_unsupported_transform(self):
        f = Fixture()
        p = f.proofs[0]
        f.proofs = (replace(p, transformations=(replace(p.transformations[0], operation='summary'),)), f.proofs[1])
        self.assertEqual(map_fixture(f).state, 'UNSUPPORTED')

    def test_duplicate_and_wrong_snapshot_stage_conflicts(self):
        f = Fixture()
        mapped = map_fixture(f)
        for stages in ((mapped.stages[0],)*2,
                       (replace(mapped.stages[0], snapshot_ref=f.ref('different snapshot')), mapped.stages[1])):
            with self.subTest(stages=stages):
                self.assertEqual(s.intersect(f.admission.run, stages).state, 'CONFLICTING')

    def test_exclusions_do_not_prove_submission(self):
        f = b2.Fixture(narrow=True)
        mapped = s.map_run(admission=f.admission, attempts=f.attempts, proofs=(None, None))
        self.assertEqual(mapped.state, 'UNKNOWN')
        self.assertFalse(mapped.common_interface_submitted_subset)
        self.assertEqual(mapped.stages[0].known_omissions, f.admission.scope.original_scope)

    def test_context_and_upstream_separate(self):
        f = Fixture()
        # Keep valid bytes in the submitted artifact but label context/upstream
        # as literals, removing positive provenance for those duties.
        p = f.proofs[1]
        trans = p.transformations[0]
        maps = trans.mappings
        literals = tuple(v.Literal(target=m.target,
            data=p.artifacts[-1].data[m.target.start:m.target.end]) for m in maps[1:])
        f.proofs = (f.proofs[0], replace(p, transformations=(replace(trans, mappings=maps[:1], literals=literals),)))
        stage = map_fixture(f).stages[1]
        self.assertEqual(stage.interface_submitted_subset, f.admission.scope.admitted_scope)
        self.assertNotEqual(stage.context_duty_status, S.SUBMISSION_VERIFIED)
        self.assertNotEqual(stage.upstream_duty_status, S.SUBMISSION_VERIFIED)
        self.assertTrue(map_fixture(f).common_interface_submitted_subset)

    def test_missing_stage_is_unknown(self):
        f = Fixture()
        self.assertEqual(s.map_run(admission=f.admission, attempts=f.attempts[:1], proofs=f.proofs[:1]).state, 'UNKNOWN')

    def test_exact_copy_after_concatenation(self):
        f = Fixture()
        p = f.proofs[0]
        length = len(p.artifacts[-1].data)
        trans = v.Transformation(operation='exact-copy', inputs=('submitted',), output='copy',
            mappings=(v.Mapping(source=b2.region('submitted', 0, length),
                                target=b2.region('copy', 0, length)),), literals=(),
            actor_ref=f.ref('synthetic mapper'), evidence_ref=f.ref('synthetic copy evidence'))
        f.proofs = (replace(p, artifacts=(*p.artifacts, b2.artifact('copy', p.artifacts[-1].data)),
            transformations=(*p.transformations, trans), final_artifact_id='copy'), f.proofs[1])
        self.assertEqual(map_fixture(f).common_interface_submitted_subset, f.admission.scope.admitted_scope)

    def test_known_exclusions_retained_with_positive_submission(self):
        f = b2.Fixture(narrow=True)
        mapped = map_fixture(f)
        self.assertEqual(mapped.common_interface_submitted_subset, f.admission.scope.admitted_scope)
        self.assertEqual(mapped.stages[0].known_omissions, f.admission.scope.exclusions)

    def test_excluded_source_actually_submitted_is_a_conflict(self):
        f = b2.Fixture(narrow=True)
        full_length = len(f.admission.run.snapshot.source_bytes)
        partial_stage(f, 0, 0, full_length)
        mapped = map_fixture(f)
        self.assertEqual(mapped.state, 'CONFLICTING')
        self.assertEqual(mapped.stages[0].interface_submitted_subset, f.admission.scope.original_scope)
        self.assertEqual(mapped.stages[0].known_omissions, ())
        self.assertFalse(mapped.common_interface_submitted_subset)

    def test_common_cannot_be_forged(self):
        f = Fixture()
        mapped = map_fixture(f)
        with self.assertRaises(ValueError):
            replace(mapped, common_interface_submitted_subset=())


class ConsentTests(unittest.TestCase):
    def test_immutable_disclosure_and_a3(self):
        f = Fixture()
        with self.assertRaises(FrozenInstanceError):
            f.work.issued_at = 0
        self.assertEqual(f.work.limitation, a2.APPROVED_A3)
        self.assertEqual(f.final.policy_digest, '96b2b840e5a0ac5d32ec895ab1c5bcf61ed29d169f25721147e392c571ea0bb0')
        for field, value in (('issued_at', NOW+1), ('findings_limitations', 'synthetic changed limitations'),
                             ('report_digest', f.ref('synthetic new report'))):
            changed = replace(f.final, **{field: value})
            self.assertNotEqual(changed.integrity_digest, f.final.integrity_digest)
            with self.assertRaises(c.Held):
                f.release(disclosure=changed)

    def test_two_dimensions_each_decision(self):
        f = Fixture()
        for missing in range(4):
            events = list(f.ledger.events)
            events.pop(missing)
            ledger = c.ConsentLedger()
            for event in events:
                ledger = ledger.append(**{field.name: getattr(event, field.name) for field in fields(event)
                    if field.init and field.name not in ('sequence', 'previous_ref')})
            with self.subTest(missing=missing), self.assertRaises(c.Held):
                f.release(load_current=lambda: (f.verifier(), ledger, ledger.head))

    def test_prework_does_not_release(self):
        f = Fixture()
        f.ledger = c.ConsentLedger(events=f.ledger.events[:2])
        self.assertEqual(len(f.work_permit()), 2)
        with self.assertRaises(c.Held):
            f.release()

    def test_final_cannot_substitute_for_prework(self):
        f = Fixture()
        with self.assertRaises(c.Held):
            f.work_permit(disclosure=f.final)
        with self.assertRaises(c.Held):
            f.release(disclosure=f.work)

    def test_no_affirmative_default_revise_cancel_offered(self):
        self.assertIsNone(c.PRESELECTED_ACTION)
        self.assertIn('Revise submission', c.ACTIONS)
        self.assertIn('Cancel', c.ACTIONS)
        f = Fixture()
        with self.assertRaises(c.Held):
            f.work_permit(ledger=c.ConsentLedger(), expected_head=c.ConsentLedger().head)

    def test_revise_and_cancel_block_both(self):
        for action in ('revise', 'cancel'):
            f = Fixture()
            f.event(f.final, action=action)
            f.remember(f.ledger)
            with self.subTest(action=action):
                with self.assertRaises(c.Held): f.work_permit()
                with self.assertRaises(c.Held): f.release()

    def test_ambiguous_order_rejected(self):
        f = Fixture()
        for changes in ({'sequence': 0}, {'previous_ref': None}, {'occurred_at': START-20}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(f.ledger, events=(*f.ledger.events[:-1], replace(f.ledger.events[-1], **changes)))

    def test_wrong_actor_and_anchor(self):
        f = Fixture()
        for kw in (dict(actor_ref=f.ref('synthetic other actor')), dict(authentication_ref=f.ref('other mapping')),
                   dict(expected_head=c.ConsentLedger().head)):
            with self.subTest(kw=kw), self.assertRaises(c.Held):
                f.work_permit(**kw)

    def test_unique_latest_dimension_and_decision(self):
        f = Fixture()
        f.event(f.work, dimension='scope', decision=f.ref('different decision'))
        with self.assertRaises(c.Held): f.work_permit()
        f.event(replace(f.work, issued_at=NOW), dimension='profile', decision=f.ref('different decision'))
        with self.assertRaises(c.Held): f.work_permit()

    def test_future_action_blocked(self):
        f = Fixture()
        f.event(f.final, dimension='scope', time=NOW+1)
        with self.assertRaises(c.Held): f.work_permit()

    def test_w1_or_warning_actions_not_supported(self):
        f = Fixture()
        for action in ('audit_request', 'W1 consent', 'warning acknowledgement', 'standard approval'):
            with self.subTest(action=action), self.assertRaises(ValueError):
                f.event(f.work, action=action)

    def test_material_work_dimensions_record_invalidation(self):
        f = Fixture()
        changes = (
            dict(snapshot_ref=f.ref('synthetic changed snapshot')),
            dict(admitted_source_scope=(b2.region('source', 1, f.n),), proposed_source_scope=(b2.region('source', 1, f.n),)),
            dict(deployment=replace(f.work.deployment, weight_blob_digests=(f.ref('synthetic changed weights'),))),
            dict(deployment=replace(f.work.deployment, configuration_digest=f.ref('synthetic changed config'))),
            dict(observer=replace(f.work.observer, observer_id='synthetic changed observer same endpoint')),
            dict(operating_envelope_ref=f.ref('synthetic changed envelope'), deployment=replace(f.work.deployment,
                operating_envelope_ref=f.ref('synthetic changed envelope'))),
            dict(findings_limitations='synthetic material assurance limitation'),
        )
        for change in changes:
            with self.subTest(change=change):
                new = replace(f.work, **change)
                ledger = c.material_change(ledger=f.ledger, old=f.work, new=new, occurred_at=NOW,
                    actor_ref=f.actor, authentication_ref=f.auth, decision_ref=f.ref('synthetic invalidation'))
                event = ledger.events[-1]
                self.assertEqual(event.action, 'invalidate')
                self.assertEqual(event.occurred_at, NOW)
                self.assertTrue(event.reason.startswith('material change:'))
                self.assertEqual(event.replacement_disclosure_ref, new.integrity_digest)
                self.assertEqual(event.invalidated_grant_refs, tuple(g.integrity_digest for g in f.ledger.events))
                self.assertEqual(ledger.events[:-1], f.ledger.events)
                with self.assertRaises(c.Held): f.work_permit(ledger=ledger, expected_head=ledger.head)
                with self.assertRaises(c.Held): f.release(load_current=lambda: (f.verifier(), ledger, ledger.head))

    def test_result_change_invalidates_release_only(self):
        f = Fixture()
        new = replace(f.final, report_digest=f.ref('synthetic changed result report'))
        ledger = c.material_change(ledger=f.ledger, old=f.final, new=new, occurred_at=NOW,
            actor_ref=f.actor, authentication_ref=f.auth, decision_ref=f.ref('synthetic result change'))
        self.assertEqual(ledger.events[-1].invalidated_grant_refs,
                         tuple(g.integrity_digest for g in f.ledger.events[2:]))
        self.assertEqual(len(f.work_permit(ledger=ledger, expected_head=ledger.head)), 2)
        with self.assertRaises(c.Held): f.release(load_current=lambda: (f.verifier(), ledger, ledger.head))
        f.ledger = ledger
        f.authorize(new, time=NOW, decision=f.ref('synthetic renewed final decision'))
        f.remember(new, f.ledger)
        self.assertEqual(f.release(disclosure=new).disclosure, new)

    def test_replacement_work_requires_both_renewed_grants(self):
        f = Fixture()
        new = replace(f.work, issued_at=NOW)
        f.ledger = c.material_change(ledger=f.ledger, old=f.work, new=new, occurred_at=NOW,
            actor_ref=f.actor, authentication_ref=f.auth, decision_ref=f.ref('synthetic revision'))
        with self.assertRaises(c.Held): f.work_permit(disclosure=new)
        f.event(new, dimension='scope', decision=f.admission.scope.prework_ref)
        with self.assertRaises(c.Held): f.work_permit(disclosure=new)
        f.event(new, dimension='profile', decision=f.admission.scope.prework_ref)
        self.assertEqual(len(f.work_permit(disclosure=new)), 2)
        self.assertEqual(f.ledger.events[-1].disclosure_ref, new.integrity_digest)

    def test_unknown_standard_policy_and_shortened_a3_rejected(self):
        f = Fixture()
        for field, value in (('standard', 'synthetic other standard'), ('policy_digest', f.ref('other policy')),
                             ('limitation', 'shortened')):
            with self.subTest(field=field), self.assertRaises(ValueError):
                replace(f.work, **{field: value})


class ReleaseTests(unittest.TestCase):
    def test_positive_limited_release(self):
        f = Fixture()
        result = f.release()
        self.assertIn('LIMITED LOOPBACK ANALYSIS', result.claim)
        self.assertIn(a2.APPROVED_A3, result.claim)
        self.assertEqual(result.disclosure.completed_evidence.status, 'LBS_ACCEPTED')
        self.assertEqual(result.model_analyzed_subset, 'UNKNOWN')
        self.assertIsNone(result.downstream_preservation)
        self.assertEqual(result.disclosure.interface_submitted_subsets.model_analyzed_subset, 'UNKNOWN')
        self.assertIsNone(result.disclosure.interface_submitted_subsets.downstream_preservation)
        self.assertEqual(len(result.release_grant_refs), 2)

    def test_missing_stage(self):
        f = Fixture()
        with self.assertRaises(c.Held): f.release(attempts=f.attempts[:1], proofs=f.proofs[:1])

    def test_unresolved_required_context(self):
        f = Fixture()
        f.receipts = tuple(replace(r, state=GateState.UNKNOWN) if r.kind == 'context' else r for r in f.receipts)
        f.remember(*f.receipts)
        with self.assertRaises(c.Held): f.release()

    def test_empty_subset_withheld(self):
        f = Fixture()
        partial_stage(f, 0, 0, 0)
        with self.assertRaises(c.Held): f.release()

    def test_unknown_subset_withheld(self):
        f = Fixture()
        with self.assertRaises(c.Held): f.release(proofs=(None, f.proofs[1]))

    def test_failed_or_unattempted_stage(self):
        for changes in (dict(send_outcome='failure'), dict(fresh_invocation=False), dict(result=None)):
            f = Fixture()
            f.change_attempt(0, **changes)
            with self.subTest(changes=changes), self.assertRaises(c.Held): f.release()

    def test_missing_final_grant(self):
        f = Fixture()
        f.ledger = replace(f.ledger, events=f.ledger.events[:-1])
        with self.assertRaises(c.Held): f.release()

    def test_revoked_expired_qualification_or_observer(self):
        for mode in ('qualification', 'observer', 'expired'):
            f = Fixture()
            if mode == 'qualification':
                f.admission = replace(f.admission, qualification=replace(f.admission.qualification, revoked=True))
            elif mode == 'observer':
                f.admission = replace(f.admission, observer_revoked=True)
            with self.subTest(mode=mode), self.assertRaises(c.Held):
                f.release(now=NOW+101 if mode == 'expired' else NOW)

    def test_failed_pre_release_dependency_readback(self):
        f = Fixture()
        del f.blobs[f.admission.observer.trust_basis_ref]
        with self.assertRaises(c.Held): f.release()

    def test_new_disclosure_dependency_missing(self):
        f = Fixture()
        del f.blobs[f.final.report_digest]
        with self.assertRaises(c.Held): f.release()

    def test_recheck_refreshes_cancellation(self):
        f = Fixture()
        def current():
            f.event(f.final, action='cancel')
            return f.current()
        with self.assertRaises(c.Held): f.release(load_current=current)

    def test_cancellation_arriving_during_recheck_blocks_release(self):
        f = Fixture()
        calls = []
        def current():
            calls.append(True)
            if len(calls) == 2:
                f.event(f.final, action='cancel')
            return f.current()
        with self.assertRaises(c.Held): f.release(load_current=current)
        self.assertEqual(len(calls), 2)

    def test_independent_acceptance_missing(self):
        f = Fixture()
        f.receipts = tuple(r for r in f.receipts if r.kind != 'independent_acceptance')
        with self.assertRaises(c.Held): f.release()

    def test_expired_observer_withholds_work(self):
        f = Fixture()
        f.admission = replace(f.admission, observer_expires_at=NOW)
        with self.assertRaises(c.Held): f.work_permit()
        with self.assertRaises(c.Held): f.release()

    def test_failed_current_state_has_no_fallback(self):
        f = Fixture()
        for callback in (lambda: (_ for _ in ()).throw(KeyError('synthetic unavailable trust state')),
                         lambda: (True, f.ledger, f.ledger.head)):
            with self.subTest(callback=callback), self.assertRaises(c.Held): f.release(load_current=callback)

    def test_prework_cannot_retroactively_authorize(self):
        f = Fixture()
        ledger = c.ConsentLedger()
        for event in f.ledger.events:
            ledger = ledger.append(**{field.name: (START if field.name == 'occurred_at' and event.phase == 'work'
                else getattr(event, field.name)) for field in fields(event)
                if field.init and field.name not in ('sequence', 'previous_ref')})
        f.ledger = ledger
        f.remember(ledger)
        with self.assertRaises(c.Held): f.release()

    def test_changed_results_and_disclosure(self):
        f = Fixture()
        with self.assertRaises(c.Held):
            f.release(disclosure=replace(f.final, report_digest=f.ref('synthetic substituted report')))

    def test_tampering_blocked(self):
        f = Fixture()
        object.__setattr__(f.final, 'report_digest', f.ref('synthetic tampered report'))
        with self.assertRaises(c.Held): f.release()

    def test_import_and_w1_field_isolation(self):
        for module in (s, c):
            tree = ast.parse(inspect.getsource(module))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    self.assertTrue(node.level > 0 or node.module in ('dataclasses', 'enum'))
                if isinstance(node, ast.Import):
                    self.fail('unexpected import: ' + ast.dump(node))
                if isinstance(node, ast.Attribute):
                    self.assertNotIn(node.attr, ('_subset', 'authorized', 'analyzed_subset'))
        result = Fixture().release()
        self.assertFalse(hasattr(result, 'analyzed_subset'))
        self.assertFalse(hasattr(result.disclosure, 'analyzed_subset'))


if __name__ == '__main__':
    unittest.main()
