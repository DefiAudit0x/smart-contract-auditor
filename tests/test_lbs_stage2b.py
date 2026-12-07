"""Offline synthetic authorities and fixtures. No real qualification is issued."""
import ast
from dataclasses import FrozenInstanceError, fields, replace
import inspect
import json
import unittest
from unittest.mock import patch

from tests import test_lbs_stage2a as a2
from w1.lbs import evidence as e
from w1.lbs import verifier as v
from w1.lbs import registry as reg
from w1.lbs.outcomes import StageStatus as S, GateState, GateName

NOW = 1796601601  # 2026-12-07T00:00:01Z
START = NOW - 1


def artifact(name, data):
    return v.Artifact(artifact_id=name, data=data, data_digest=e.digest(data))


def region(name, start, end):
    return v.Region(artifact_id=name, start=start, end=end)


class Fixture:
    def __init__(self, *, narrow=False, variant='synthetic single-upload Solidity UTF-8', source_bytes=None):
        self.blobs = {}
        def ref(label):
            data = ('offline synthetic fixture: ' + label).encode()
            self.blobs[e.digest(data)] = data
            return e.digest(data)
        self.ref = ref
        with patch.object(a2, 'ref', ref):
            base = a2.fixture()
        source = artifact('source', source_bytes if source_bytes is not None else base.binding.stage.run.snapshot.source_bytes)
        context = artifact('context', b'required context')
        n = len(source.data) // 2 if narrow else len(source.data)
        self.n = n
        src, ctx = region('source', 0, n), region('context', 0, len(context.data))
        plans = []
        for stage in ('audit', 'validation'):
            duties = [v.Obligation(obligation_ref=ref('source obligation'), kind='source', region=src, producing_stage=None),
                      v.Obligation(obligation_ref=ref('context'), kind='context', region=ctx, producing_stage=None)]
            if stage == 'validation':
                duties.append(v.Obligation(obligation_ref=ref('upstream'), kind='upstream', region=None, producing_stage='audit'))
            plans.append(v.StagePlan(stage_id=stage, duty_ref=ref('duty ' + stage), obligations=tuple(duties)))
        scope = v.Scope(inventory=(source, context), original_scope=(region('source', 0, len(source.data)),),
            admitted_scope=(src,), exclusions=(region('source', n, len(source.data)),) if narrow else (),
            exclusion_reason_refs=(ref('prospective exclusion'),) if narrow else (), plans=tuple(plans),
            declared_at=START-10, prework_ref=base.prework_election_ref)
        run = replace(base.binding.stage.run, snapshot=replace(base.binding.stage.run.snapshot, source_bytes=source.data))
        q = v.Qualification(qualification_ref=base.submission.deployment.qualification_ref,
            owner_approval_ref=ref('owner qualification'), variant=variant, run_ref=run.integrity_digest,
            deployment_ref=base.submission.deployment.integrity_digest,
            observer_ref=base.submission.observer.integrity_digest, scope_ref=scope.integrity_digest,
            effective_from=START-100, expires_at=NOW+100, revoked=False)
        self.admission = v.Admission(evaluator_version=v.EVALUATOR_VERSION, approval_ref=run.admission_ref,
            run=run, qualification=q, observer=base.submission.observer, deployment=base.submission.deployment,
            scope=scope, observer_effective_from=START-100, observer_expires_at=NOW+100, observer_revoked=False)
        self.attempts, self.proofs = [], []
        for index, plan in enumerate(plans):
            stage = e.Stage(stage_id=plan.stage_id, run=run, duty_ref=plan.duty_ref,
                            obligations=tuple(o.obligation_ref for o in plan.obligations))
            binding = e.Binding(stage=stage, attempt_id='synthetic-' + plan.stage_id)
            prompt = source.data[:n] + context.data
            roots = [source, context]
            if index:
                report = self.attempts[0].submission.result.result_text.encode()
                roots.append(artifact('upstream:audit', report))
                prompt += report
            conn = replace(base.submission.connection, binding=binding)
            entity = json.dumps(dict(model=base.submission.deployment.requested_model_tag,
                                    prompt=prompt.decode(), stream=False)).encode()
            result = replace(base.submission.result, binding=binding, request_entity_digest=e.digest(entity),
                             connection_ref=conn.integrity_digest)
            proof = e.RoundTripProof(binding=binding, request_entity_digest=e.digest(entity),
                prepared_prompt_digest=e.digest(prompt), decoded_prompt_digest=e.digest(prompt),
                requested_model_tag=base.submission.deployment.requested_model_tag,
                raw_response_digest=result.raw_response_digest, result_text_digest=result.result_text_digest)
            sub = replace(base.submission, binding=binding, connection=conn, prepared_prompt=prompt,
                          prepared_entity=entity, delivered_entity=entity, decoded_prompt=prompt.decode(),
                          result=result, round_trip_proof=proof)
            first = replace(base.history[0], binding=binding)
            last = replace(base.history[1], binding=binding, previous_ref=first.integrity_digest)
            attempt = replace(base, binding=binding, submission=sub, history=(first, last))
            output = artifact('submitted', prompt)
            mappings, cursor = [], 0
            for root in roots:
                length = n if root.artifact_id == 'source' else len(root.data)
                mappings.append(v.Mapping(source=region(root.artifact_id, 0, length),
                    target=region('submitted', cursor, cursor+length)))
                cursor += length
            trans = v.Transformation(operation='concatenate', inputs=tuple(r.artifact_id for r in roots),
                output='submitted', mappings=tuple(mappings), literals=(), actor_ref=ref('mapper'), evidence_ref=ref('mapping'))
            evidence = v.RegionEvidence(attempt_ref=attempt.integrity_digest, scope_ref=scope.integrity_digest,
                artifacts=(*roots, output), transformations=(trans,), final_artifact_id='submitted')
            self.attempts.append(attempt)
            self.proofs.append(evidence)
        self.attempts, self.proofs = tuple(self.attempts), tuple(self.proofs)
        self.receipts = self.make_receipts()
        self.remember(self.admission, *self.attempts, *self.proofs, *self.receipts)

    def remember(self, *records):
        def walk(obj):
            if isinstance(obj, e.Record):
                self.blobs[obj.content_digest()] = json.dumps(e._canonical(obj), sort_keys=True,
                    separators=(',', ':'), ensure_ascii=True).encode('ascii')
                for field in fields(obj):
                    walk(getattr(obj, field.name))
            elif isinstance(obj, tuple):
                for item in obj:
                    walk(item)
            elif isinstance(obj, bytes):
                self.blobs[e.digest(obj)] = obj
            elif isinstance(obj, str):
                self.blobs[e.digest(obj.encode())] = obj.encode()
        for record in records:
            walk(record)

    def make_receipts(self):
        receipts = []
        for t in self.attempts:
            observed = dict(connection=t.submission.connection.integrity_digest,
                deployment=t.submission.deployment.integrity_digest,
                envelope=t.submission.deployment.operating_envelope_ref,
                context=t.binding.stage.integrity_digest,
                completion=t.submission.result.integrity_digest if t.submission.result else self.ref('missing result'),
                governance=t.integrity_digest, independent_acceptance=t.integrity_digest)
            for kind, obj in observed.items():
                receipts.append(v.ReviewReceipt(kind=kind, subject_ref=t.integrity_digest, observed_ref=obj,
                    authority_ref=self.ref('independent operator reviewer'), evidence_ref=self.ref('review ' + kind),
                    state=GateState.PASS, invoked_at=START, reviewed_at=START, expires_at=NOW+50, revoked=False))
        return tuple(receipts)

    def verifier(self, **changes):
        kwargs = dict(approved_standard=e.STANDARD, evaluator_version=v.EVALUATOR_VERSION,
            run_identity=self.admission.run.integrity_digest, admission=self.admission,
            trusted_admission_ref=self.admission.integrity_digest, review_authority_ref=self.ref('independent operator reviewer'),
            trusted_receipt_refs=tuple(r.integrity_digest for r in self.receipts), read_blob=self.blobs.__getitem__)
        kwargs.update(changes)
        return v.LBSVerifier(**kwargs)

    def evaluate(self, **changes):
        kwargs = dict(attempts=self.attempts, region_evidence=self.proofs, receipts=self.receipts, now=NOW)
        kwargs.update(changes)
        return self.verifier().evaluate(**kwargs)

    def change_attempt(self, index, **submission_changes):
        attempts = list(self.attempts)
        attempts[index] = replace(attempts[index], submission=replace(attempts[index].submission, **submission_changes))
        self.attempts = tuple(attempts)
        self.proofs = tuple(replace(p, attempt_ref=t.integrity_digest) for p, t in zip(self.proofs, self.attempts))
        self.receipts = self.make_receipts()
        self.remember(*self.attempts, *self.proofs, *self.receipts)


class AdmissionTests(unittest.TestCase):
    def test_valid_admission_and_complete_two_stage_acceptance(self):
        f = Fixture()
        decision = f.evaluate()
        self.assertEqual(decision.status, 'LBS_ACCEPTED', decision.observations)
        self.assertEqual(decision.boundary_statuses, (S.SUBMISSION_VERIFIED,)*2)

    def test_explicit_standard_and_evaluator_required(self):
        f = Fixture()
        for key, value in (('approved_standard', None), ('approved_standard', 'W1'),
                           ('approved_standard', 'LBS-2.0.0'), ('evaluator_version', 'unknown')):
            with self.subTest(key=key, value=value), self.assertRaises(v.AdmissionError):
                f.verifier(**{key: value})

    def test_unknown_evidence_schema_verifier_policy_and_mixed_records(self):
        for field, value in (('evidence_version', 'new'), ('schema_version', 'new'),
                             ('verifier_version', 'new'), ('policy_digest', '0'*64), ('standard', 'W1')):
            f = Fixture()
            object.__setattr__(f.attempts[1].submission.connection, field, value)
            with self.subTest(field=field), self.assertRaises(v.AdmissionError):
                f.evaluate()

    def test_policy_and_missing_qualification_reject_at_construction(self):
        f = Fixture()
        for field, value in (('policy_digest', '0'*64), ('qualification_ref', ''), ('qualification_ref', 'UNKNOWN')):
            with self.subTest(field=field), self.assertRaises(ValueError):
                replace(f.admission.qualification, **{field: value})

    def test_revoked_and_expired_authorities(self):
        for changes in ({'observer_revoked': True}, {'qualification': replace(Fixture().admission.qualification, revoked=True)},
                        {'observer_expires_at': START}, {'observer_effective_from': NOW+1}):
            f = Fixture()
            f.admission = replace(f.admission, **changes)
            with self.subTest(changes=changes), self.assertRaises(v.AdmissionError):
                f.evaluate()
        f = Fixture()
        with self.assertRaises(v.AdmissionError):
            f.evaluate(now=NOW+101)

    def test_out_of_scope_run_deployment_and_duties(self):
        f = Fixture()
        with self.assertRaises(v.AdmissionError):
            f.verifier(run_identity=f.ref('other run'))
        for changes in ({'deployment': replace(f.attempts[0].submission.deployment, deployment_id='other')},
                        {'observer': replace(f.attempts[0].submission.observer, observer_id='other')}):
            f = Fixture()
            f.change_attempt(0, **changes)
            with self.assertRaises(v.AdmissionError):
                f.evaluate()

    def test_no_fallback_or_legacy_imports(self):
        for module in (v, reg):
            tree = ast.parse(inspect.getsource(module))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    self.assertTrue(node.level or node.module in ('dataclasses', 'datetime'), node.module)
            self.assertFalse(any('fallback' in name.lower() for name in vars(module)))
        with self.assertRaises(v.AdmissionError):
            Fixture().verifier(approved_standard='')


class EvidenceTests(unittest.TestCase):
    def test_valid_stage2a_submission_still_checks(self):
        from w1.lbs.outcomes import check_submission
        self.assertEqual(check_submission(a2.fixture()).status, S.SUBMISSION_VERIFIED)
        self.assertEqual(Fixture().evaluate().status, 'LBS_ACCEPTED')

    def test_tampered_embedded_and_stored_artifact(self):
        f = Fixture()
        object.__setattr__(f.attempts[0].submission.result, 'raw_response', b'tampered')
        d = f.evaluate()
        self.assertEqual(d.stage_statuses[0], S.MISMATCH)
        self.assertEqual(d.status, 'LBS_NOT_ACCEPTED')
        f = Fixture()
        f.blobs[f.admission.deployment.manifest_digest] = b'tampered stored bytes'
        d = f.evaluate()
        self.assertEqual(next(g.state for g in d.gates if g.name is GateName.INTEGRITY), GateState.FAIL)
        self.assertEqual(d.status, 'LBS_NOT_ACCEPTED')

    def test_forged_round_trip_is_mismatch(self):
        f = Fixture()
        proof = replace(f.attempts[0].submission.round_trip_proof, raw_response_digest=f.ref('forged'))
        f.change_attempt(0, round_trip_proof=proof)
        self.assertEqual(f.evaluate().stage_statuses[0], S.MISMATCH)

    def test_missing_proof_is_inconclusive(self):
        f = Fixture()
        f.change_attempt(0, round_trip_proof=None)
        self.assertEqual(f.evaluate().stage_statuses[0], S.INCONCLUSIVE)

    def test_missing_readback_prevents_acceptance(self):
        f = Fixture()
        del f.blobs[f.admission.observer.trust_basis_ref]
        self.assertEqual(f.evaluate().status, 'LBS_NOT_ACCEPTED')

    def test_untrusted_missing_revoked_wrong_subject_and_wrong_object_receipts(self):
        for mode in ('missing', 'untrusted', 'revoked', 'object', 'scope', 'expired', 'future', 'duplicate'):
            f = Fixture()
            receipts = list(f.receipts)
            r = receipts[0]
            if mode == 'missing': receipts.pop(0)
            elif mode == 'revoked': receipts[0] = replace(r, revoked=True)
            elif mode == 'object': receipts[0] = replace(r, observed_ref=f.ref('health check'))
            elif mode == 'scope': receipts[0] = replace(r, subject_ref=f.ref('other attempt'))
            elif mode == 'expired': receipts[0] = replace(r, expires_at=NOW)
            elif mode == 'future': receipts[0] = replace(r, reviewed_at=NOW+1)
            elif mode == 'untrusted': receipts[0] = replace(r, authority_ref=f.ref('untrusted'))
            elif mode == 'duplicate': receipts.append(r)
            # Install modified digest as trusted except for untrusted-authority case:
            # validity and exact subject/object checks still must independently fail.
            f.receipts = tuple(receipts)
            f.remember(*receipts)
            with self.subTest(mode=mode):
                self.assertEqual(f.evaluate().boundary_statuses[0], S.INCONCLUSIVE)

    def test_no_receipts_is_inconclusive(self):
        f = Fixture()
        self.assertEqual(f.evaluate(receipts=()).status, 'LBS_NOT_ACCEPTED')

    def test_completion_and_context_are_independent(self):
        for kind in ('completion', 'context', 'governance', 'independent_acceptance'):
            f = Fixture()
            f.receipts = tuple(replace(r, state=GateState.UNKNOWN) if r.kind == kind else r for r in f.receipts)
            f.remember(*f.receipts)
            d = f.evaluate()
            self.assertEqual(d.boundary_statuses, (S.SUBMISSION_VERIFIED,)*2)
            self.assertEqual(d.status, 'LBS_NOT_ACCEPTED')

    def test_cache_not_fresh_submission(self):
        f = Fixture()
        f.change_attempt(0, fresh_invocation=False)
        self.assertEqual(f.evaluate().stage_statuses[0], S.INCONCLUSIVE)

    def test_retained_retry_attempts_require_readback_and_same_chain(self):
        f = Fixture()
        current = f.attempts[0]
        # A distinct failed attempt is preserved, not relabelled as success.
        binding = replace(current.binding, attempt_id='prior-failed-attempt')
        connection = replace(current.submission.connection, binding=binding)
        sub = replace(current.submission, binding=binding, connection=connection,
                      result=None, round_trip_proof=None, send_outcome='failure')
        first = replace(current.history[0], binding=binding)
        failed = replace(current.history[-1], binding=binding, kind='failure', previous_ref=first.integrity_digest)
        prior = replace(current, binding=binding, submission=sub, history=(first, failed))
        retry = replace(current.history[-1], kind='retry', prior_attempt_ref=prior.integrity_digest)
        completed = replace(current.history[-1], sequence=2, previous_ref=retry.integrity_digest)
        current = replace(current, history=(current.history[0], retry, completed),
                          retained_attempt_refs=(prior.integrity_digest,))
        f.attempts = (current, f.attempts[1])
        f.proofs = (replace(f.proofs[0], attempt_ref=current.integrity_digest), f.proofs[1])
        f.receipts = f.make_receipts()
        f.remember(prior, *f.attempts, *f.proofs, *f.receipts)
        self.assertEqual(f.evaluate().status, 'LBS_NOT_ACCEPTED')
        self.assertEqual(f.evaluate(retained_attempts=(prior,)).status, 'LBS_ACCEPTED')
        object.__setattr__(prior.submission, 'send_outcome', 'complete')
        self.assertEqual(f.evaluate(retained_attempts=(prior,)).status, 'LBS_NOT_ACCEPTED')

    def test_uninstalled_receipt_digest_does_not_establish_authority(self):
        f = Fixture()
        verifier = f.verifier(trusted_receipt_refs=())
        d = verifier.evaluate(attempts=f.attempts, region_evidence=f.proofs, receipts=f.receipts, now=NOW)
        self.assertEqual(d.status, 'LBS_NOT_ACCEPTED')

    def test_history_times_are_independent_of_sequence_numbers(self):
        f = Fixture()
        t = f.attempts[0]
        # Hash-valid history with a future completion is unsupported.
        end = replace(t.history[-1], occurred_at='2026-12-08T00:00:00Z')
        t = replace(t, history=(t.history[0], end))
        f.attempts = (t, f.attempts[1])
        f.proofs = (replace(f.proofs[0], attempt_ref=t.integrity_digest), f.proofs[1])
        f.receipts = f.make_receipts()
        f.remember(*f.attempts, *f.proofs, *f.receipts)
        self.assertEqual(f.evaluate().status, 'LBS_NOT_ACCEPTED')


class ReconciliationTests(unittest.TestCase):
    def test_unicode_uses_full_utf8_byte_coordinates(self):
        f = Fixture(source_bytes='// λ\r\ncontract C {}\n'.encode('utf-8'))
        self.assertEqual(f.evaluate().status, 'LBS_ACCEPTED')
        self.assertEqual(f.admission.scope.admitted_scope[0].end, len(f.admission.run.snapshot.source_bytes))
        with self.assertRaises(UnicodeError):
            Fixture(source_bytes=b'\xffnot strict UTF-8')

    def test_exact_copy_and_concatenate(self):
        f = Fixture()
        p = f.proofs[0]
        t = v.Transformation(operation='exact-copy', inputs=('submitted',), output='copy',
            mappings=(v.Mapping(source=region('submitted', 0, len(p.artifacts[-1].data)),
                                target=region('copy', 0, len(p.artifacts[-1].data))),), literals=(),
            actor_ref=f.ref('mapper'), evidence_ref=f.ref('mapping'))
        p = replace(p, artifacts=(*p.artifacts, artifact('copy', p.artifacts[-1].data)),
                    transformations=(*p.transformations, t), final_artifact_id='copy')
        f.remember(p)
        self.assertEqual(f.evaluate(region_evidence=(p, f.proofs[1])).status, 'LBS_ACCEPTED')

    def test_unsupported_transformation_is_inconclusive(self):
        f = Fixture()
        p = f.proofs[0]
        p = replace(p, transformations=(replace(p.transformations[0], operation='summary'),))
        f.remember(p)
        self.assertEqual(f.evaluate(region_evidence=(p, f.proofs[1])).stage_statuses[0], S.INCONCLUSIVE)

    def test_demonstrated_region_loss(self):
        f = Fixture()
        # A fully mapped, valid submission omits required source from its chain.
        t = f.attempts[0]
        prompt = b'required context'
        entity = json.dumps(dict(model=t.submission.deployment.requested_model_tag, prompt=prompt.decode(), stream=False)).encode()
        result = replace(t.submission.result, request_entity_digest=e.digest(entity))
        proof = replace(t.submission.round_trip_proof, request_entity_digest=e.digest(entity),
                        prepared_prompt_digest=e.digest(prompt), decoded_prompt_digest=e.digest(prompt))
        f.change_attempt(0, prepared_prompt=prompt, prepared_entity=entity, delivered_entity=entity,
                         decoded_prompt=prompt.decode(), result=result, round_trip_proof=proof)
        p = f.proofs[0]
        transform = replace(p.transformations[0], inputs=('context',), mappings=(v.Mapping(
            source=region('context', 0, len(prompt)), target=region('submitted', 0, len(prompt))),))
        p = replace(p, artifacts=(*p.artifacts[:-1], artifact('submitted', prompt)), transformations=(transform,))
        f.remember(p)
        self.assertEqual(f.evaluate(region_evidence=(p, f.proofs[1])).stage_statuses[0], S.MISMATCH)

    def test_scope_cannot_shrink_after_failure(self):
        f = Fixture()
        narrow = Fixture(narrow=True)
        self.assertEqual(narrow.evaluate().status, 'LBS_ACCEPTED')
        self.assertNotEqual(f.admission.scope.integrity_digest, narrow.admission.scope.integrity_digest)
        p = replace(f.proofs[0], scope_ref=narrow.admission.scope.integrity_digest)
        f.remember(narrow.admission.scope, p)
        self.assertEqual(f.evaluate(region_evidence=(p, f.proofs[1])).stage_statuses[0], S.MISMATCH)
        with self.assertRaises(ValueError):
            replace(f.admission.scope, admitted_scope=narrow.admission.scope.admitted_scope)

    def test_declared_after_invocation_fails_closed(self):
        f = Fixture()
        scope = replace(f.admission.scope, declared_at=NOW)
        q = replace(f.admission.qualification, scope_ref=scope.integrity_digest)
        f.admission = replace(f.admission, scope=scope, qualification=q)
        f.remember(f.admission)
        self.assertEqual(f.evaluate().status, 'LBS_NOT_ACCEPTED')

    def test_upstream_must_be_complete_report_not_prefix(self):
        f = Fixture()
        p = f.proofs[1]
        upstream = p.artifacts[-2]
        p = replace(p, artifacts=(*p.artifacts[:-2], artifact(upstream.artifact_id, upstream.data[:2]), p.artifacts[-1]))
        f.remember(p)
        self.assertEqual(f.evaluate(region_evidence=(f.proofs[0], p)).stage_statuses[1], S.MISMATCH)

    def test_missing_regions_and_output_gaps_are_unknown(self):
        f = Fixture()
        self.assertEqual(f.evaluate(region_evidence=(None, f.proofs[1])).stage_statuses[0], S.INCONCLUSIVE)
        p = f.proofs[0]
        p = replace(p, transformations=(replace(p.transformations[0], mappings=p.transformations[0].mappings[:1]),))
        f.remember(p)
        self.assertEqual(f.evaluate(region_evidence=(p, f.proofs[1])).stage_statuses[0], S.INCONCLUSIVE)


class RegistryTests(unittest.TestCase):
    def setup_registry(self):
        f = Fixture()
        d = f.evaluate()
        r = reg.LBSRegistry(registry_version=reg.REGISTRY_VERSION,
            acceptance_list_version=reg.ACCEPTANCE_LIST_VERSION, registry_id='lbs:synthetic-registry',
            acceptance_list_id='lbs:synthetic-list', authority_ref=f.ref('registry authority'),
            trusted_verification_refs=(d.integrity_digest,), events=())
        self.query = dict(standard=e.STANDARD, policy_digest=e.POLICY_DIGEST,
            qualification_ref=d.qualification_ref, run_ref=d.run_ref, variant=d.variant, now=NOW)
        return f, d, r

    def test_append_only_history_and_withdrawal(self):
        f, d, empty = self.setup_registry()
        r = empty.record(d, occurred_at=NOW, reason_ref=f.ref('acceptance'))
        self.assertEqual(empty.events, ())
        self.assertTrue(r.accepted(**self.query))
        withdrawn = r.withdraw(r.events[0].integrity_digest, occurred_at=NOW+1,
            reason_ref=f.ref('revoked authority'), revocation_status='revoked')
        self.assertEqual(withdrawn.events[:1], r.events)
        self.assertEqual(withdrawn.events[-1].status, 'WITHDRAWN')
        self.assertFalse(withdrawn.accepted(**self.query))
        self.assertEqual(withdrawn.events[0].decision.limitation, a2.APPROVED_A3)
        with self.assertRaises(FrozenInstanceError):
            r.events = ()

    def test_integrity_codec_anchor_and_tampering(self):
        f, d, r = self.setup_registry()
        r = r.record(d, occurred_at=NOW, reason_ref=f.ref('acceptance'))
        kwargs = dict(expected_head=r.head, expected_registry_id=r.registry_id,
            expected_acceptance_list_id=r.acceptance_list_id, expected_authority_ref=r.authority_ref,
            trusted_verification_refs=r.trusted_verification_refs)
        self.assertEqual(reg.LBSRegistry.from_bytes(r.to_bytes(), **kwargs), r)
        obj = json.loads(r.to_bytes())
        obj['registry']['events'] = []
        with self.assertRaises(ValueError):
            reg.LBSRegistry.from_bytes(json.dumps(obj).encode(), **kwargs)
        object.__setattr__(r.events[0], 'reason_ref', f.ref('tamper'))
        with self.assertRaises(ValueError):
            r.accepted(**self.query)

    def test_variants_and_exact_qualification_run_standard(self):
        f, d, r = self.setup_registry()
        r = r.record(d, occurred_at=NOW, reason_ref=f.ref('acceptance'))
        for key, value in (('variant', 'other variant'), ('standard', 'W1'),
                           ('qualification_ref', f.ref('other qualification')), ('run_ref', f.ref('other run')),
                           ('policy_digest', f.ref('other policy')), ('now', NOW+100)):
            query = dict(self.query, **{key: value})
            with self.subTest(key=key):
                self.assertFalse(r.accepted(**query))

    def test_expiry_recorded_as_withdrawal(self):
        f, d, r = self.setup_registry()
        r = r.record(d, occurred_at=NOW, reason_ref=f.ref('acceptance'))
        r = r.withdraw(r.events[0].integrity_digest, occurred_at=NOW+100,
                       reason_ref=f.ref('expired'), revocation_status='expired')
        self.assertEqual(len(r.events), 2)
        self.assertFalse(r.accepted(**dict(self.query, now=NOW+100)))

    def test_reject_w1_namespaces_and_stage2a_checklists(self):
        f, d, r = self.setup_registry()
        for field in ('registry_id', 'acceptance_list_id'):
            with self.assertRaises(ValueError):
                replace(r, **{field: 'W1-operational'})
        with self.assertRaises(ValueError):
            r.record(a2.accepted(), occurred_at=NOW, reason_ref=f.ref('foreign'))
        with self.assertRaises(ValueError):
            reg.LBSRegistry.from_bytes(b'{"namespace":"w1"}', expected_head=r.head,
                expected_registry_id=r.registry_id, expected_acceptance_list_id=r.acceptance_list_id,
                expected_authority_ref=r.authority_ref, trusted_verification_refs=r.trusted_verification_refs)

    def test_w1_record_writer_and_decoder_refuse_lbs_types(self):
        # Read-only use of legacy codecs, exclusively in this isolation test.
        # Calling the writer unbound proves rejection occurs before any I/O.
        from w1.store import LocalEvidenceStore, _decode_record, IntegrityError
        f, d, r = self.setup_registry()
        for record in (d, r):
            with self.assertRaises(TypeError):
                LocalEvidenceStore.put_record(None, record)
            with self.assertRaises(IntegrityError):
                _decode_record(v._encode(record))

    def test_negative_verification_never_counts_accepted(self):
        f, _, r = self.setup_registry()
        f.change_attempt(0, fresh_invocation=False)
        d = f.evaluate()
        r = replace(r, trusted_verification_refs=(d.integrity_digest,))
        r = r.record(d, occurred_at=NOW, reason_ref=f.ref('negative evaluation'))
        self.assertFalse(r.accepted(**self.query))

    def test_untrusted_decision_root_rejected(self):
        f, d, r = self.setup_registry()
        with self.assertRaises(ValueError):
            replace(r, trusted_verification_refs=()).record(d, occurred_at=NOW, reason_ref=f.ref('reason'))

    def test_withdrawal_cannot_be_bypassed_by_reappending(self):
        f, d, r = self.setup_registry()
        r = r.record(d, occurred_at=NOW, reason_ref=f.ref('acceptance'))
        with self.assertRaises(ValueError):
            r.record(d, occurred_at=NOW, reason_ref=f.ref('duplicate'))
        r = r.withdraw(r.events[0].integrity_digest, occurred_at=NOW,
                       reason_ref=f.ref('revoked'), revocation_status='revoked')
        new_decision = replace(d, evaluated_at=NOW+1)
        r = replace(r, trusted_verification_refs=(*r.trusted_verification_refs, new_decision.integrity_digest))
        with self.assertRaises(ValueError):
            r.record(new_decision, occurred_at=NOW+1, reason_ref=f.ref('reaccept'))


class CodecTests(unittest.TestCase):
    def test_verbatim_a3_identity_observations_unknowns_in_all_purposes(self):
        d = Fixture().evaluate()
        self.assertEqual(d.limitation, a2.APPROVED_A3)
        for purpose in ('decision', 'acceptance', 'disclosure', 'delivery-envelope', 'export'):
            encoded = v.encode_record(d, purpose=purpose)
            decoded = v.decode_record(encoded, purpose=purpose)
            self.assertEqual(d, decoded)
            self.assertEqual(decoded.limitation, a2.APPROVED_A3)
            self.assertEqual(decoded.unknowns, d.unknowns)
            self.assertEqual(decoded.observations, d.observations)
        obj = json.loads(v.encode_record(d, purpose='export'))
        obj['record']['fields']['limitation'] = 'shortened'
        with self.assertRaises(ValueError):
            v.decode_record(json.dumps(obj).encode(), purpose='export')

    def test_unknown_codec_and_mixed_standard_rejected(self):
        d = Fixture().evaluate()
        for key, value in (('namespace', 'w1'), ('codec', 'future'), ('purpose', 'delivery-envelope')):
            obj = json.loads(v.encode_record(d, purpose='export'))
            obj[key] = value
            with self.assertRaises(ValueError):
                v.decode_record(json.dumps(obj).encode(), purpose='export')

    def test_missing_standard_and_nested_version_rejected(self):
        d = Fixture().evaluate()
        obj = json.loads(v.encode_record(d, purpose='export'))
        del obj['record']['fields']['standard']
        with self.assertRaises(ValueError):
            v.decode_record(json.dumps(obj).encode(), purpose='export')
        obj = json.loads(v.encode_record(d, purpose='export'))
        obj['record']['fields']['actual_observations'][0]['fields']['schema_version'] = 'future'
        with self.assertRaises(ValueError):
            v.decode_record(json.dumps(obj).encode(), purpose='export')


if __name__ == '__main__':
    unittest.main()
