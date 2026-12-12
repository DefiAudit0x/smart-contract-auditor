"""Offline synthetic test fixtures only; no identities here are qualifications."""
import ast
from dataclasses import FrozenInstanceError, fields, replace
import inspect
import json
from pathlib import Path
import tempfile
import threading
import unittest
from tests import test_lbs_stage2a as a2
from tests import test_lbs_stage2c as c2
from w1.lbs import evidence as e
from w1.lbs import consent as c
from w1.lbs import qualification as qmod
from w1.lbs import revocation as r
from w1.lbs import store as st
from w1.lbs import ingest as ing
from w1.lbs import delivery as dl
from w1.lbs import export as ex

NOW = c2.NOW


class Fixture(c2.Fixture):
    """All identities, approvals, keys and observed facts are synthetic fixtures."""
    def __init__(self, directory):
        super().__init__()
        a = self.admission
        self.q = qmod.QualificationRecord(qualification_id='lbs:test:qualification',
            qualification_ref=a.qualification.qualification_ref, issuer_id='lbs:test:owner',
            issuer_decision_ref=a.qualification.owner_approval_ref,
            supporting_evidence_refs=(self.ref('synthetic qualification evidence'),),
            deployment_ref=a.deployment.integrity_digest, observer_ref=a.observer.integrity_digest,
            preparation_ref=self.ref('synthetic preparation'), configuration_digest=a.deployment.configuration_digest,
            service_scope_ref=a.scope.integrity_digest, operating_envelope_ref=a.deployment.operating_envelope_ref,
            endpoint_ref=self.ref('synthetic endpoint/process identity'), run_ref=a.run.integrity_digest,
            variant=a.qualification.variant, effective_from=a.qualification.effective_from,
            expires_at=a.qualification.expires_at, revocation_rules_ref=self.ref('synthetic revocation rules'))
        self.observed = r.ObservedIdentity(**{f.name: getattr(self.q, f.name)
            for f in fields(r.ObservedIdentity) if f.init and f.name in (
                'deployment_ref', 'observer_ref', 'preparation_ref', 'configuration_digest',
                'operating_envelope_ref', 'endpoint_ref')})
        self.authority = r.IssuerAuthority(issuer_id=self.q.issuer_id,
            approval_ref=self.ref('synthetic issuer authentication approval'),
            qualified_record_refs=(self.q.integrity_digest,), effective_from=c2.START-200,
            expires_at=NOW+200, revoked=False)
        self.authorities = {self.authority.issuer_id: self.authority}
        self.keys = {self.authority.issuer_id: b'synthetic fixture secret key only!' * 2}
        self.log_id = 'lbs:test:revocations'
        self.store = st.FileStore(directory, store_id='lbs:test:store')
        self.store.initialize()
        self.persist(self.q, 'lbs:test:q')
        for i, event in enumerate(self.ledger.events):
            self.persist(event, 'lbs:test:consent:' + str(i))
        for i, attempt in enumerate(self.attempts):
            self.persist(attempt, 'lbs:test:attempt:' + str(i))
        self.clock = NOW

    def persist(self, record, identity):
        return self.store.append(record, identity=identity, expected_head=self.store.load()[1])

    def state(self):
        return dl.CurrentState(verifier=self.verifier(), observed=self.observed,
            authorities=self.authorities, keys=self.keys, now=self.clock)

    def log(self):
        return ing.load_log(self.store.load()[0], log_id=self.log_id,
            authorities=self.authorities, keys=self.keys)

    def revocation(self, **changes):
        log = self.log()
        args = dict(log_id=self.log_id, qualification_id=self.q.qualification_id,
            qualification_ref=self.q.qualification_ref, issuer_id=self.q.issuer_id,
            sequence=len(log.events), previous_ref=log.head, kind='qualification_revoked',
            reason='synthetic fixture revocation reason', effective_at=NOW,
            affected_claim_refs=(self.verification.integrity_digest,),
            authentication_tag=self.ref('synthetic unsigned tag'))
        args.update(changes)
        event = r.RevocationEvent(**args)
        return replace(event, authentication_tag=ing.authentication_tag(event, key=self.keys[self.q.issuer_id]))

    def ingest(self, event=None, **changes):
        event = event or self.revocation()
        args = dict(store=self.store, event=event, identity='lbs:test:event:' + str(getattr(event, 'sequence', 'invalid')),
            expected_previous_ref=self.log().head, expected_store_head=self.store.load()[1],
            authorities=self.authorities, keys=self.keys, now=self.clock)
        args.update(changes)
        return ing.ingest(**args)

    def deliver(self, **changes):
        args = dict(store=self.store, load_current=self.state, qualification_id=self.q.qualification_id,
            log_id=self.log_id, disclosure=self.final, work_disclosure=self.work,
            attempts=self.attempts, proofs=self.proofs, receipts=self.receipts,
            actor_ref=self.actor, authentication_ref=self.auth)
        args.update(changes)
        return dl.deliver(**args)

    def export(self, payload, **changes):
        args = dict(store=self.store, load_current=self.state, log_id=self.log_id)
        args.update(changes)
        return ex.export_claim(payload, **args)


class Stage2DTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.f = Fixture(self.temp.name)

    def status(self, **changes):
        f = self.f
        args = dict(qualification=f.q, observed=f.observed, authority=f.authority,
                    log=f.log(), now=NOW)
        args.update(changes)
        return r.current_status(**args)

    def test_exact_qualification_binding_and_frozen(self):
        f = self.f
        f.q.bind(f.admission, preparation_ref=f.observed.preparation_ref, endpoint_ref=f.observed.endpoint_ref)
        self.assertEqual(self.status(), 'EFFECTIVE')
        with self.assertRaises(FrozenInstanceError):
            f.q.issuer_id = 'lbs:test:other'

    def test_altered_qualification_admission_identities(self):
        f = self.f
        for field in ('qualification_ref', 'issuer_decision_ref', 'deployment_ref', 'observer_ref',
                      'preparation_ref', 'configuration_digest', 'service_scope_ref',
                      'operating_envelope_ref', 'endpoint_ref', 'run_ref'):
            changed = replace(f.q, **{field: f.ref('synthetic altered ' + field)})
            with self.subTest(field=field), self.assertRaises(ValueError):
                changed.bind(f.admission, preparation_ref=f.observed.preparation_ref,
                             endpoint_ref=f.observed.endpoint_ref)

    def test_forged_resealed_qualification_not_owner_approved(self):
        f = self.f
        forged = replace(f.q, issuer_decision_ref=f.ref('synthetic forged owner decision'))
        self.assertEqual(self.status(qualification=forged), 'UNKNOWN_AUTHORITY')

    def test_unknown_and_expired_revoked_issuer(self):
        for authority in (None, replace(self.f.authority, revoked=True),
                          replace(self.f.authority, expires_at=NOW),
                          replace(self.f.authority, issuer_id='lbs:test:wrong')):
            with self.subTest(authority=authority):
                self.assertEqual(self.status(authority=authority), 'UNKNOWN_AUTHORITY')

    def test_expired_qualification_blocks_delivery(self):
        self.f.clock = self.f.q.expires_at
        self.assertEqual(self.status(now=self.f.clock), 'EXPIRED')
        with self.assertRaises(c.Held): self.f.deliver()

    def test_revoked_qualification_blocks_delivery(self):
        self.f.ingest()
        self.assertEqual(self.status(), 'REVOKED')
        with self.assertRaises(c.Held): self.f.deliver()

    def test_unknown_authority_blocks_delivery(self):
        self.f.authorities.clear()
        with self.assertRaises(c.Held): self.f.deliver()

    def test_weights_endpoint_observer_envelope_and_preparation_drift(self):
        f = self.f
        for field in ('deployment_ref', 'endpoint_ref', 'observer_ref', 'operating_envelope_ref',
                      'configuration_digest', 'preparation_ref'):
            with self.subTest(field=field):
                old = f.observed
                f.observed = replace(old, **{field: f.ref('synthetic drift ' + field)})
                self.assertEqual(r.detect_change(f.q, f.observed), 'DRIFT')
                self.assertEqual(self.status(), 'DRIFT')
                with self.assertRaises(c.Held): f.deliver()
                f.observed = old
        weights = replace(f.admission.deployment, weight_blob_digests=(f.ref('synthetic new weights'),))
        self.assertEqual(r.detect_change(f.q, replace(f.observed, deployment_ref=weights.integrity_digest)), 'DRIFT')

    def test_observer_revocation_and_drift_events_block(self):
        f = self.f
        f.ingest(f.revocation(kind='observer_revoked'))
        with self.assertRaises(c.Held): f.deliver()
        f.ingest(f.revocation(kind='drift'))
        self.assertEqual(len(f.log().events), 2)
        with self.assertRaises(c.Held): f.deliver()

    def test_namespaces_and_no_default_qualification(self):
        with self.assertRaises(TypeError): qmod.QualificationRecord()
        for identity in ('W1:test', 'lbs:', '', 'lbs:W1 PASSED'):
            with self.subTest(identity=identity), self.assertRaises(ValueError):
                replace(self.f.q, qualification_id=identity)

    def test_all_four_codec_roots_roundtrip(self):
        f = self.f
        for record in (f.q, f.revocation(), f.ledger.events[0], f.attempts[0]):
            with self.subTest(record=type(record).__name__):
                data = st.encode_record(record, identity='lbs:test:codec')
                self.assertEqual(st.decode_record(data, identity='lbs:test:codec'), record)

    def test_codec_mutated_truncated_unknown_and_foreign(self):
        data = st.encode_record(self.f.q, identity='lbs:test:codec')
        obj = json.loads(data)
        obj['record']['fields']['issuer_id'] = 'lbs:test:forged'
        for bad in (data[:-1], json.dumps(obj).encode(), data.replace(b'QualificationRecord', b'UnknownRecord'),
                    data.replace(b'lbs-store-v1', b'w1-store-v1')):
            with self.subTest(bad=bad[:30]), self.assertRaises(ValueError):
                st.decode_record(bad, identity='lbs:test:codec')
        with self.assertRaises(ValueError): st.decode_record(data, identity='lbs:test:wrong')
        with self.assertRaises(ValueError): st.encode_record(self.f.admission, identity='lbs:test:codec')

    def test_resealed_envelope_still_checks_nested_seal(self):
        obj = json.loads(st.encode_record(self.f.attempts[0], identity='lbs:test:codec'))
        obj['record']['fields']['submission']['fields']['capture_point'] = 'synthetic forged capture'
        obj.pop('seal')
        obj['seal'] = e.digest(st._dump(obj))
        with self.assertRaises(ValueError): st.decode_record(st._dump(obj), identity='lbs:test:codec')

    def test_anchor_mismatch_not_repaired(self):
        path = Path(self.temp.name) / 'anchor.json'
        original = path.read_bytes()
        obj = json.loads(original)
        obj['head'] = self.f.ref('synthetic incorrect anchor')
        path.write_bytes(st._dump(obj))
        with self.assertRaises(ValueError): self.f.store.load()
        self.assertEqual(path.read_bytes(), st._dump(obj))

    def test_truncated_reordered_journal_rejected(self):
        path = Path(self.temp.name) / 'journal.json'
        original = path.read_bytes()
        obj = json.loads(original)
        obj['entries'].pop()
        path.write_bytes(st._dump(obj))
        with self.assertRaises(ValueError): self.f.store.load()
        obj = json.loads(original)
        obj['entries'].reverse()
        path.write_bytes(st._dump(obj))
        with self.assertRaises(ValueError): self.f.store.load()

    def test_reopened_store_retains_history_and_seals(self):
        f = self.f
        before = f.store.load()
        reopened = st.FileStore(self.temp.name, store_id='lbs:test:store')
        self.assertEqual(reopened.load(), before)
        with self.assertRaises(ValueError):
            st.FileStore(self.temp.name, store_id='lbs:test:foreign').load()

    def test_missing_anchor_no_reinitialization(self):
        (Path(self.temp.name) / 'anchor.json').unlink()
        with self.assertRaises(OSError): self.f.store.load()
        with self.assertRaises(ValueError): self.f.store.initialize()

    def test_ingestion_authenticated_head_success(self):
        f = self.f
        event = f.revocation()
        head = f.ingest(event)
        self.assertEqual(head, f.store.load()[1])
        self.assertEqual(f.log().events, (event,))

    def test_unauthenticated_altered_and_boolean_ingestion(self):
        f = self.f
        event = f.revocation()
        for bad in (replace(event, reason='synthetic altered reason'),
                    replace(event, issuer_id='lbs:test:untrusted'), True):
            before = f.store.load()
            with self.subTest(bad=type(bad).__name__), self.assertRaises(ValueError):
                f.ingest(event=bad)
            self.assertEqual(f.store.load(), before)

    def test_wrong_previous_out_of_order_duplicate_stale_head(self):
        f = self.f
        for event in (f.revocation(previous_ref=f.ref('synthetic wrong previous')), f.revocation(sequence=1)):
            with self.subTest(event=event.sequence), self.assertRaises(ValueError): f.ingest(event)
        stale = f.store.load()[1]
        first = f.revocation()
        f.ingest(first)
        with self.assertRaises(ValueError): f.ingest(first)
        with self.assertRaises(ValueError): f.ingest(f.revocation(), expected_store_head=stale)

    def test_unknown_qualification_and_issuer_rejected(self):
        f = self.f
        for event in (f.revocation(qualification_id='lbs:test:unknown'),
                      f.revocation(qualification_ref=f.ref('synthetic unknown qualification'))):
            with self.subTest(event=event.qualification_id), self.assertRaises(ValueError): f.ingest(event)
        f.authorities[f.authority.issuer_id] = replace(f.authority, revoked=True)
        with self.assertRaises(ValueError): f.ingest()

    def test_future_and_backdated_events_rejected(self):
        f = self.f
        with self.assertRaises(ValueError): f.ingest(f.revocation(effective_at=NOW+1))
        f.ingest()
        with self.assertRaises(ValueError): f.ingest(f.revocation(effective_at=NOW-1))

    def test_history_preserved_and_claim_withdrawal_appended(self):
        f = self.f
        before, _ = f.store.load()
        old_attempt = st.encode_record(f.attempts[0], identity='lbs:test:attempt:0')
        f.ingest()
        after, _ = f.store.load()
        self.assertEqual(after[:-1], before)
        self.assertEqual(st.encode_record(after[-3][1], identity='lbs:test:attempt:0'), old_attempt)
        self.assertEqual(f.log().claim_status(f.verification.integrity_digest, now=NOW), 'WITHDRAWN')
        self.assertEqual(f.log().events[-1].reason, 'synthetic fixture revocation reason')
        self.assertEqual(f.log().events[-1].effective_at, NOW)
        f.ingest(f.revocation(kind='withdrawal'))
        self.assertEqual(f.store.load()[0][:-2], before)

    def test_atomic_complete_payload_and_verbatim_a3(self):
        payload = self.f.deliver()
        self.assertEqual(payload.report_bytes, self.f.blobs[self.f.final.report_digest])
        self.assertIn('LIMITED LOOPBACK ANALYSIS', payload.claim)
        self.assertIn(a2.APPROVED_A3, payload.claim)

    def test_failed_delivery_after_prior_success_has_no_payload(self):
        f = self.f
        prior = f.deliver()
        del f.blobs[f.final.report_digest]
        returned = []
        with self.assertRaises(c.Held): returned.append(f.deliver())
        self.assertEqual(returned, [])
        self.assertIn(a2.APPROVED_A3, prior.claim)

    def test_revocation_between_prior_check_and_delivery(self):
        self.f.release()  # A successful earlier Stage 2C check is not a permit.
        self.f.ingest()
        with self.assertRaises(c.Held): self.f.deliver()

    def test_authority_drift_during_recheck_blocks_delivery(self):
        f = self.f
        calls = []
        def current():
            calls.append(True)
            if len(calls) == 3:
                f.observed = replace(f.observed, observer_ref=f.ref('synthetic changed observer mid-check'))
            return f.state()
        with self.assertRaises(c.Held): f.deliver(load_current=current)
        self.assertEqual(len(calls), 3)

    def test_observer_revocation_at_final_refresh_blocks(self):
        f = self.f
        calls = []
        def current():
            calls.append(True)
            if len(calls) == 4:
                f.admission = replace(f.admission, observer_revoked=True)
            return f.state()
        with self.assertRaises(c.Held): f.deliver(load_current=current)
        self.assertEqual(len(calls), 4)

    def test_verifier_roots_change_at_final_refresh_blocks(self):
        f = self.f
        calls = []
        def current():
            calls.append(True)
            state = f.state()
            if len(calls) == 4:
                state.verifier._receipts = frozenset()
            return state
        with self.assertRaises(c.Held): f.deliver(load_current=current)
        self.assertEqual(len(calls), 4)

    def test_duplicate_qualification_identity_is_not_replaced(self):
        f = self.f
        with self.assertRaises(ValueError):
            f.persist(replace(f.q, issuer_decision_ref=f.ref('synthetic replacement decision')),
                      'lbs:test:duplicate-qualification')
        self.assertEqual(f.store.load()[0][0][1], f.q)

    def test_export_refreshes_observer_authority(self):
        f = self.f
        payload = f.deliver()
        f.admission = replace(f.admission, observer_revoked=True)
        self.assertEqual(f.export(payload)[1]['revocation_status'], 'REVOKED')

    def test_persisted_cancellation_blocks_delivery(self):
        f = self.f
        f.event(f.final, action='cancel')
        f.remember(f.ledger)
        f.persist(f.ledger.events[-1], 'lbs:test:cancel')
        with self.assertRaises(c.Held): f.deliver()

    def test_storage_lock_serializes_writers_with_delivery(self):
        f = self.f
        started, finished = threading.Event(), threading.Event()
        failures = []
        def writer():
            started.set()
            try: f.ingest()
            except Exception as exc: failures.append(exc)
            finally: finished.set()
        thread = None
        calls = []
        def current():
            nonlocal thread
            calls.append(True)
            if len(calls) == 1:
                thread = threading.Thread(target=writer)
                thread.start()
                self.assertTrue(started.wait(5))
                self.assertFalse(finished.is_set())
            return f.state()
        payload = f.deliver(load_current=current)
        thread.join(10)
        self.assertTrue(finished.is_set())
        self.assertEqual(failures, [])
        self.assertIn(a2.APPROVED_A3, payload.claim)
        with self.assertRaises(c.Held): f.deliver()

    def test_export_text_dict_complete_and_no_custom_claim(self):
        payload = self.f.deliver()
        text, view = self.f.export(payload)
        self.assertIn(a2.APPROVED_A3, text)
        self.assertEqual(view['limitation'], a2.APPROVED_A3)
        self.assertEqual(view['standard'], e.STANDARD)
        self.assertEqual(view['policy_digest'], e.POLICY_DIGEST)
        self.assertEqual(view['qualification_id'], self.f.q.qualification_id)
        self.assertIn('Model-analyzed subset: UNKNOWN', text)
        outward = text.replace(a2.APPROVED_A3, '')
        for forbidden in ('W1 PASSED', 'K13 closure', 'complete model coverage'):
            self.assertNotIn(forbidden, outward)
        self.assertEqual(view['revocation_status'], 'EFFECTIVE')
        for limitation in ('', a2.APPROVED_A3[:40], a2.APPROVED_A3.replace('unknown', 'known')):
            with self.subTest(limitation=limitation), self.assertRaises(ValueError):
                self.f.export(payload, limitation=limitation)
        with self.assertRaises(TypeError): self.f.export(payload, claim='W1 PASSED')

    def test_export_refreshes_revocation_and_preserves_old_payload(self):
        f = self.f
        payload = f.deliver()
        before = payload.integrity_digest
        f.ingest()
        text, view = f.export(payload)
        self.assertEqual(view['revocation_status'], 'WITHDRAWN')
        self.assertIn(a2.APPROVED_A3, text)
        self.assertEqual(payload.integrity_digest, before)

    def test_export_expiry_unknown_authority_drift_never_effective(self):
        f = self.f
        payload = f.deliver()
        f.clock = f.q.expires_at
        self.assertEqual(f.export(payload)[1]['revocation_status'], 'EXPIRED')
        f.clock = NOW
        f.authorities.clear()
        self.assertEqual(f.export(payload)[1]['revocation_status'], 'UNKNOWN_AUTHORITY')
        f.authorities[f.authority.issuer_id] = f.authority
        f.observed = replace(f.observed, endpoint_ref=f.ref('synthetic export endpoint drift'))
        self.assertEqual(f.export(payload)[1]['revocation_status'], 'DRIFT')

    def test_production_import_isolation_ast(self):
        stdlib = {'dataclasses', 'contextlib', 'hashlib', 'hmac', 'json', 'os', 'pathlib', 'threading', 'fcntl'}
        for module in (qmod, r, st, ing, dl, ex):
            for node in ast.walk(ast.parse(inspect.getsource(module))):
                if isinstance(node, ast.ImportFrom):
                    self.assertTrue(node.level == 1 or node.module in stdlib)
                    self.assertNotIn(node.module, ('w1.evaluator', 'w1.acceptance', 'w1.consent', 'w1.registry'))
                if isinstance(node, ast.Import):
                    self.assertTrue(all(alias.name in stdlib for alias in node.names))

    def test_w1_python_files_unchanged(self):
        root = Path(__file__).resolve().parents[1]
        files = sorted(p for p in (root / 'w1').rglob('*.py') if 'lbs' not in p.relative_to(root / 'w1').parts)
        manifest = b''.join(p.relative_to(root).as_posix().encode() + b'\0' + p.read_bytes() + b'\0' for p in files)
        # Pin updated 2026-12-12 for owner-authorized Stage 3E W1 wiring
        # (api/autopoc/cli/duties); guard still detects any further drift.
        self.assertEqual(e.digest(manifest), '87c8d6dffadf76c941d5603ff2de8b7d8c215322e3b4e2728498d93c250b7086')


if __name__ == '__main__':
    unittest.main()
