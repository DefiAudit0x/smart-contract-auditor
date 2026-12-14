"""Owner-approved F1/F2/F4/F5/A2 regressions; synthetic ports and keys only."""
import io
import tempfile
import unittest
from unittest.mock import patch

from tests.test_lbs_stage3d import GateFixture, Fixture, LogAnchors, ReconciliationHelper
from w1.lbs import canonical as c, gates, recovery, stage_consent as sc, tickets as t


class PartBStopTests(GateFixture, unittest.TestCase):
    def test_stop_without_prior_consent_or_history(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        store = t.TicketStore(tmp.name + '/fresh.sqlite'); self.addCleanup(store.close)
        log = recovery.EventLog(store, self.ctx_a, self.signatures, LogAnchors(self.la.base))
        fresh = sc.StageConsent(log, self.b.run, self.b.scope, self.terms,
            profile='limited-test', owner=self.owner,
            disclosures=self.consents.disclosures, outcomes=self.consents.outcomes)
        self.assertEqual(fresh.history('stage-consent'), ())
        self.assertEqual(fresh.history('emergency-stop'), ())
        self.assertFalse(fresh.stopped())
        fresh.emergency_stop(actor='TEST-owner', now=20)
        self.assertTrue(fresh.stopped())
        row = store.db.execute('SELECT 1 FROM stage3d_stops WHERE run=?',
            (c.canonical_json(fresh.run.ref),)).fetchone()
        self.assertIsNotNone(row)

    def test_stop_after_run_end(self):
        self.grant()
        self.consents.end(actor='TEST-owner', now=20)
        self.consents.emergency_stop(actor='TEST-owner', now=20)
        self.assertTrue(self.consents.stopped())
        row = self.store.db.execute('SELECT 1 FROM stage3d_stops WHERE run=?',
            (c.canonical_json(self.consents.run.ref),)).fetchone()
        self.assertIsNotNone(row)

    def test_uncertain_history_cannot_prevent_local_stop(self):
        self.log._mark(True)
        with self.assertRaisesRegex(ValueError, 'owner reconciliation'):
            self.consents.emergency_stop(actor='TEST-owner', now=20)
        self.assertTrue(self.consents.stopped())

    def test_outcome_failure_still_stops_and_survives_facade_reopen(self):
        with self.assertRaises(ValueError):
            self.consents.emergency_stop(actor='TEST-owner', now=20,
                outcome='confirmed completed', evidence='unconfirmed')
        self.assertTrue(self.consents.stopped())
        reopened = recovery.EventLog(self.store, self.ctx_a, self.signatures, self.la)
        with patch.object(self.consents, 'log', reopened):
            self.assertTrue(self.consents.stopped())
        with self.assertRaisesRegex(ValueError, 'stopped'):
            self.gate('upload')

    def test_anchor_failure_still_stops(self):
        with patch.object(self.la, 'persist', return_value=False):
            with self.assertRaises(ValueError):
                self.consents.emergency_stop(actor='TEST-owner', now=20)
        self.assertTrue(self.consents.stopped())

    def test_unauthorized_stop_does_not_set_barrier(self):
        with self.assertRaises(ValueError):
            self.consents.emergency_stop(actor='other', now=20)
        self.assertFalse(self.consents.stopped())

    def test_stop_during_gate_live_callback_prevents_issuance(self):
        def stop(*args):
            self.consents.emergency_stop(actor='TEST-owner', now=20)
            return True
        with patch.object(self.live, 'validate', side_effect=stop):
            with self.assertRaisesRegex(ValueError, 'stopped'):
                self.gate('upload')
        self.assertEqual(self.log.events('gate-permit'), ())

    def test_stop_during_consume_live_callback_prevents_use(self):
        permit = self.invocation()
        def stop(*args):
            self.consents.emergency_stop(actor='TEST-owner', now=20)
            return True
        with patch.object(self.live, 'validate', side_effect=stop):
            with self.assertRaisesRegex(ValueError, 'stopped'):
                self.gates.consume_invocation(permit, self.epoint, now=20)
        self.assertEqual(self.log.events('invocation-use'), ())

    def test_direct_receiver_checks_shared_stop_before_read(self):
        self.consents.emergency_stop(actor='TEST-owner', now=20)
        source = io.BytesIO(self.b.data)
        with self.assertRaisesRegex(ValueError, 'stopped'):
            self.b.receiver.receive(self.b.event, source=source,
                artifact_id=self.b.scope_payload().inventory[0].artifact_id,
                observation_ref=self.b.live.expected_observation)
        self.assertEqual(source.tell(), 0)

    def test_receiver_rechecks_after_live_callback(self):
        original = self.b.live.validate
        def stop(*args):
            result = original(*args)
            self.consents.emergency_stop(actor='TEST-owner', now=20)
            return result
        source = io.BytesIO(self.b.data)
        with patch.object(self.b.live, 'validate', side_effect=stop):
            with self.assertRaisesRegex(ValueError, 'stopped'):
                self.b.receiver.receive(self.b.event, source=source,
                    artifact_id=self.b.scope_payload().inventory[0].artifact_id,
                    observation_ref=self.b.live.expected_observation)
        self.assertEqual(source.tell(), 0)

    def test_pin_access_refuses_stopped_run(self):
        self.gate('upload')
        raw = self.b.store.db.execute('SELECT encoded FROM receiver_receipts').fetchone()[0]
        self.consents.emergency_stop(actor='TEST-owner', now=20)
        with self.assertRaisesRegex(ValueError, 'stopped'):
            self.b.receiver.pinned(c.SignedRecord(raw))

    def test_stop_at_permit_anchor_prevents_publication_and_issuance(self):
        original = self.la.persist
        def stop(record):
            result = original(record)
            if record.core['record_type'] == 'ProcessingEvent' and self.log.read(record).action == 'gate-permit':
                self.store.db.execute('INSERT OR IGNORE INTO stage3d_stops VALUES(?)',
                    (c.canonical_json(self.consents.run.ref),))
            return result
        with patch.object(self.la, 'persist', side_effect=stop):
            with self.assertRaisesRegex(ValueError, 'stopped'):
                self.gate('upload')
        self.assertEqual(self.log.events('gate-permit'), ())
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM stage3d_issued').fetchone()[0], 0)

    def test_stop_at_consume_anchor_prevents_published_use(self):
        permit = self.invocation()
        original = self.la.persist
        def stop(record):
            result = original(record)
            if record.core['record_type'] == 'ProcessingEvent' and self.log.read(record).action == 'invocation-use':
                self.store.db.execute('INSERT OR IGNORE INTO stage3d_stops VALUES(?)',
                    (c.canonical_json(self.consents.run.ref),))
            return result
        with patch.object(self.la, 'persist', side_effect=stop):
            with self.assertRaisesRegex(ValueError, 'stopped'):
                self.gates.consume_invocation(permit, self.epoint, now=20)
        self.assertEqual(self.log.events('invocation-use'), ())


class PartBHeadAndMappingTests(GateFixture, unittest.TestCase):
    def test_current_head_fetch_requires_exact_typed_sequence_and_ref(self):
        head, history = self.log.replay()
        for fetched in ([len(history), head], (True, head), (len(history), c.primitive(head)), None):
            with self.subTest(fetched=fetched):
                with patch.object(self.la, 'current_head', return_value=fetched):
                    with self.assertRaisesRegex(ValueError, 'fetched current'):
                        self.log.anchor.current(self.log.namespace, len(history), head)

    def test_receiver_cannot_rebind_to_different_barrier(self):
        from copy import copy
        import threading
        other = copy(self.consents)
        other.log = copy(self.log)
        other.log.lock = threading.RLock()
        with self.assertRaisesRegex(ValueError, 'barrier'):
            self.b.receiver.bind_processing(other)

    def test_head_fetch_mismatch_prevents_issuance(self):
        with patch.object(self.la, 'current_head', return_value=(0, self.ref('LedgerEvent'))):
            with self.assertRaises(ValueError):
                self.gate('upload')
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM stage3d_issued').fetchone()[0], 0)

    def test_head_fetch_mismatch_prevents_consumption(self):
        permit = self.invocation()
        with patch.object(self.la, 'current_head', return_value=(0, self.ref('LedgerEvent'))):
            with self.assertRaises(ValueError):
                self.gates.consume_invocation(permit, self.epoint, now=20)
        records = [c.SignedRecord(row[0]) for row in self.store.db.execute('SELECT encoded FROM events')]
        self.assertFalse(any(r.core['payload'].get('action') == 'invocation-use' for r in records))

    def test_upload_cannot_start_second_stage(self):
        env = gates.Envelope(source=self.b.data, first_report=b'report',
            request=self.b.data+b'report', source_offset=0, report_offset=len(self.b.data))
        with self.assertRaisesRegex(ValueError, 'first stage'):
            self.gate('upload', stage=self.specification.stages[1], envelope=env)

    def test_upload_cannot_dispatch_second_stage(self):
        upload = self.gate('upload')
        env = gates.Envelope(source=self.b.data, first_report=b'report',
            request=self.b.data+b'report', source_offset=0, report_offset=len(self.b.data))
        with self.assertRaisesRegex(ValueError, 'stage-boundary'):
            self.gate('dispatch', upload, stage=self.specification.stages[1], envelope=env)


class PartBRecoveryTests(ReconciliationHelper, Fixture, unittest.TestCase):
    def test_health_clear_failure_rolls_back_projection(self):
        first = self.append('stage-consent')
        self.append('stage-consent', {'second': True})
        ids, allocation = self.prepare_reconciliation()
        self.incident()
        before = self.store.db.execute('SELECT event FROM stage3d_published').fetchall()
        self.store.db.execute('''CREATE TRIGGER fail_health BEFORE UPDATE ON stage3d_health
            WHEN NEW.uncertain=0 BEGIN SELECT RAISE(ABORT, 'injected health failure'); END''')
        with self.assertRaisesRegex(Exception, 'injected health'):
            self.finish_reconciliation(ids, allocation, published=(first.ref,))
        self.assertEqual(self.store.db.execute('SELECT event FROM stage3d_published').fetchall(), before)
        self.assertTrue(self.log._uncertain())

    def test_exact_recovery_removes_orphan_publication_and_issuance(self):
        record = self.append('stage-consent')
        ids, allocation = self.prepare_reconciliation()
        self.incident()
        self.store.db.execute('INSERT INTO stage3d_published VALUES(?)', (b'orphan',))
        self.store.db.execute('INSERT INTO stage3d_issued VALUES(?)', (b'orphan',))
        self.finish_reconciliation(ids, allocation, published=(record.ref,))
        self.assertEqual(self.log.events('stage-consent'), ((record, {'exact':'bytes'}),))
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM stage3d_issued').fetchone()[0], 0)
        self.assertFalse(self.log._uncertain())

    def test_projection_failure_rolls_back_and_keeps_uncertainty(self):
        record = self.append('stage-consent')
        ids, allocation = self.prepare_reconciliation()
        self.incident()
        self.store.db.execute('''CREATE TRIGGER fail_projection BEFORE INSERT ON stage3d_published
            BEGIN SELECT RAISE(ABORT, 'injected publication failure'); END''')
        before = self.store.db.execute('SELECT event FROM stage3d_published').fetchall()
        with self.assertRaisesRegex(Exception, 'injected publication'):
            self.finish_reconciliation(ids, allocation, published=(record.ref,))
        self.assertEqual(self.store.db.execute('SELECT event FROM stage3d_published').fetchall(), before)
        self.assertTrue(self.log._uncertain())
