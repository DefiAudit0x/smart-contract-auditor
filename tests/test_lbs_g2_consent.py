"""G2 smallest slice: grant-deny-withdraw sequence, Run expiry, withdrawal
fence and event replay, against the existing StageConsent/EventLog/gate
mechanism. Synthetic TEST keys/ports only (see tests/test_lbs_stage3d.py);
no consent authority is provisioned or claimed here.

Spec: LBS-CONSOLIDATED-SPEC-REV2-2026-12-11.md s5 (line 191: ConsentDecision
grant/deny/withdraw, expires_on_run_end, withdrawal appended against prior
consent), s12 (line 312: expires on Run end or withdrawal, current check
before Admission and each stage), s8 (lines 584-592: validity interval and
absence of withdrawal/supersession), fence (lines 382-386: withdrawal
advances generation and invalidates older claims), retry fresh consent
(line 193). G2 remains OPEN/UNBUILT in that spec (line 698); this slice
changes no authority semantics and does not close G2.

Existing-mechanism semantics exercised (w1/lbs/stage_consent.py):
- decide(): grant/deny/withdraw events (lines 60-85); withdraw must name the
  exact prior grant (lines 77-80); issuance requires now < expires_at
  (lines 74-76).
- current(): latest decision for the exact Run/stage/scope/profile/phase;
  allowed only for a grant with occurred_at <= now < expires_at
  (half-open interval, lines 87-101). Run-end stops everything
  (lines 50-58, 107-111).
- EventLog.replay() (w1/lbs/recovery.py lines 155-217) revalidates the
  durable sequence/head/time/allocation chain fail-closed.
Fresh explicit grants after deny/withdraw are the existing Stage 3D path
(tests/test_lbs_stage3d.py::test_withdrawal_deny_fresh_grant_and_run_end_
are_append_only) and the spec's fresh-consent retry rule; they mint a new
consent ref and never revive the withdrawn grant or permits issued under it.
"""
import sqlite3
import unittest

from tests import test_lbs_stage3d as f3d
from w1.lbs import canonical as c, receiver, recovery as rec, stage_consent as sc


class G2Fixture(f3d.GateFixture):
    """GateFixture without its setUp grants, so pre-grant denial is real."""

    def grant_all(self):
        pass

    def current(self, stage=None, now=20, **changes):
        args = dict(stage=stage or self.stage, scope=self.b.scope.ref,
                    profile='limited-test', phase='work', now=now)
        args.update(changes)
        return self.consents.current(**args)

    def outcome(self, consents=None, stage=None, now=20):
        consents = consents or self.consents
        try:
            return ('allowed', consents.current(
                stage=stage or self.stage, scope=self.b.scope.ref,
                profile='limited-test', phase='work', now=now))
        except ValueError as exc:
            return ('denied', str(exc))

    def decision_history(self, stage=None):
        stage = stage or self.stage
        return [b['decision'] for _, b in self.consents.history('stage-consent')
                if b.get('stage') == stage]


class G2SequenceTests(G2Fixture, unittest.TestCase):
    def test_sequence_pregrant_grant_deny_withdraw_decision_at_each_step(self):
        # Before any grant: fail-closed default, at consent and at the gate.
        with self.assertRaisesRegex(ValueError, 'missing stage consent'):
            self.current()
        with self.assertRaisesRegex(ValueError, 'missing stage consent'):
            self.gate('upload')
        # Grant both stages (upload also requires before_admission for all).
        for stage in self.specification.stages:
            self.grant(stage)
        granted = self.current()
        self.assertEqual(self.decision_history(), ['grant'])
        upload = self.gate('upload')
        self.assertEqual(self.log.read(upload).bindings['consent'], c.primitive(granted))
        # Deny supersedes the grant for this stage/scope.
        self.grant(decision='deny')
        self.assertEqual(self.decision_history(), ['grant', 'deny'])
        with self.assertRaisesRegex(ValueError, 'denied/withdrawn/expired'):
            self.current()
        with self.assertRaisesRegex(ValueError, 'denied'):
            self.gate('dispatch', upload)
        # Withdraw targets the exact prior grant; still denied afterwards.
        withdrawn = self.grant(decision='withdraw', withdrawal_of=granted)
        self.assertEqual(self.decision_history(), ['grant', 'deny', 'withdraw'])
        self.assertEqual(self.log.read(withdrawn).bindings['withdrawal_of'],
                         c.primitive(granted))
        with self.assertRaisesRegex(ValueError, 'withdrawn'):
            self.current()
        with self.assertRaisesRegex(ValueError, 'denied/withdrawn/expired'):
            self.gate('dispatch', upload)
        with self.assertRaisesRegex(ValueError, 'denied/withdrawn/expired'):
            self.gate('upload')
        # Append-only: the grant event is preserved, never edited in place.
        self.assertIn(granted, [r.ref for r, _ in self.consents.history('stage-consent')])

    def test_grant_for_other_stage_scope_profile_or_run_does_not_allow_this_one(self):
        granted = self.grant()
        stage2 = self.specification.stages[1]
        # A grant for this stage does not allow the other stage.
        with self.assertRaisesRegex(ValueError, 'missing stage consent'):
            self.current(stage=stage2)
        # Wrong scope/profile/stage need a NEW Run (stage_consent._base).
        for changes in ({'scope': self.ref('Scope')}, {'profile': 'other'},
                        {'stage': 'extra'}):
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(ValueError, 'NEW Run'):
                    self.current(**changes)
                with self.assertRaisesRegex(ValueError, 'NEW Run'):
                    self.grant(**changes)
        self.assertEqual(self.decision_history(), ['grant'])
        # A grant recorded for a different Run is filtered out by Run
        # (history(), stage_consent.py lines 36-38) and never allows this Run,
        # even after this Run's own grant is denied.
        foreign = dict(self.log.read(granted).bindings)
        foreign['run'] = c.primitive(self.ref('Run'))
        record = self.log.append('stage-consent', foreign, now=20,
                                 expected_head=self.log.replay()[0])
        self.assertIn(record, [r for r, _ in self.log.events('stage-consent')])
        self.assertNotIn(record.ref,
                         [r.ref for r, _ in self.consents.history('stage-consent')])
        self.grant(decision='deny')
        with self.assertRaisesRegex(ValueError, 'denied/withdrawn/expired'):
            self.current()


class G2ExpiryTests(G2Fixture, unittest.TestCase):
    def test_expiry_edge_and_run_end_expiry(self):
        granted = self.grant()  # occurred_at=20, expires_at=60
        # Half-open [occurred_at, expires_at): future and at/after expiry deny,
        # although the recorded decision is still 'grant' (never withdrawn).
        with self.assertRaisesRegex(ValueError, 'clock rollback'):
            self.current(now=19)
        self.assertEqual(self.current(now=20), granted.ref)
        self.assertEqual(self.current(now=59), granted.ref)
        with self.assertRaisesRegex(ValueError, 'expired'):
            self.current(now=60)  # exact expiry edge is exclusive
        with self.assertRaisesRegex(ValueError, 'expired'):
            self.current(now=61)
        self.assertEqual(self.decision_history(), ['grant'])
        # The G2 time fence refuses rolling back inside the interval after
        # expiry was observed: the grant cannot revive in this process.
        with self.assertRaisesRegex(ValueError, 'clock rollback'):
            self.current(now=20)
        # Run-end expiry is derived even inside the wall-clock interval:
        # a previously given, unwithdrawn grant stops allowing at Run end.
        self.consents.end(actor='TEST-owner', now=20)
        with self.assertRaisesRegex(ValueError, 'stopped/ended'):
            self.current(now=20)
        with self.assertRaisesRegex(ValueError, 'stopped/ended'):
            self.grant()
        with self.assertRaisesRegex(ValueError, 'stopped/ended'):
            self.gate('upload')

    def test_grant_issued_for_already_expired_run_does_not_allow(self):
        for expires_at in (19, 20):
            with self.subTest(expires_at=expires_at):
                with self.assertRaisesRegex(ValueError, 'consent expiry'):
                    self.grant(expires_at=expires_at, now=20)
        with self.assertRaisesRegex(ValueError, 'missing stage consent'):
            self.current(now=20)
        self.assertEqual(self.decision_history(), [])


class G2WithdrawalFenceTests(G2Fixture, unittest.TestCase):
    def test_withdrawal_fence_old_claims_and_explicit_fresh_grant_path(self):
        for stage in self.specification.stages:
            self.grant(stage)
        granted = self.current()
        upload = self.gate('upload')
        dispatch = self.gate('dispatch', upload)
        self.assertEqual(self.log.read(dispatch).bindings['consent'],
                         c.primitive(granted))
        # Withdrawal fences the gated operation and every older claim.
        self.grant(decision='withdraw', withdrawal_of=granted)
        with self.assertRaisesRegex(ValueError, 'withdrawn'):
            self.current()
        with self.assertRaisesRegex(ValueError, 'denied/withdrawn/expired'):
            self.gate('preparation', dispatch)
        # A duplicate withdraw decision is harmless: still denied, never allowed.
        self.grant(decision='withdraw', withdrawal_of=granted)
        with self.assertRaisesRegex(ValueError, 'withdrawn'):
            self.current()
        # Separate explicit fresh-grant path (spec line 193; Stage 3D):
        # a new signed grant mints a new consent ref for current(), but it
        # does NOT resurrect the withdrawn grant or the permits issued
        # under it -- the old dispatch claim stays superseded (fenced).
        fresh = self.grant()
        self.assertNotEqual(fresh.ref, granted)
        self.assertEqual(self.current(), fresh.ref)
        with self.assertRaisesRegex(ValueError, 'superseded gate consent'):
            self.gate('preparation', dispatch)
        self.assertIn(dispatch, [r for r, _ in self.log.events('gate-permit')])


class G2ReplayTests(G2Fixture, unittest.TestCase):
    def _sequence(self):
        granted = self.grant()
        self.grant(decision='deny')
        self.grant(decision='withdraw', withdrawal_of=granted.ref)
        return granted.ref

    def _reopened_consents(self, log):
        return sc.StageConsent(log, self.b.run, self.b.scope, self.terms,
                               profile='limited-test', owner=self.owner,
                               disclosures=self.consents.disclosures,
                               outcomes=self.consents.outcomes)

    def test_replay_reopen_reconstructs_same_final_decision_and_history(self):
        granted = self._sequence()
        live_outcome = self.outcome()
        self.assertEqual(live_outcome[0], 'denied')
        self.assertEqual(self.decision_history(), ['grant', 'deny', 'withdraw'])
        # Replay from scratch: a fresh EventLog over the durable store
        # revalidates sequence/head/time/allocations (recovery.replay).
        reopened = rec.EventLog(self.store, self.ctx_a, self.signatures, self.la)
        self.assertEqual(reopened.replay()[0], self.log.replay()[0])
        self.assertEqual([r.ref for r, _ in reopened.events('stage-consent')],
                         [r.ref for r, _ in self.log.events('stage-consent')])
        self.assertEqual([b for _, b in reopened.events('stage-consent')],
                         [b for _, b in self.log.events('stage-consent')])
        replayed = self._reopened_consents(reopened)
        self.assertEqual(self.outcome(replayed), live_outcome)
        # Expiry is likewise a derived replay decision, identical live/replayed.
        self.assertEqual(self.outcome(replayed, now=60)[0], 'denied')
        self.assertEqual(self.outcome(now=60)[0], 'denied')
        self.assertIn(granted, [r.ref for r, _ in replayed.history('stage-consent')])

    def _copy_log(self, label):
        path = self.tmp.name + '/g2-' + label + '.sqlite'
        dest = sqlite3.connect(path)
        self.store.db.backup(dest)
        dest.close()
        store = receiver.ReceiverStore(path, self.la)
        self.addCleanup(store.close)
        return rec.EventLog(store, self.ctx_a, self.signatures, self.la), store

    def test_replay_duplicate_missing_or_tampered_events_fail_closed_never_allow(self):
        granted = self._sequence()
        deny = [r for r, b in self.consents.history('stage-consent')
                if b['decision'] == 'deny'][0]
        cases = {}

        # Replaying the old grant record again (duplicate event ID/sequence)
        # after withdrawal: rejected fail-closed by EventLog.replay.
        log, store = self._copy_log('duplicate')
        encoded = store.db.execute('SELECT encoded FROM events WHERE digest=?',
                                   (granted.digest,)).fetchone()[0]
        store.db.execute('INSERT INTO events VALUES(?,?)',
                         ('g2-duplicate-grant', encoded))
        cases['duplicate-replayed-grant'] = log

        # Out-of-order/truncated history: the deny event is missing, so the
        # sequence/head chain is discontinuous on replay.
        log, store = self._copy_log('missing')
        store.db.execute('DELETE FROM events WHERE digest=?', (deny.ref.digest,))
        cases['missing-deny-out-of-order'] = log

        # Tampered decision inside the signed grant bindings.
        log, store = self._copy_log('tampered-decision')
        raw = bytearray(store.db.execute('SELECT encoded FROM events WHERE digest=?',
                                         (granted.digest,)).fetchone()[0])
        at = raw.find(b'grant')
        self.assertGreaterEqual(at, 0)
        raw[at] = ord('G')
        store.db.execute('UPDATE events SET encoded=? WHERE digest=?',
                         (bytes(raw), granted.digest))
        cases['tampered-decision'] = log

        # Tampered scope (one hex digit of the Scope digest altered).
        log, store = self._copy_log('tampered-scope')
        raw = bytearray(store.db.execute('SELECT encoded FROM events WHERE digest=?',
                                         (granted.digest,)).fetchone()[0])
        needle = self.b.scope.ref.digest.encode()
        at = raw.find(needle)
        self.assertGreaterEqual(at, 0)
        raw[at] = ord('0') if raw[at:at + 1] != b'0' else ord('1')
        store.db.execute('UPDATE events SET encoded=? WHERE digest=?',
                         (bytes(raw), granted.digest))
        cases['tampered-scope'] = log

        for label, log in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    log.replay()
                # Never allow: current consent on the tampered history denies.
                with self.assertRaises(ValueError):
                    self._reopened_consents(log).current(
                        stage=self.stage, scope=self.b.scope.ref,
                        profile='limited-test', phase='work', now=20)


if __name__ == '__main__':
    unittest.main()
