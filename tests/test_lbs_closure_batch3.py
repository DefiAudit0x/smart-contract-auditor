import unittest
from dataclasses import replace

from w1.lbs.closure_batch3 import (
    AnchorLog, CaptureRecord, ClockReading, ConsentEvent,
    DurableConsentLedger, TrustedClockAdapter, anchor_append,
    anchor_problems, recover, validate_capture)


def anchored(*records):
    log = AnchorLog()
    for record_id, digest in records:
        log = anchor_append(log, record_id, digest,
                            expected_head=log.head_digest)
    return log


class AnchorTests(unittest.TestCase):
    def test_conditional_append_and_chain(self):
        log = anchored(("r1", "d1"), ("r2", "d2"))
        self.assertEqual(anchor_problems(log), [])
        self.assertEqual(log.next_sequence, 3)

    def test_stale_head_writer_refused(self):
        log = anchored(("r1", "d1"))
        head = log.head_digest
        log = anchor_append(log, "r2", "d2", expected_head=head)
        with self.assertRaises(ValueError):
            anchor_append(log, "r3", "d3", expected_head=head)

    def test_idempotent_replay_and_conflict(self):
        log = anchored(("r1", "d1"))
        same = anchor_append(log, "r1", "d1",
                             expected_head=log.head_digest)
        self.assertEqual(same, log)
        with self.assertRaises(ValueError):
            anchor_append(log, "r1", "other",
                          expected_head=log.head_digest)

    def test_tampered_entry_detected(self):
        log = anchored(("r1", "d1"), ("r2", "d2"))
        bad = replace(log, entries=(log.entries[0],
                                    replace(log.entries[1],
                                            record_digest="evil")))
        self.assertTrue(anchor_problems(bad))

    def test_recovery_uncertain_tail(self):
        anchor = anchored(("r1", "d1"))
        local = anchor_append(anchor, "r2", "d2",
                              expected_head=anchor.head_digest)
        report = recover(local, anchor)
        self.assertEqual(report.outcome, "UNCERTAIN_TAIL")
        self.assertEqual(report.uncertain_record_ids, ("r2",))
        self.assertEqual(report.anchored_through, 1)

    def test_recovery_fork_and_agree_and_behind(self):
        anchor = anchored(("r1", "d1"))
        fork = anchored(("r1", "other"))
        self.assertEqual(recover(fork, anchor).outcome, "FORK")
        self.assertEqual(recover(anchor, anchor).outcome, "RECOVERED")
        self.assertEqual(recover(AnchorLog(), anchor).outcome,
                         "RECOVERED")


class ClockCaptureTests(unittest.TestCase):
    def test_adapter_source_uncertainty_rollback(self):
        clock = TrustedClockAdapter("ntp-a", max_uncertainty=5)
        self.assertTrue(clock.accept(ClockReading("ntp-a", 100, 2)).allowed)
        self.assertFalse(clock.accept(ClockReading("other", 101, 1)).allowed)
        self.assertFalse(clock.accept(ClockReading("ntp-a", 101, 9)).allowed)
        self.assertFalse(clock.accept(ClockReading("ntp-a", 99, 1)).allowed)

    def test_adapter_restore_keeps_rollback_rejection(self):
        clock = TrustedClockAdapter("ntp-a", max_uncertainty=5)
        clock.accept(ClockReading("ntp-a", 100, 2))
        restored = TrustedClockAdapter.restore(
            "ntp-a", 5, clock.encode_state())
        self.assertFalse(
            restored.accept(ClockReading("ntp-a", 50, 1)).allowed)

    def capture(self, **over):
        fields = dict(capture_id="c1", source_ref="pkg",
                      content_digest="abc", observed_at=100,
                      expires_at=200, clock_source="ntp-a",
                      uncertainty=2)
        fields.update(over)
        return CaptureRecord(**fields)

    def validate(self, record, now=110):
        return validate_capture(record, now=now, max_age=30,
                                clock_source="ntp-a", max_uncertainty=5)

    def test_capture_freshness(self):
        self.assertTrue(self.validate(self.capture()).allowed)
        self.assertFalse(self.validate(self.capture(), now=200).allowed)
        self.assertFalse(self.validate(self.capture(), now=99).allowed)
        self.assertFalse(self.validate(self.capture(), now=131).allowed)

    def test_capture_uncertainty_charged(self):
        # age 30 is within max_age, but earliest possible observation
        # makes it 32: refused.
        record = self.capture(uncertainty=2)
        self.assertFalse(self.validate(record, now=130).allowed)
        self.assertFalse(self.validate(
            self.capture(clock_source="other")).allowed)
        self.assertFalse(self.validate(
            self.capture(uncertainty=9)).allowed)


class ConsentLedgerTests(unittest.TestCase):
    def ledger(self):
        ledger = DurableConsentLedger()
        ledger.record(ConsentEvent("grant", "owner", "stage1", 100,
                                   expires_at=200))
        return ledger

    def test_grant_live_then_expired_no_revive(self):
        ledger = self.ledger()
        self.assertTrue(ledger.current("owner", "stage1", 150).allowed)
        self.assertFalse(ledger.current("owner", "stage1", 200).allowed)
        # rollback after expiry sampling cannot revive the grant
        self.assertFalse(ledger.current("owner", "stage1", 150).allowed)

    def test_latest_wins_withdraw_and_deny(self):
        ledger = self.ledger()
        ledger.record(ConsentEvent("withdraw", "owner", "stage1", 120))
        self.assertFalse(ledger.current("owner", "stage1", 130).allowed)
        ledger.record(ConsentEvent("grant", "owner", "stage1", 140,
                                   expires_at=300))
        self.assertTrue(ledger.current("owner", "stage1", 150).allowed)
        ledger.record(ConsentEvent("deny", "owner", "stage1", 160))
        self.assertFalse(ledger.current("owner", "stage1", 170).allowed)

    def test_restore_preserves_state_and_rollback(self):
        ledger = self.ledger()
        ledger.record(ConsentEvent("withdraw", "owner", "stage1", 120))
        restored = DurableConsentLedger.decode_state(
            ledger.encode_state())
        self.assertFalse(restored.current("owner", "stage1", 130).allowed)
        with self.assertRaises(ValueError):
            restored.record(ConsentEvent("grant", "owner", "stage1", 110,
                                         expires_at=300))

    def test_tampered_state_rejected(self):
        raw = bytearray(self.ledger().encode_state())
        raw[-2] ^= 1
        with self.assertRaises(ValueError):
            DurableConsentLedger.decode_state(bytes(raw))

    def test_invalid_events_rejected(self):
        ledger = DurableConsentLedger()
        with self.assertRaises(ValueError):
            ledger.record(ConsentEvent("grant", "o", "s", 100))
        with self.assertRaises(ValueError):
            ledger.record(ConsentEvent("deny", "o", "s", 100,
                                       expires_at=200))
        self.assertFalse(ledger.current("nobody", "s", 100).allowed)


if __name__ == "__main__":
    unittest.main()
