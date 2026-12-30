import unittest
from dataclasses import replace

from w1.lbs.closure_batch2 import DurableConsentFence
from w1.lbs.closure_batch3 import (
    DEFAULT_MAX_FUTURE_JUMP, AnchorEntry, AnchorLog, CaptureRecord,
    ClockReading, ConsentEvent, DurableConsentLedger,
    TrustedClockAdapter, _LEDGER_MAGIC, _checksum, anchor_append,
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

    def test_idempotency_recognised_before_expected_head(self):
        log = anchored(("r1", "d1"), ("r2", "d2"))
        # A retry holding a stale (or wrong) head still replays.
        for stale in ("genesis", "not-the-head"):
            self.assertEqual(
                anchor_append(log, "r1", "d1", expected_head=stale),
                log)
        # Reusing the id with another digest conflicts either way,
        # while a genuinely new record on a stale head is refused.
        with self.assertRaisesRegex(ValueError, "already anchored"):
            anchor_append(log, "r1", "other", expected_head="genesis")
        with self.assertRaisesRegex(ValueError, "head moved"):
            anchor_append(log, "r3", "d3", expected_head="genesis")

    def test_delimiter_injection_rejected(self):
        log = anchored(("r1", "d1"))
        for bad in ("r|2", "r\n2", "r\r2", "r2\nr3|d3"):
            with self.assertRaises(ValueError):
                anchor_append(log, bad, "d2",
                              expected_head=log.head_digest)
            with self.assertRaises(ValueError):
                anchor_append(log, "r2", bad,
                              expected_head=log.head_digest)
        self.assertEqual(len(log.entries), 1)
        # A directly-constructed entry carrying a delimiter is
        # flagged by chain verification, not silently trusted.
        forged = AnchorLog(entries=(AnchorEntry(
            sequence=1, record_id="r\n1", record_digest="d1",
            previous_digest="genesis", entry_digest="00000000"),))
        self.assertTrue(any("separator or newline" in p
                            for p in anchor_problems(forged)))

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

    def test_adapter_future_jump_cap_does_not_poison_fence(self):
        clock = TrustedClockAdapter("ntp-a", max_uncertainty=5,
                                    max_future_jump=10)
        self.assertTrue(clock.accept(ClockReading("ntp-a", 100, 1)).allowed)
        denied = clock.accept(ClockReading("ntp-a", 111, 1))
        self.assertFalse(denied.allowed)
        self.assertIn("future jump", denied.reasons[0])
        # The rejected jump did not advance the fence: a legitimate
        # reading, and one exactly at the cap, are still accepted.
        self.assertTrue(clock.accept(ClockReading("ntp-a", 105, 1)).allowed)
        self.assertTrue(clock.accept(ClockReading("ntp-a", 115, 1)).allowed)
        self.assertFalse(
            clock.accept(ClockReading("ntp-a", 100000, 1)).allowed)
        self.assertTrue(clock.accept(ClockReading("ntp-a", 116, 1)).allowed)

    def test_adapter_default_cap_and_restore_cap(self):
        clock = TrustedClockAdapter("ntp-a", max_uncertainty=5)
        self.assertEqual(clock.max_future_jump,
                         DEFAULT_MAX_FUTURE_JUMP)
        clock.accept(ClockReading("ntp-a", 100, 1))
        self.assertFalse(clock.accept(ClockReading(
            "ntp-a", 100 + DEFAULT_MAX_FUTURE_JUMP + 1, 1)).allowed)
        # The cap is policy, not persisted: restore takes it again,
        # and a larger operator-verified cap resumes after a gap.
        restored = TrustedClockAdapter.restore(
            "ntp-a", 5, clock.encode_state(), max_future_jump=10)
        self.assertEqual(restored.max_future_jump, 10)
        self.assertFalse(
            restored.accept(ClockReading("ntp-a", 111, 1)).allowed)
        resumed = TrustedClockAdapter.restore(
            "ntp-a", 5, clock.encode_state(), max_future_jump=1000)
        self.assertTrue(
            resumed.accept(ClockReading("ntp-a", 111, 1)).allowed)
        for bad_cap in (-1, True, "10"):
            with self.assertRaises(ValueError):
                TrustedClockAdapter("ntp-a", max_uncertainty=5,
                                    max_future_jump=bad_cap)

    def capture(self, **over):
        fields = dict(capture_id="c1", source_ref="pkg",
                      content_digest="abcd1234", observed_at=100,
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

    def test_capture_hex_digest_and_expiry_order(self):
        self.assertTrue(self.validate(
            self.capture(content_digest="AB12cd")).allowed)
        for bad in ("digest-a", "abc", "0xab12", "", "ab 12",
                    "ab\n12", None, 1234):
            denied = self.validate(self.capture(content_digest=bad))
            self.assertFalse(denied.allowed, bad)
            self.assertIn("hex", denied.reasons[0])
        # expires_at must be strictly after observed_at, with its
        # own reason even where freshness would also fail.
        for expires in (100, 99):
            denied = self.validate(self.capture(expires_at=expires))
            self.assertFalse(denied.allowed)
            self.assertIn("expires_at must be after observed_at",
                          denied.reasons[0])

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

    def test_delimiter_injection_rejected_without_advancing(self):
        ledger = DurableConsentLedger()
        for bad in ("own|er", "own\ner", "own\rer",
                    "owner\ngrant|owner|stage1|100|999"):
            with self.assertRaises(ValueError):
                ledger.record(ConsentEvent("grant", bad, "stage1", 100,
                                           expires_at=200))
            with self.assertRaises(ValueError):
                ledger.record(ConsentEvent("grant", "owner", bad, 100,
                                           expires_at=200))
        self.assertEqual(ledger.events, ())
        # Rejected events never committed the fence, so an earlier
        # legitimate event is still accepted.
        ledger.record(ConsentEvent("grant", "owner", "stage1", 50,
                                   expires_at=200))
        self.assertTrue(ledger.current("owner", "stage1", 60).allowed)

    def crafted_state(self, high_water, event_lines):
        fence = DurableConsentFence()
        if high_water is not None:
            fence.commit(high_water)
        lines = [_LEDGER_MAGIC, fence.encode_state().decode()]
        lines.extend(event_lines)
        body = "\n".join(lines)
        return (body + "\n" + f"{_checksum(body)}").encode()

    def test_decode_state_validates_semantics_not_just_checksum(self):
        grant = "grant|owner|stage1|100|300"
        # A valid crafted state still decodes.
        ok = DurableConsentLedger.decode_state(
            self.crafted_state(160, [grant,
                                     "withdraw|owner|stage1|160|none"]))
        self.assertFalse(ok.current("owner", "stage1", 170).allowed)
        bad_states = [
            # out of order: older grant appended after withdrawal
            self.crafted_state(160, ["withdraw|owner|stage1|160|none",
                                     grant]),
            # event past the fence high-water mark
            self.crafted_state(100, ["grant|owner|stage1|200|300"]),
            # events with no high-water mark at all
            self.crafted_state(None, [grant]),
            # grant expiry not after its start / missing expiry
            self.crafted_state(100, ["grant|owner|stage1|100|100"]),
            self.crafted_state(100, ["grant|owner|stage1|100|none"]),
            # only grants carry expiry
            self.crafted_state(100, ["deny|owner|stage1|100|300"]),
            self.crafted_state(100, ["withdraw|owner|stage1|100|300"]),
            # empty / whitespace-padded subject or scope
            self.crafted_state(100, ["grant||stage1|100|300"]),
            self.crafted_state(100, ["grant| owner|stage1|100|300"]),
            self.crafted_state(100, ["grant|owner||100|300"]),
        ]
        for raw in bad_states:
            with self.assertRaises(ValueError, msg=raw):
                DurableConsentLedger.decode_state(raw)

    def test_current_selects_by_timestamp_deterministically(self):
        # Directly-constructed, out-of-order tuple: the withdrawal
        # at 160 decides, not the grant at 120 listed after it.
        ledger = DurableConsentLedger(events=(
            ConsentEvent("grant", "owner", "stage1", 100,
                         expires_at=300),
            ConsentEvent("withdraw", "owner", "stage1", 160),
            ConsentEvent("grant", "owner", "stage1", 120,
                         expires_at=300)))
        self.assertFalse(ledger.current("owner", "stage1", 170).allowed)
        # Ties at one timestamp break by ledger position.
        tied = DurableConsentLedger(events=(
            ConsentEvent("grant", "owner", "stage1", 100,
                         expires_at=300),
            ConsentEvent("withdraw", "owner", "stage1", 100)))
        self.assertFalse(tied.current("owner", "stage1", 110).allowed)
        tied = DurableConsentLedger(events=(
            ConsentEvent("withdraw", "owner", "stage1", 100),
            ConsentEvent("grant", "owner", "stage1", 100,
                         expires_at=300)))
        self.assertTrue(tied.current("owner", "stage1", 110).allowed)
        # An event not yet in effect at the sampled time does not
        # decide, and a grant does not allow before its start.
        future = DurableConsentLedger(events=(
            ConsentEvent("grant", "owner", "stage1", 100,
                         expires_at=300),
            ConsentEvent("withdraw", "owner", "stage1", 200)))
        self.assertTrue(future.current("owner", "stage1", 150).allowed)
        early = DurableConsentLedger(events=(
            ConsentEvent("grant", "owner", "stage1", 100,
                         expires_at=300),))
        self.assertFalse(early.current("owner", "stage1", 50).allowed)

    def test_ledger_future_jump_cap_record_and_current(self):
        ledger = DurableConsentLedger(max_future_jump=10)
        ledger.record(ConsentEvent("grant", "owner", "stage1", 100,
                                   expires_at=1000))
        with self.assertRaisesRegex(ValueError, "future jump"):
            ledger.record(ConsentEvent("withdraw", "owner", "stage1",
                                       111))
        self.assertEqual(len(ledger.events), 1)
        # Exactly at the cap is accepted; the rejected jump left
        # the fence where it was.
        ledger.record(ConsentEvent("withdraw", "owner", "stage1", 110))
        # Gate sampling past the cap is denied without poisoning
        # the fence, so a legitimate sample still works after it.
        gate = DurableConsentLedger(max_future_jump=10)
        gate.record(ConsentEvent("grant", "owner", "stage1", 100,
                                 expires_at=1000))
        denied = gate.current("owner", "stage1", 100000)
        self.assertFalse(denied.allowed)
        self.assertIn("future jump", denied.reasons[0])
        self.assertTrue(gate.current("owner", "stage1", 105).allowed)
        # Default cap is documented and decode takes the cap again.
        self.assertEqual(DurableConsentLedger().max_future_jump,
                         DEFAULT_MAX_FUTURE_JUMP)
        restored = DurableConsentLedger.decode_state(
            gate.encode_state(), max_future_jump=10)
        self.assertEqual(restored.max_future_jump, 10)
        for bad_cap in (-1, True, "10"):
            with self.assertRaises(ValueError):
                DurableConsentLedger(max_future_jump=bad_cap)


if __name__ == "__main__":
    unittest.main()
