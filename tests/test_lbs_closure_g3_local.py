import unittest
from dataclasses import replace

from w1.lbs.closure_batch3 import AnchorLog, anchor_append, recover
from w1.lbs.closure_g3_local import (
    EVIDENCE_KIND,
    EXERCISE_OK,
    LOCAL_ONLY,
    decode_anchor_log,
    encode_anchor_log,
    run_local_exercise,
)


def anchored(*records):
    log = AnchorLog()
    for record_id, digest in records:
        log = anchor_append(log, record_id, digest,
                            expected_head=log.head_digest)
    return log


class G3LocalExerciseTests(unittest.TestCase):
    def test_exercise_ok_but_closes_nothing(self):
        result = run_local_exercise()
        self.assertEqual(result.status, LOCAL_ONLY)
        self.assertEqual(result.outcome, EXERCISE_OK)
        self.assertEqual(result.evidence_kind, "integration")
        self.assertEqual(EVIDENCE_KIND, "integration")
        self.assertEqual(result.steps_closed, 0)
        self.assertEqual(result.gates_closed, 0)
        self.assertTrue(any("OPEN-G3" in r for r in result.reasons))

    def test_head_survives_byte_restart(self):
        self.assertTrue(run_local_exercise().head_survives_restart)
        log = anchored(("r1", "d1"), ("r2", "d2"))
        state = encode_anchor_log(log)
        del log
        rebuilt = decode_anchor_log(state)
        self.assertEqual(len(rebuilt.entries), 2)
        self.assertEqual(rebuilt.entries[1].record_id, "r2")

    def test_empty_log_roundtrip(self):
        rebuilt = decode_anchor_log(encode_anchor_log(AnchorLog()))
        self.assertEqual(rebuilt.entries, ())
        self.assertEqual(rebuilt.head_digest, "genesis")

    def test_stale_writer_refused_after_restart(self):
        self.assertTrue(run_local_exercise().stale_writer_refused)

    def test_replay_idempotent_conflict_refused(self):
        result = run_local_exercise()
        self.assertTrue(result.replay_idempotent_conflict_refused)

    def test_uncertain_tail_and_fork_and_behind(self):
        result = run_local_exercise()
        self.assertTrue(result.uncertain_tail_reported)
        self.assertTrue(result.fork_reported)
        self.assertTrue(result.behind_anchor_recovered)

    def test_tampered_bytes_and_entry_rejected(self):
        self.assertTrue(run_local_exercise().tamper_rejected)
        log = anchored(("r1", "d1"))
        state = encode_anchor_log(log)
        with self.assertRaises(ValueError):
            decode_anchor_log(state + b"extra")
        with self.assertRaises(ValueError):
            decode_anchor_log(b"not anchor state")
        bad = AnchorLog(entries=(
            replace(log.entries[0], record_digest="other"),))
        self.assertEqual(recover(bad, log).outcome, "CORRUPT")
        with self.assertRaises(ValueError):
            encode_anchor_log(bad)

    def test_stale_snapshot_limitation_is_reported(self):
        result = run_local_exercise()
        self.assertTrue(result.stale_snapshot_rollback_undetected)
        self.assertTrue(
            any("stale snapshot" in r for r in result.reasons))


if __name__ == "__main__":
    unittest.main()
