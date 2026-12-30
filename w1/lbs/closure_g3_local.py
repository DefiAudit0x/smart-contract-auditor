"""G3 local exercise: anchor recovery across restart.

Executes locally what can be executed without independent anchor
custody, a real power-loss drill, or a real multiwriter
deployment: a Batch 3 anchor log is encoded to checksummed
canonical bytes, the log object is discarded, and recovery is
driven from those bytes alone -- the strongest restart
simulation available in-process. Conditional append on the
expected head must refuse a stale second writer after restart,
an unanchored local tail must be reported uncertain rather
than auto-trusted, a divergent local log must be reported as a
fork, and tampered bytes or entries must fail closed.

Known limitation, demonstrated not hidden: replaying an older
valid anchor snapshot is undetectable locally -- the stale log
recovers cleanly against itself even though newer entries were
anchored after the snapshot, because nothing here pins the
latest head in independent custody. Independent custody,
power-loss evidence, and multiwriter evidence remain pending
(OPEN-G3; D-ANCHOR-INFRA option A settled 2026-12-30), so this
integration-kind local exercise
closes no step: G3 remains OPEN, 0 steps close, Q6 remains
GATE FAIL / DO NOT QUALIFY.
"""
from dataclasses import dataclass

from .closure_batch3 import (
    AnchorEntry, AnchorLog, anchor_append, anchor_problems, recover)

LOCAL_ONLY = "LOCAL_EXERCISE_ONLY"
EXERCISE_OK = "ANCHOR_RECOVERY_LOCAL"
EXERCISE_FAIL = "EXERCISE_FAIL_CLOSED"
EVIDENCE_KIND = "integration"  # never "live" or "independent"

_MAGIC = "lbs-anchor-log-v1"


@dataclass(frozen=True)
class G3LocalResult:
    status: str
    outcome: str
    evidence_kind: str
    head_survives_restart: bool
    stale_writer_refused: bool
    replay_idempotent_conflict_refused: bool
    uncertain_tail_reported: bool
    fork_reported: bool
    behind_anchor_recovered: bool
    tamper_rejected: bool
    stale_snapshot_rollback_undetected: bool
    steps_closed: int
    gates_closed: int
    reasons: tuple


def _checksum(text):
    total = 0
    for char in text:
        total = (total * 131 + ord(char)) % 4294967296
    return total


def _parse_uint(text):
    value = 0
    for char in text:
        value = value * 10 + (ord(char) - 48)
    return value


def encode_anchor_log(log):
    """Canonical checksummed bytes for one anchor log. Refuses a
    log whose chain does not verify, so corrupt state is never
    persisted as if durable."""
    if type(log) is not AnchorLog:
        raise ValueError("AnchorLog required")
    problems = anchor_problems(log)
    if problems:
        raise ValueError("anchor log does not verify: " + problems[0])
    lines = [_MAGIC]
    for entry in log.entries:
        lines.append("|".join((
            f"{entry.sequence}", entry.record_id,
            entry.record_digest, entry.previous_digest,
            entry.entry_digest)))
    body = "\n".join(lines)
    return (body + "\n" + f"{_checksum(body)}").encode()


def decode_anchor_log(raw):
    """Rebuild an anchor log from persisted bytes alone. Any
    structural defect, checksum mismatch, or chain problem is
    refused fail-closed."""
    if type(raw) is not bytes:
        raise ValueError("anchor state must be bytes")
    try:
        text = raw.decode()
    except UnicodeDecodeError:
        raise ValueError("anchor state is not valid text")
    lines = text.split("\n")
    if len(lines) < 2 or lines[0] != _MAGIC:
        raise ValueError("unknown anchor state format")
    body = "\n".join(lines[:-1])
    if not lines[-1].isdigit() \
            or _checksum(body) != _parse_uint(lines[-1]):
        raise ValueError("anchor state checksum mismatch")
    entries = []
    for line in lines[1:-1]:
        parts = line.split("|")
        if len(parts) != 5 or not parts[0].isdigit():
            raise ValueError("invalid anchor entry in state")
        entries.append(AnchorEntry(
            sequence=_parse_uint(parts[0]), record_id=parts[1],
            record_digest=parts[2], previous_digest=parts[3],
            entry_digest=parts[4]))
    log = AnchorLog(entries=tuple(entries))
    problems = anchor_problems(log)
    if problems:
        raise ValueError("anchor chain does not verify: "
                         + problems[0])
    return log


def _append(log, record_id, record_digest):
    return anchor_append(log, record_id, record_digest,
                         expected_head=log.head_digest)


def run_local_exercise():
    reasons = []
    head_ok = stale_ok = replay_ok = False
    tail_ok = fork_ok = behind_ok = False
    tamper_ok = stale_undetected = False
    try:
        anchor = _append(_append(AnchorLog(), "r1", "d1"),
                         "r2", "d2")
        stale_state = encode_anchor_log(
            _append(AnchorLog(), "r1", "d1"))
        state = encode_anchor_log(anchor)
        head_before = anchor.head_digest
        del anchor
        anchor = decode_anchor_log(state)  # bytes-alone restart
        agreed = recover(anchor, anchor)
        head_ok = (anchor.head_digest == head_before
                   and anchor_problems(anchor) == []
                   and agreed.outcome == "RECOVERED"
                   and agreed.anchored_through == 2)

        # Two writers race on one head after restart: the first
        # conditional append moves the head, the second writer
        # holding the stale head is refused, not forked.
        raced_head = anchor.head_digest
        winner = anchor_append(anchor, "r3", "d3",
                               expected_head=raced_head)
        loser_refused = False
        try:
            anchor_append(winner, "r4", "d4",
                          expected_head=raced_head)
        except ValueError:
            loser_refused = True
        stale_ok = loser_refused and len(winner.entries) == 3

        # Replay of the same record is idempotent; the same
        # record_id with a different digest is refused.
        replay = anchor_append(winner, "r3", "d3",
                               expected_head=winner.head_digest)
        conflict_refused = False
        try:
            anchor_append(winner, "r3", "other",
                          expected_head=winner.head_digest)
        except ValueError:
            conflict_refused = True
        replay_ok = replay == winner and conflict_refused

        # Local entries past the anchor head are uncertain:
        # reported by id, never auto-trusted as durable.
        tail = recover(winner, anchor)
        tail_ok = (tail.outcome == "UNCERTAIN_TAIL"
                   and tail.anchored_through == 2
                   and tail.uncertain_record_ids == ("r3",))

        # A local log diverging from the anchor is a fork and
        # blocks recovery, at the first or a later sequence.
        fork_first = _append(AnchorLog(), "r1", "other")
        fork_later = _append(
            _append(AnchorLog(), "r1", "d1"), "r2", "other")
        fork_ok = (recover(fork_first, anchor).outcome == "FORK"
                   and recover(fork_later, anchor).outcome
                   == "FORK")

        # A local log behind the anchor recovers by adopting
        # the anchor head.
        behind = recover(AnchorLog(), anchor)
        behind_ok = (behind.outcome == "RECOVERED"
                     and behind.anchored_through == 2)

        # Tampered state bytes are refused at decode, and a
        # tampered entry digest is reported CORRUPT, never
        # recovered around.
        tampered = state[:-2] + b"99" if state[-2:] != b"99" \
            else state[:-2] + b"98"
        bytes_refused = False
        try:
            decode_anchor_log(tampered)
        except ValueError:
            bytes_refused = True
        second = anchor.entries[1]
        bad_entry = AnchorEntry(
            sequence=second.sequence, record_id=second.record_id,
            record_digest=second.record_digest,
            previous_digest=second.previous_digest,
            entry_digest="00000000")
        corrupt = AnchorLog(
            entries=(anchor.entries[0], bad_entry))
        tamper_ok = (bytes_refused
                     and recover(corrupt, anchor).outcome
                     == "CORRUPT"
                     and recover(anchor, corrupt).outcome
                     == "CORRUPT")

        # Limitation: an older valid snapshot still decodes and
        # recovers cleanly against itself, even though r2/r3
        # were anchored after it. No independent custody pins
        # the latest head; this stays an open G3 reason.
        stale = decode_anchor_log(stale_state)
        stale_undetected = (
            recover(stale, stale).outcome == "RECOVERED"
            and recover(winner, stale).outcome
            == "UNCERTAIN_TAIL")
    except Exception as exc:  # fail closed, never raise out
        reasons.append("exercise error: " + exc.__class__.__name__)

    checks = (head_ok, stale_ok, replay_ok, tail_ok, fork_ok,
              behind_ok, tamper_ok)
    if not head_ok:
        reasons.append("anchor head did not survive restart")
    if not stale_ok:
        reasons.append("stale writer was not refused")
    if not replay_ok:
        reasons.append("replay/conflict handling failed")
    if not tail_ok:
        reasons.append("uncertain tail was not reported")
    if not fork_ok:
        reasons.append("fork was not reported")
    if not behind_ok:
        reasons.append("behind-anchor recovery failed")
    if not tamper_ok:
        reasons.append("tampered anchor state was accepted")
    if stale_undetected:
        reasons.append(
            "stale snapshot rollback is undetectable locally: "
            "latest head is not pinned in independent custody "
            "(OPEN-G3)")
    reasons.append(
        "independent anchor custody, power-loss evidence and "
        "real multiwriter evidence remain pending; in-process "
        "byte restart is not live evidence (OPEN-G3)")
    ok = all(checks)
    return G3LocalResult(
        status=LOCAL_ONLY,
        outcome=EXERCISE_OK if ok else EXERCISE_FAIL,
        evidence_kind=EVIDENCE_KIND,
        head_survives_restart=head_ok,
        stale_writer_refused=stale_ok,
        replay_idempotent_conflict_refused=replay_ok,
        uncertain_tail_reported=tail_ok,
        fork_reported=fork_ok,
        behind_anchor_recovered=behind_ok,
        tamper_rejected=tamper_ok,
        stale_snapshot_rollback_undetected=stale_undetected,
        steps_closed=0,
        gates_closed=0,
        reasons=tuple(reasons),
    )
