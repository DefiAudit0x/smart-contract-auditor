"""G4 local exercise: trusted capture admission end to end.

Executes locally what can be executed without a deployed capture
method, a real trusted clock source, or live capture evidence: a
Batch 3 clock adapter admits readings from one named source with
bounded uncertainty, a capture record is admitted only against an
accepted reading and inside its freshness window, and the adapter
state is discarded and rebuilt from encoded bytes alone -- the
strongest restart simulation available in-process. Untrusted
sources, excess uncertainty, rollback after restart, expired,
future, and too-old captures must all fail closed, and tampered
adapter state bytes must be refused.

Known limitations, demonstrated not hidden: the source name is
only a label, so any caller can forge a reading carrying the
trusted name and it is accepted; one far-future reading poisons
the fence and then legitimate readings are rejected as rollback;
and replaying an older valid adapter state snapshot revives
rollback, because nothing pins the latest state outside caller
storage. D-CAPTURE-METHOD and D-TRUSTED-CLOCK option A were settled
2026-12-30, but independent/live capture and clock evidence remain
required, so this integration-kind local exercise closes no step:
G4 remains OPEN, 0 steps close, Q6 remains GATE FAIL / DO NOT
QUALIFY.
"""
from dataclasses import dataclass

from .closure_batch2 import ALLOWED, DENIED, Decision
from .closure_batch3 import (
    CaptureRecord, ClockReading, TrustedClockAdapter,
    validate_capture)

LOCAL_ONLY = "LOCAL_EXERCISE_ONLY"
EXERCISE_OK = "TRUSTED_CAPTURE_LOCAL"
EXERCISE_FAIL = "EXERCISE_FAIL_CLOSED"
EVIDENCE_KIND = "integration"  # never "live" or "independent"

_SOURCE = "local-clock-a"
_MAX_UNCERTAINTY = 5
_MAX_AGE = 30


@dataclass(frozen=True)
class G4LocalResult:
    status: str
    outcome: str
    evidence_kind: str
    capture_admitted_fresh: bool
    untrusted_source_rejected: bool
    uncertainty_bound_enforced: bool
    rollback_rejected_after_restart: bool
    expired_future_stale_rejected: bool
    tamper_rejected: bool
    forged_source_name_accepted: bool
    far_future_poisons_fence: bool
    stale_state_replay_revives_rollback: bool
    steps_closed: int
    gates_closed: int
    reasons: tuple


def evaluate_capture(adapter, reading, record, max_age=_MAX_AGE):
    """Admit one capture against one clock reading.

    The reading must be accepted by the adapter first (named
    source, bounded uncertainty, no rollback); only then is the
    capture freshness gate evaluated at the reading's time. A
    denied reading denies the capture without evaluating it, so
    a capture can never be admitted on untrusted time."""
    if type(adapter) is not TrustedClockAdapter:
        return Decision(DENIED, ("TrustedClockAdapter required",))
    accepted = adapter.accept(reading)
    if accepted.outcome != ALLOWED:
        return Decision(
            DENIED,
            ("clock reading denied: " + accepted.reasons[0],))
    return validate_capture(
        record, now=reading.observed_at, max_age=max_age,
        clock_source=adapter.source,
        max_uncertainty=adapter.max_uncertainty)


def _capture(observed_at=1000, expires_at=1100, uncertainty=2,
             clock_source=_SOURCE):
    return CaptureRecord(
        capture_id="cap-1", source_ref="pkg-a",
        content_digest="digest-a", observed_at=observed_at,
        expires_at=expires_at, clock_source=clock_source,
        uncertainty=uncertainty)


def _validate(record, now):
    return validate_capture(
        record, now=now, max_age=_MAX_AGE, clock_source=_SOURCE,
        max_uncertainty=_MAX_UNCERTAINTY)


def run_local_exercise():
    reasons = []
    fresh_ok = untrusted_ok = uncertainty_ok = False
    rollback_ok = stale_ok = tamper_ok = False
    forged = poisoned = replay_revives = False
    try:
        adapter = TrustedClockAdapter(
            _SOURCE, max_uncertainty=_MAX_UNCERTAINTY)
        admitted = evaluate_capture(
            adapter, ClockReading(_SOURCE, 1010, 2), _capture())
        fresh_ok = admitted.outcome == ALLOWED

        # A reading from any other source denies the capture,
        # and a capture stamped by another source is denied
        # even at a fresh time.
        other_reading = evaluate_capture(
            TrustedClockAdapter(_SOURCE,
                                max_uncertainty=_MAX_UNCERTAINTY),
            ClockReading("other-clock", 1010, 1), _capture())
        other_capture = _validate(
            _capture(clock_source="other-clock"), now=1010)
        untrusted_ok = (other_reading.outcome == DENIED
                        and other_capture.outcome == DENIED)

        # Uncertainty is bounded on the reading and charged
        # against capture freshness: at now=1028 the earliest
        # possible observation is exactly max_age old and the
        # capture passes; one second later it is refused.
        wide_reading = evaluate_capture(
            TrustedClockAdapter(_SOURCE,
                                max_uncertainty=_MAX_UNCERTAINTY),
            ClockReading(_SOURCE, 1010, 9), _capture())
        uncertainty_ok = (
            wide_reading.outcome == DENIED
            and _validate(_capture(uncertainty=9),
                          now=1010).outcome == DENIED
            and _validate(_capture(), now=1028).outcome == ALLOWED
            and _validate(_capture(), now=1029).outcome == DENIED)

        # Rollback stays rejected after a bytes-alone restart:
        # only the encoded adapter state survives.
        state = adapter.encode_state()
        del adapter
        restored = TrustedClockAdapter.restore(
            _SOURCE, _MAX_UNCERTAINTY, state)
        rollback_ok = (
            restored.accept(
                ClockReading(_SOURCE, 1009, 1)).outcome == DENIED
            and evaluate_capture(
                restored, ClockReading(_SOURCE, 1005, 1),
                _capture()).outcome == DENIED
            and restored.accept(
                ClockReading(_SOURCE, 1010, 1)).outcome == ALLOWED)

        # Expired, future-observed, and too-old captures are
        # refused at the freshness gate.
        stale_ok = (
            _validate(_capture(), now=1100).outcome == DENIED
            and _validate(_capture(), now=999).outcome == DENIED
            and _validate(_capture(expires_at=2000),
                          now=1040).outcome == DENIED)

        # Tampered adapter state bytes are refused at restore.
        tampered = state[:-2] + b"99" if state[-2:] != b"99" \
            else state[:-2] + b"98"
        try:
            TrustedClockAdapter.restore(
                _SOURCE, _MAX_UNCERTAINTY, tampered)
        except ValueError:
            tamper_ok = True

        # Limitation: the source name is a label, not proof.
        # A forged reading carrying the trusted name is
        # accepted; no authentication binds it to a real clock.
        forged = TrustedClockAdapter(
            _SOURCE, max_uncertainty=_MAX_UNCERTAINTY).accept(
                ClockReading(_SOURCE, 1010, 1)).outcome == ALLOWED

        # Limitation: one far-future reading poisons the
        # fence; legitimate later readings then look like
        # rollback and are rejected.
        poison_adapter = TrustedClockAdapter(
            _SOURCE, max_uncertainty=_MAX_UNCERTAINTY)
        poison_adapter.accept(ClockReading(_SOURCE, 1000000000, 1))
        poisoned = poison_adapter.accept(
            ClockReading(_SOURCE, 1011, 1)).outcome == DENIED

        # Limitation: an older valid state snapshot still
        # restores, so time can roll back past newer accepted
        # readings. No external anchor pins the latest state.
        replay_adapter = TrustedClockAdapter(
            _SOURCE, max_uncertainty=_MAX_UNCERTAINTY)
        replay_adapter.accept(ClockReading(_SOURCE, 1000, 1))
        old_state = replay_adapter.encode_state()
        replay_adapter.accept(ClockReading(_SOURCE, 2000, 1))
        replayed = TrustedClockAdapter.restore(
            _SOURCE, _MAX_UNCERTAINTY, old_state)
        replay_revives = replayed.accept(
            ClockReading(_SOURCE, 1500, 1)).outcome == ALLOWED
    except Exception as exc:  # fail closed, never raise out
        reasons.append("exercise error: " + exc.__class__.__name__)

    checks = (fresh_ok, untrusted_ok, uncertainty_ok,
              rollback_ok, stale_ok, tamper_ok)
    if not fresh_ok:
        reasons.append("fresh capture was not admitted")
    if not untrusted_ok:
        reasons.append("untrusted clock source was accepted")
    if not uncertainty_ok:
        reasons.append("uncertainty bound was not enforced")
    if not rollback_ok:
        reasons.append("rollback not rejected after restart")
    if not stale_ok:
        reasons.append("expired/future/stale capture accepted")
    if not tamper_ok:
        reasons.append("tampered adapter state was accepted")
    if forged:
        reasons.append(
            "forged reading with the trusted source name is "
            "accepted: source identity is not authenticated "
            "(OPEN-G4)")
    if poisoned:
        reasons.append(
            "far-future reading poisons the fence and blocks "
            "legitimate readings (OPEN-G4)")
    if replay_revives:
        reasons.append(
            "stale adapter state replay revives rollback: "
            "latest state is not anchored outside caller "
            "storage (OPEN-G4)")
    reasons.append(
        "D-CAPTURE-METHOD and D-TRUSTED-CLOCK settled option A; "
        "independent/live capture and clock evidence remain "
        "required; in-process exercise is not "
        "live evidence (OPEN-G4)")
    ok = all(checks)
    return G4LocalResult(
        status=LOCAL_ONLY,
        outcome=EXERCISE_OK if ok else EXERCISE_FAIL,
        evidence_kind=EVIDENCE_KIND,
        capture_admitted_fresh=fresh_ok,
        untrusted_source_rejected=untrusted_ok,
        uncertainty_bound_enforced=uncertainty_ok,
        rollback_rejected_after_restart=rollback_ok,
        expired_future_stale_rejected=stale_ok,
        tamper_rejected=tamper_ok,
        forged_source_name_accepted=forged,
        far_future_poisons_fence=poisoned,
        stale_state_replay_revives_rollback=replay_revives,
        steps_closed=0,
        gates_closed=0,
        reasons=tuple(reasons),
    )
