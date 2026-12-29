"""G2 local exercise: consent durable fence across restart.

Executes locally what can be executed without consent identity,
authentication, a UI/API, or a real process restart: a consent
ledger is driven through grant, withdraw, and expiry, and after
every event only the encoded state bytes survive -- the ledger
object is discarded and rebuilt from those bytes alone, which is
the strongest restart simulation available in-process. Rollback
of event/gate time after such a restart must stay rejected, an
expired grant must not revive, and tampered state bytes must be
refused.

Known limitation, demonstrated not hidden: replaying an older
valid state snapshot (taken before a withdrawal) revives the
grant, because nothing here anchors the latest state outside
the caller's storage. Consent identity/authentication, schema
adoption, and UI/API evidence remain pending, so this
integration-kind local exercise closes no step: G2 remains
OPEN, 0 steps close, Q6 remains GATE FAIL / DO NOT QUALIFY.
"""
from dataclasses import dataclass

from .closure_batch2 import ALLOWED, DENIED
from .closure_batch3 import ConsentEvent, DurableConsentLedger

LOCAL_ONLY = "LOCAL_EXERCISE_ONLY"
EXERCISE_OK = "FENCE_SURVIVES_RESTART_LOCAL"
EXERCISE_FAIL = "EXERCISE_FAIL_CLOSED"
EVIDENCE_KIND = "integration"  # never "live" or "independent"


@dataclass(frozen=True)
class G2LocalResult:
    status: str
    outcome: str
    evidence_kind: str
    grant_survives_restart: bool
    withdraw_survives_restart: bool
    rollback_rejected_after_restart: bool
    expired_not_revived: bool
    tamper_rejected: bool
    stale_snapshot_revives: bool
    steps_closed: int
    gates_closed: int
    reasons: tuple


def _restart(state_bytes):
    """Rebuild a ledger from persisted bytes alone."""
    return DurableConsentLedger.decode_state(state_bytes)


def run_local_exercise(subject="subject-a", scope="stage-1"):
    reasons = []
    grant_ok = withdraw_ok = rollback_ok = False
    expiry_ok = tamper_ok = stale_revives = False
    try:
        ledger = DurableConsentLedger()
        state = ledger.record(ConsentEvent(
            "grant", subject, scope, 100, expires_at=200))
        stale_state = state  # snapshot before withdrawal
        ledger = _restart(state)
        grant_ok = ledger.current(subject, scope, 150).outcome == ALLOWED

        state = ledger.record(ConsentEvent(
            "withdraw", subject, scope, 160))
        ledger = _restart(state)
        withdraw_ok = ledger.current(
            subject, scope, 170).outcome == DENIED

        # Rollback after restart: gate sample and new event both
        # earlier than the persisted high-water mark are refused.
        gate = ledger.current(subject, scope, 120)
        event_refused = False
        try:
            ledger.record(ConsentEvent("grant", subject, scope, 130,
                                       expires_at=300))
        except ValueError:
            event_refused = True
        rollback_ok = gate.outcome == DENIED and event_refused

        # Expiry: fresh grant, restart past expiry, then rollback
        # into the grant window must not revive it.
        ledger2 = DurableConsentLedger()
        state2 = ledger2.record(ConsentEvent(
            "grant", subject, scope, 100, expires_at=200))
        ledger2 = _restart(state2)
        expired = ledger2.current(subject, scope, 250)
        revived = ledger2.current(subject, scope, 150)
        expiry_ok = (expired.outcome == DENIED
                     and revived.outcome == DENIED)

        # Tampered state bytes are refused at decode.
        tampered = state[:-2] + b"99" if state[-2:] != b"99" \
            else state[:-2] + b"98"
        try:
            _restart(tampered)
        except ValueError:
            tamper_ok = True

        # Limitation: an older valid snapshot still decodes and
        # revives the withdrawn grant. No external anchor pins
        # the latest state; this stays an open G2 reason.
        stale = _restart(stale_state)
        stale_revives = stale.current(
            subject, scope, 150).outcome == ALLOWED
    except Exception as exc:  # fail closed, never raise out
        reasons.append("exercise error: " + exc.__class__.__name__)

    checks = (grant_ok, withdraw_ok, rollback_ok, expiry_ok,
              tamper_ok)
    if not grant_ok:
        reasons.append("grant did not survive restart")
    if not withdraw_ok:
        reasons.append("withdrawal did not survive restart")
    if not rollback_ok:
        reasons.append("rollback not rejected after restart")
    if not expiry_ok:
        reasons.append("expired grant revived by rollback")
    if not tamper_ok:
        reasons.append("tampered state was accepted")
    if stale_revives:
        reasons.append(
            "stale snapshot replay revives consent: latest state "
            "is not anchored outside caller storage (OPEN-G2)")
    reasons.append(
        "consent identity/authentication, schema adoption and "
        "UI/API evidence remain pending; in-process byte restart "
        "is not live evidence (OPEN-G2)")
    ok = all(checks)
    return G2LocalResult(
        status=LOCAL_ONLY,
        outcome=EXERCISE_OK if ok else EXERCISE_FAIL,
        evidence_kind=EVIDENCE_KIND,
        grant_survives_restart=grant_ok,
        withdraw_survives_restart=withdraw_ok,
        rollback_rejected_after_restart=rollback_ok,
        expired_not_revived=expiry_ok,
        tamper_rejected=tamper_ok,
        stale_snapshot_revives=stale_revives,
        steps_closed=0,
        gates_closed=0,
        reasons=tuple(reasons),
    )
