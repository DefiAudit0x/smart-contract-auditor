"""Atomic offline check-and-return. No transport, route or publication hook.

The file transaction serializes all participating ingestion, consent writes and
payload returns. Hosts must refresh external trust/observations inside the same
boundary; a cached boolean or an earlier successful release supplies no permit.
"""
from dataclasses import dataclass
from . import evidence as e
from . import consent as c
from . import verifier as v
from .qualification import QualificationRecord
from .revocation import require_current, ObservedIdentity
from .ingest import load_log


@dataclass(frozen=True, kw_only=True)
class CurrentState:
    verifier: v.LBSVerifier
    observed: ObservedIdentity
    authorities: dict
    keys: dict
    now: int


@dataclass(frozen=True, kw_only=True)
class DeliveryPayload(e.Record):
    release: c.ReleasedRecord
    qualification_id: str
    qualification_record_ref: str
    report_bytes: bytes
    revocation_status: str

    def validate(self):
        from .qualification import namespaced
        namespaced(self.qualification_id)
        if (self.revocation_status != 'EFFECTIVE' or
                e.digest(self.report_bytes) != self.release.disclosure.report_digest):
            raise ValueError('ineffective release or report binding mismatch')

    @property
    def claim(self):
        return self.release.claim


def checked_state(tx, *, load_current, qualification_id, log_id):
    """Fresh durable qualification, consent, authenticated events and host facts."""
    records, head = tx.load()
    state = load_current()
    if type(state) is not CurrentState or type(state.verifier) is not v.LBSVerifier or type(state.now) is not int:
        raise c.Held('explicit current verifier/authority state required')
    matches = [q for _, q in records if type(q) is QualificationRecord and q.qualification_id == qualification_id]
    if len(matches) != 1:
        raise c.Held('unknown/ambiguous qualification')
    q = matches[0]
    q.bind(state.verifier.admission, preparation_ref=state.observed.preparation_ref,
           endpoint_ref=state.observed.endpoint_ref)
    admission = state.verifier.admission
    if (admission.qualification.revoked or admission.observer_revoked or
            not admission.observer_effective_from <= state.now < admission.observer_expires_at):
        raise c.Held('ineffective current qualification/observer')
    log = load_log(records, log_id=log_id, authorities=state.authorities, keys=state.keys)
    require_current(qualification=q, observed=state.observed,
        authority=state.authorities.get(q.issuer_id), log=log, now=state.now)
    ledger = c.ConsentLedger(events=tuple(record for _, record in records if type(record) is c.ConsentEvent))
    return state, q, ledger, records, head


def deliver(*, store, load_current, qualification_id, log_id, disclosure,
            work_disclosure, attempts, proofs, receipts, actor_ref, authentication_ref,
            retained_attempts=()):
    """Return one complete immutable payload or raise Held; never cache payloads.

    Return inside the shared transaction is the delivery linearization point.
    Revocation committed before it blocks delivery. A later event withdraws the
    historical claim without mutating an already returned observation/payload.
    """
    try:
        with store.transaction() as tx:
            first, q, ledger, records, head = checked_state(tx, load_current=load_current,
                qualification_id=qualification_id, log_id=log_id)
            for attempt in (*attempts, *retained_attempts):
                if not any(type(r) is e.Attempt and r == attempt for _, r in records):
                    raise c.Held('attempt not independently persisted')
            def refresh():
                state, current_q, current_ledger, _, current_head = checked_state(tx,
                    load_current=load_current, qualification_id=qualification_id, log_id=log_id)
                if (current_head != head or current_q != q or state.now != first.now or
                        state.verifier.admission != first.verifier.admission or
                        state.verifier._authority != first.verifier._authority or
                        state.verifier._receipts != first.verifier._receipts):
                    raise c.Held('current state changed during delivery')
                return state.verifier, current_ledger, current_ledger.head
            released = c.release(disclosure=disclosure, work_disclosure=work_disclosure,
                attempts=attempts, proofs=proofs, receipts=receipts, now=first.now,
                actor_ref=actor_ref, authentication_ref=authentication_ref,
                load_current=refresh, retained_attempts=retained_attempts)
            # Final dependency read occurs inside the same boundary and is checked
            # before the last fresh authority/cancellation read. No partial yield.
            report = first.verifier._read_blob(disclosure.report_digest)
            if type(report) is not bytes or e.digest(report) != disclosure.report_digest:
                raise c.Held('report dependency mismatch')
            refresh()
            return DeliveryPayload(release=released, qualification_id=q.qualification_id,
                qualification_record_ref=q.integrity_digest, report_bytes=report,
                revocation_status='EFFECTIVE')
    except (ValueError, TypeError, AttributeError, KeyError, OSError) as exc:
        raise c.Held(str(exc)) from exc
