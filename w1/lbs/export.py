"""Fixed LBS excerpt presentation; never accepts a custom outward claim."""
from . import evidence as e
from . import consent as c
from .delivery import DeliveryPayload, CurrentState
from . import verifier as v
from .qualification import QualificationRecord
from .revocation import current_status
from .ingest import load_log


def export_claim(payload, *, store, load_current, log_id, limitation=e.A3_LIMITATION):
    """Return (plain text, minimal dict), retaining all A3 even for withdrawals.

    Status is recomputed at export time; exports cannot revive withdrawn claims.
    No free-form title/claim/coverage override can introduce affirmative W1 claims.
    """
    if limitation != e.A3_LIMITATION or type(payload) is not DeliveryPayload:
        raise ValueError('complete verbatim A3 and LBS delivery payload required')
    payload.verify_integrity()
    with store.transaction() as tx:
        records, _ = tx.load()
        state = load_current()
        if (type(state) is not CurrentState or type(state.verifier) is not v.LBSVerifier or
                type(state.now) is not int):
            raise c.Held('current export authority required')
        q = next((r for _, r in records if type(r) is QualificationRecord and
            r.qualification_id == payload.qualification_id and
            r.integrity_digest == payload.qualification_record_ref), None)
        if q is None:
            raise c.Held('unknown export qualification')
        log = load_log(records, log_id=log_id, authorities=state.authorities, keys=state.keys)
        status = current_status(qualification=q, observed=state.observed,
            authority=state.authorities.get(q.issuer_id), log=log, now=state.now)
        admission = state.verifier.admission
        admission.verify_integrity()
        if admission.qualification.revoked or admission.observer_revoked:
            status = 'REVOKED'
        elif not admission.observer_effective_from <= state.now < admission.observer_expires_at:
            status = 'EXPIRED'
        else:
            try:
                q.bind(admission, preparation_ref=state.observed.preparation_ref,
                       endpoint_ref=state.observed.endpoint_ref)
            except ValueError:
                status = 'DRIFT'
        marked = log.claim_status(payload.release.disclosure.completed_evidence.integrity_digest, now=state.now)
        if marked == 'WITHDRAWN':
            status = 'WITHDRAWN'
        d = payload.release.disclosure
        submitted = d.interface_submitted_subsets
        scope = tuple((stage.stage_id, tuple((r.artifact_id, r.start, r.end)
            for r in stage.interface_submitted_subset)) for stage in submitted.stages)
        view = dict(label='LIMITED LOOPBACK ANALYSIS', standard=e.STANDARD,
            policy_digest=e.POLICY_DIGEST, qualification_id=q.qualification_id,
            qualification_ref=q.qualification_ref, qualification_record_ref=q.integrity_digest,
            run_ref=d.run_ref, evidence_ref=d.completed_evidence.integrity_digest,
            submitted_subset_ref=submitted.integrity_digest, interface_submitted_scope=scope,
            subset_statement='Interface-submitted subset only. Model-analyzed subset: UNKNOWN.',
            revocation_status=status, exported_at=state.now, limitation=limitation)
        # Scope content is identified by its immutable evidence ref; arbitrary
        # source filenames and model labels never become outward claim text.
        text = (f'{e.STANDARD} — LIMITED LOOPBACK ANALYSIS\n'
            f'Policy {e.POLICY_DIGEST}; qualification {q.qualification_id} / {q.qualification_ref}; '
            f'qualification record {q.integrity_digest}; run {d.run_ref}; '
            f'evidence {d.completed_evidence.integrity_digest}.\n'
            f'Interface-submitted subset {submitted.integrity_digest}. '
            f'{view["subset_statement"]}\nRevocation status: {status} at {state.now}.\n' + limitation)
        return text, view
