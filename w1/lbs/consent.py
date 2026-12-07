"""LBS-only immutable disclosures, ordered elections and fail-closed release.

No authentication or qualification is issued here. Hosts supply authenticated
actor mappings, durably anchored current histories and verifier trust roots.
No UI action is selected by default. No I/O, network or application hooks.
"""
from dataclasses import dataclass, replace, fields
from . import evidence as e
from . import verifier as v
from . import subset as sub
from .outcomes import StageStatus as S

ACTIONS = ('Authorize source-submission scope', 'Authorize limited assurance/profile',
           'Revise submission', 'Cancel')
PRESELECTED_ACTION = None


class Held(ValueError):
    """Work or substantive release is withheld."""


@dataclass(frozen=True, kw_only=True)
class Disclosure(e.Record):
    phase: str
    issued_at: int
    run_ref: str
    snapshot_ref: str
    qualification_ref: str
    deployment: e.Deployment
    observer: e.ObserverAuthority
    original_requested_scope: tuple[v.Region, ...]
    admitted_source_scope: tuple[v.Region, ...]
    proposed_source_scope: tuple[v.Region, ...]
    known_omissions: tuple[v.Region, ...]
    stage_duties: tuple[v.StagePlan, ...]
    service_limitations: str
    findings_limitations: str
    trust_assumptions: str
    operating_envelope_ref: str
    actual_conditions_ref: str
    interface_submitted_subsets: sub.SubmittedSubset | None
    completed_evidence: v.Verification | None
    result_refs: tuple[str, ...]
    raw_response_digests: tuple[str, ...]
    result_text_digests: tuple[str, ...]
    report_digest: str | None
    work_disclosure_ref: str | None

    def validate(self):
        if self.phase not in ('work', 'release') or self.issued_at < 0:
            raise ValueError('explicit work/release disclosure required')
        if (not self.original_requested_scope or not self.admitted_source_scope or
                len(self.stage_duties) != 2 or
                self.operating_envelope_ref != self.deployment.operating_envelope_ref or
                self.qualification_ref != self.deployment.qualification_ref):
            raise ValueError('scope, duties and qualified deployment/envelope required')
        for ref in (*self.result_refs, *self.raw_response_digests, *self.result_text_digests):
            e.require_ref(ref)
        if self.phase == 'work':
            if (self.proposed_source_scope != self.admitted_source_scope or
                    self.interface_submitted_subsets is not None or self.completed_evidence is not None or
                    self.result_refs or self.raw_response_digests or self.result_text_digests or
                    self.report_digest is not None or self.work_disclosure_ref is not None):
                raise ValueError('pre-work disclosure contains proposed scope, never future results')
        else:
            d, s = self.completed_evidence, self.interface_submitted_subsets
            if (d is None or s is None or self.work_disclosure_ref is None or self.report_digest is None or
                    self.proposed_source_scope or len(self.result_refs) != 2 or
                    len(self.raw_response_digests) != 2 or len(self.result_text_digests) != 2):
                raise ValueError('final actual scope, completion and result bindings required')
            if (d.run_ref != self.run_ref or s.run_ref != self.run_ref or s.snapshot_ref != self.snapshot_ref or
                    d.qualification_ref != self.qualification_ref or d.observer_ref != self.observer.integrity_digest or
                    d.attempt_refs != tuple(stage.attempt_ref for stage in s.stages) or
                    self.raw_response_digests != tuple(o.raw_response_digest for o in d.actual_observations) or
                    self.result_text_digests != tuple(o.result_text_digest for o in d.actual_observations)):
                raise ValueError('final disclosure evidence/result identity conflict')


def disclose(*, admission, issued_at, service_limitations, findings_limitations,
             trust_assumptions, actual_conditions_ref, attempts=(), proofs=(),
             verification=None, work_disclosure=None, report_digest=None):
    """Build a work proposal or a distinct final immutable disclosure."""
    admission.verify_integrity()
    final = verification is not None
    submitted = sub.map_run(admission=admission, attempts=attempts, proofs=proofs) if final else None
    return Disclosure(phase='release' if final else 'work', issued_at=issued_at,
        run_ref=admission.run.integrity_digest, snapshot_ref=admission.run.snapshot.integrity_digest,
        qualification_ref=admission.qualification.qualification_ref, deployment=admission.deployment,
        observer=admission.observer, original_requested_scope=admission.scope.original_scope,
        admitted_source_scope=admission.scope.admitted_scope,
        proposed_source_scope=() if final else admission.scope.admitted_scope,
        known_omissions=admission.scope.exclusions, stage_duties=admission.scope.plans,
        service_limitations=service_limitations, findings_limitations=findings_limitations,
        trust_assumptions=trust_assumptions, operating_envelope_ref=admission.deployment.operating_envelope_ref,
        actual_conditions_ref=actual_conditions_ref, interface_submitted_subsets=submitted,
        completed_evidence=verification,
        result_refs=tuple(t.submission.result.integrity_digest for t in attempts) if final else (),
        raw_response_digests=tuple(t.submission.result.raw_response_digest for t in attempts) if final else (),
        result_text_digests=tuple(t.submission.result.result_text_digest for t in attempts) if final else (),
        report_digest=report_digest, work_disclosure_ref=work_disclosure.integrity_digest if final else None)


@dataclass(frozen=True, kw_only=True)
class ConsentEvent(e.Record):
    sequence: int
    previous_ref: str | None
    occurred_at: int
    actor_ref: str
    authentication_ref: str
    decision_ref: str
    disclosure_ref: str
    phase: str
    action: str
    dimension: str | None
    invalidated_grant_refs: tuple[str, ...] = ()
    reason: str | None = None
    replacement_disclosure_ref: str | None = None

    def validate(self):
        if (self.sequence < 0 or self.occurred_at < 0 or self.phase not in ('work', 'release') or
                self.action not in ('authorize', 'revise', 'cancel', 'invalidate')):
            raise ValueError('unsupported consent event')
        if self.action == 'authorize':
            if self.dimension not in ('scope', 'profile'):
                raise ValueError('separate authorization dimension required')
        elif self.dimension is not None:
            raise ValueError('control event applies to the entire decision')
        if self.action == 'invalidate' and (not self.reason or not self.invalidated_grant_refs):
            raise ValueError('invalidation must retain grants, reason and time')
        if self.action != 'invalidate' and (self.invalidated_grant_refs or self.reason is not None or
                                           self.replacement_disclosure_ref is not None):
            raise ValueError('invalidation metadata on wrong action')
        for ref in self.invalidated_grant_refs:
            e.require_ref(ref)


@dataclass(frozen=True, kw_only=True)
class ConsentLedger(e.Record):
    events: tuple[ConsentEvent, ...] = ()

    def validate(self):
        previous, last_time, seen = None, -1, {}
        for index, event in enumerate(self.events):
            if event.sequence != index or event.previous_ref != previous or event.occurred_at < last_time:
                raise ValueError('ambiguous event ordering')
            for ref in event.invalidated_grant_refs:
                if ref not in seen or seen[ref].action != 'authorize':
                    raise ValueError('invalidation must identify retained earlier grants')
            seen[event.integrity_digest] = event
            previous, last_time = event.integrity_digest, event.occurred_at

    @property
    def head(self):
        self.verify_integrity()
        return self.integrity_digest

    def append(self, **values):
        self.verify_integrity()
        event = ConsentEvent(sequence=len(self.events),
            previous_ref=self.events[-1].integrity_digest if self.events else None, **values)
        return replace(self, events=(*self.events, event))


def grants(*, ledger, expected_head, disclosure, actor_ref, authentication_ref, now):
    """Return the unique latest two affirmative events, or hold.

    The expected head and authenticated actor mapping MUST come from trusted
    host state, never from a request. History truncation cannot be accepted.
    """
    e.require_ref(actor_ref)
    e.require_ref(authentication_ref)
    ledger.verify_integrity()
    disclosure.verify_integrity()
    if ledger.head != expected_head:
        raise Held('consent anchor changed')
    invalidated, latest, barrier = set(), {}, -1
    for event in ledger.events:
        if event.occurred_at > now:
            raise Held('future/ambiguous consent event')
        invalidated.update(event.invalidated_grant_refs)
        if event.actor_ref != actor_ref or event.authentication_ref != authentication_ref:
            raise Held('unauthenticated or differently mapped actor history')
        if event.action in ('cancel', 'revise'):
            barrier = event.sequence
        if event.phase != disclosure.phase:
            continue
        if event.action == 'authorize':
            # Latest per dimension is global in this actor's run history:
            # returning to an old disclosure cannot revive its old grants.
            latest[event.dimension] = event
    selected = tuple(latest.get(d) for d in ('scope', 'profile'))
    if any(g is None or g.sequence <= barrier or g.disclosure_ref != disclosure.integrity_digest or
           g.integrity_digest in invalidated or g.occurred_at < disclosure.issued_at for g in selected):
        raise Held('missing, cancelled, superseded or invalidated scope/profile grants')
    if selected[0].decision_ref != selected[1].decision_ref:
        raise Held('dimensions belong to different decisions')
    return selected


# Fields which affect further work; result/final-only fields invalidate release.
WORK_TERMS = ('standard', 'policy_digest', 'limitation', 'snapshot_ref', 'run_ref',
    'qualification_ref', 'deployment', 'observer', 'original_requested_scope',
    'admitted_source_scope', 'known_omissions', 'stage_duties', 'service_limitations', 'findings_limitations',
    'trust_assumptions', 'operating_envelope_ref', 'actual_conditions_ref')


def material_change(*, ledger, old, new, occurred_at, actor_ref, authentication_ref, decision_ref):
    """Append invalidation; never rewrite prior work or approval records.

    A normal proposed-to-actual finalization keeps unchanged work terms. Any
    same-phase disclosure change still requires new exact-disclosure grants.
    Replacement approvals are later events linked by replacement disclosure.
    """
    old.verify_integrity()
    new.verify_integrity()
    changed = tuple(f.name for f in fields(old) if f.name != 'integrity_digest' and
                    getattr(old, f.name) != getattr(new, f.name))
    if not changed:
        return ledger
    work_changed = any(name in changed for name in WORK_TERMS)
    # Submitted regions changing between final disclosures also affect work.
    if old.phase == new.phase == 'release' and tuple(s.interface_submitted_subset for s in old.interface_submitted_subsets.stages) != tuple(s.interface_submitted_subset for s in new.interface_submitted_subsets.stages):
        work_changed = True
    targets = tuple(event.integrity_digest for event in ledger.events if event.action == 'authorize' and
                    (event.phase == 'release' or work_changed or
                     (old.phase == new.phase == 'work' and event.disclosure_ref == old.integrity_digest)))
    if not targets:
        return ledger
    return ledger.append(occurred_at=occurred_at, actor_ref=actor_ref,
        authentication_ref=authentication_ref, decision_ref=decision_ref,
        disclosure_ref=old.integrity_digest, phase=old.phase, action='invalidate', dimension=None,
        invalidated_grant_refs=targets, reason='material change: ' + ', '.join(changed),
        replacement_disclosure_ref=new.integrity_digest)


def permit_work(*, disclosure, admission, ledger, expected_head, actor_ref, authentication_ref, now):
    """Prospective permission only; scope/deployment/observer/envelope are exact."""
    admission.verify_integrity()
    if disclosure.phase != 'work' or disclosure.issued_at > now:
        raise Held('a prospective work election is required')
    pairs = ((disclosure.run_ref, admission.run.integrity_digest),
             (disclosure.snapshot_ref, admission.run.snapshot.integrity_digest),
             (disclosure.deployment, admission.deployment), (disclosure.observer, admission.observer),
             (disclosure.original_requested_scope, admission.scope.original_scope),
             (disclosure.admitted_source_scope, admission.scope.admitted_scope),
             (disclosure.stage_duties, admission.scope.plans),
             (disclosure.known_omissions, admission.scope.exclusions))
    q = admission.qualification
    if (any(a != b for a, b in pairs) or q.revoked or admission.observer_revoked or
            not q.effective_from <= now < q.expires_at or
            not admission.observer_effective_from <= now < admission.observer_expires_at):
        raise Held('changed work terms or ineffective qualification/observer')
    selected = grants(ledger=ledger, expected_head=expected_head, disclosure=disclosure,
                      actor_ref=actor_ref, authentication_ref=authentication_ref, now=now)
    if selected[0].decision_ref != admission.scope.prework_ref:
        raise Held('work decision differs from admitted election')
    return selected


@dataclass(frozen=True, kw_only=True)
class ReleasedRecord(e.Record):
    disclosure: Disclosure
    consent_head_ref: str
    work_grant_refs: tuple[str, ...]
    release_grant_refs: tuple[str, ...]
    recheck_verification: v.Verification
    released_at: int
    claim: str

    def validate(self):
        if (self.disclosure.phase != 'release' or len(self.work_grant_refs) != 2 or
                len(self.release_grant_refs) != 2 or self.recheck_verification.status != 'LBS_ACCEPTED' or
                'LIMITED LOOPBACK ANALYSIS' not in self.claim or e.A3_LIMITATION not in self.claim):
            raise ValueError('incomplete limited release record')
        for ref in (*self.work_grant_refs, *self.release_grant_refs):
            e.require_ref(ref)

    @property
    def model_analyzed_subset(self):
        return 'UNKNOWN'

    @property
    def downstream_preservation(self):
        return None


def release(*, disclosure, work_disclosure, attempts, proofs, receipts, now,
            actor_ref, authentication_ref, load_current, retained_attempts=()):
    """Recheck immediately using host-supplied current anchored trust state.

    load_current() returns (LBSVerifier, ConsentLedger, independently stored head).
    It must refresh revocations, dependency access, cancellation and admission.
    There is no stale-state or boolean-success fallback. Returned records are
    data, with no publication side effect. Persistence/delivery is Stage 2D.
    """
    try:
        verifier, ledger, anchor = load_current()
        if type(verifier) is not v.LBSVerifier or type(ledger) is not ConsentLedger:
            raise Held('unsupported current trust state')
        disclosure.verify_integrity()
        work_disclosure.verify_integrity()
        if (disclosure.phase != 'release' or disclosure.work_disclosure_ref != work_disclosure.integrity_digest or
                any(getattr(disclosure, name) != getattr(work_disclosure, name) for name in WORK_TERMS)):
            raise Held('final disclosure changed elected work terms')
        work = permit_work(disclosure=work_disclosure, admission=verifier.admission,
            ledger=ledger, expected_head=anchor, actor_ref=actor_ref,
            authentication_ref=authentication_ref, now=now)
        final = grants(ledger=ledger, expected_head=anchor, disclosure=disclosure,
            actor_ref=actor_ref, authentication_ref=authentication_ref, now=now)
        d = verifier.evaluate(attempts=attempts, region_evidence=proofs,
                              receipts=receipts, retained_attempts=retained_attempts, now=now)
        original = disclosure.completed_evidence
        if (d.status != 'LBS_ACCEPTED' or original.status != 'LBS_ACCEPTED' or
                not original.evaluated_at <= now < original.expires_at or
                d.admission_ref != original.admission_ref or d.attempt_refs != original.attempt_refs or
                d.scope_ref != original.scope_ref or d.qualification_ref != original.qualification_ref or
                d.actual_observations != original.actual_observations):
            raise Held('acceptance or final evidence bindings changed')
        mapped = sub.map_run(admission=verifier.admission, attempts=attempts, proofs=proofs)
        if (mapped != disclosure.interface_submitted_subsets or mapped.state != 'KNOWN' or
                not mapped.common_interface_submitted_subset or
                any(status != S.SUBMISSION_VERIFIED.value for stage in mapped.stages for status in
                    (stage.source_duty_status, stage.context_duty_status, stage.upstream_duty_status))):
            raise Held('missing source/context/upstream proof or empty/uncertain common subset')
        if disclosure.result_refs != tuple(t.submission.result.integrity_digest for t in attempts):
            raise Held('result identities changed')
        for t, observation in zip(attempts, d.actual_observations):
            if (t.disclosure_ref != work_disclosure.integrity_digest or
                    t.prework_election_ref != work[0].decision_ref or observation.invoked_at is None or
                    max(g.occurred_at for g in work) >= observation.invoked_at or
                    max(g.occurred_at for g in final) < original.evaluated_at or
                    disclosure.issued_at < original.evaluated_at):
                raise Held('consent cannot retrospectively authorize work or precede final evidence')
        # Read back disclosure, histories and every newly introduced dependency.
        # The verifier already independently reread the attempt dependencies.
        verifier._readback(disclosure)
        verifier._readback(work_disclosure)
        verifier._readback(ledger)
        current_verifier, current_ledger, current_anchor = load_current()
        current_ledger.verify_integrity()
        if (current_ledger.head != anchor or current_anchor != anchor or
                current_verifier.admission != verifier.admission or
                current_verifier._receipts != verifier._receipts or
                current_verifier._authority != verifier._authority):
            raise Held('trust state or cancellation changed during release recheck')
        claim = (f'{e.STANDARD} — LIMITED LOOPBACK ANALYSIS. Interface submission verified.\n'
                 f'Run {disclosure.run_ref}; snapshot {disclosure.snapshot_ref}; policy {e.POLICY_DIGEST}; '
                 f'qualification {disclosure.qualification_ref}; deployment {disclosure.deployment.integrity_digest}; '
                 f'envelope {disclosure.operating_envelope_ref}.\n'
                 f'Stages/attempts {tuple((o.stage_id, o.attempt_id) for o in d.actual_observations)}; '
                 f'runtime/build {disclosure.deployment.runtime_build_ref}; '
                 f'requested model {disclosure.deployment.requested_model_tag}; '
                 f'manifest {disclosure.deployment.manifest_digest}; '
                 f'complete weights {disclosure.deployment.weight_blob_digests}; '
                 f'endpoint {tuple(o.actual_peer for o in d.actual_observations)}.\n'
                 f'Per-stage/common interface-submitted subset: {mapped.integrity_digest}; '
                 f'final disclosure/results/report: {disclosure.integrity_digest}.\n'
                 'Model-analyzed subset: UNKNOWN. Actual downstream preservation: UNKNOWN.\n' + e.A3_LIMITATION)
        return ReleasedRecord(disclosure=disclosure, consent_head_ref=anchor,
            work_grant_refs=tuple(g.integrity_digest for g in work),
            release_grant_refs=tuple(g.integrity_digest for g in final),
            recheck_verification=d, released_at=now, claim=claim)
    except (ValueError, TypeError, AttributeError, KeyError) as exc:
        raise Held(str(exc)) from exc
