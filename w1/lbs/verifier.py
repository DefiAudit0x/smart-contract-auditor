"""Independent, offline LBS evaluator. No transport or application integration.

Trusted admission and independent review receipts are operator inputs, never
request fields. Receipt roots attest independently reviewed facts, not merely
observer assertions. Hashes authenticate bytes, not the truth of those facts.
The host must authenticate/install these roots; no deployment is built in.
"""
from dataclasses import dataclass, fields
import json
from . import evidence as e
from .outcomes import check_submission, StageStatus, Gate, GateName, GateState

EVALUATOR_VERSION = 'lbs-verifier-v1'
CODEC_VERSION = 'lbs-stage2b-json-v1'


class AdmissionError(ValueError):
    """Rejected LBS admission. There is no alternate-policy dispatch."""


@dataclass(frozen=True, kw_only=True)
class Artifact(e.Record):
    artifact_id: str
    data: bytes
    data_digest: str

    def validate(self):
        if e.digest(self.data) != self.data_digest:
            raise ValueError('artifact bytes differ from digest')


@dataclass(frozen=True, kw_only=True)
class Region(e.Record):
    artifact_id: str
    start: int
    end: int

    def validate(self):
        if not 0 <= self.start < self.end:
            raise ValueError('nonempty byte region required')


@dataclass(frozen=True, kw_only=True)
class Mapping(e.Record):
    source: Region
    target: Region


@dataclass(frozen=True, kw_only=True)
class Literal(e.Record):
    target: Region
    data: bytes


@dataclass(frozen=True, kw_only=True)
class Transformation(e.Record):
    operation: str
    inputs: tuple[str, ...]
    output: str
    mappings: tuple[Mapping, ...]
    literals: tuple[Literal, ...]
    actor_ref: str
    evidence_ref: str


@dataclass(frozen=True, kw_only=True)
class Obligation(e.Record):
    obligation_ref: str
    kind: str
    region: Region | None
    producing_stage: str | None

    def validate(self):
        if self.kind not in ('source', 'context', 'upstream'):
            raise ValueError('unsupported duty kind')
        if (self.kind == 'upstream') != (self.producing_stage is not None):
            raise ValueError('upstream requires fixed producer')
        if self.kind == 'upstream' and self.region is not None:
            raise ValueError('upstream means complete future producing result')


@dataclass(frozen=True, kw_only=True)
class StagePlan(e.Record):
    stage_id: str
    duty_ref: str
    obligations: tuple[Obligation, ...]

    def validate(self):
        refs = tuple(o.obligation_ref for o in self.obligations)
        if not refs or len(set(refs)) != len(refs):
            raise ValueError('unique fixed duties required')


@dataclass(frozen=True, kw_only=True)
class Scope(e.Record):
    inventory: tuple[Artifact, ...]
    original_scope: tuple[Region, ...]
    admitted_scope: tuple[Region, ...]
    exclusions: tuple[Region, ...]
    exclusion_reason_refs: tuple[str, ...]
    plans: tuple[StagePlan, ...]
    declared_at: int
    prework_ref: str

    def validate(self):
        if len(self.plans) != 2 or not self.original_scope or not self.admitted_scope:
            raise ValueError('two stage plans and nonempty prospective scope required')
        if len(self.exclusions) != len(self.exclusion_reason_refs):
            raise ValueError('every exclusion needs a reason')
        for ref in self.exclusion_reason_refs:
            e.require_ref(ref)
        artifacts = {a.artifact_id: a for a in self.inventory}
        if len(artifacts) != len(self.inventory):
            raise ValueError('duplicate inventory identity')
        def intervals(regions):
            result = []
            for r in regions:
                if r.artifact_id not in artifacts or r.end > len(artifacts[r.artifact_id].data):
                    raise ValueError('scope outside inventory')
                result.append((r.artifact_id, r.start, r.end))
            merged = []
            for aid, lo, hi in sorted(result):
                if merged and merged[-1][0] == aid and lo <= merged[-1][2]:
                    if lo < merged[-1][2]:
                        raise ValueError('overlapping scope regions')
                    merged[-1] = (aid, merged[-1][1], hi)
                else:
                    merged.append((aid, lo, hi))
            return merged
        original, admitted = intervals(self.original_scope), intervals(self.admitted_scope)
        if original != intervals((*self.admitted_scope, *self.exclusions)):
            raise ValueError('original scope must exactly partition into admitted and excluded')
        for plan in self.plans:
            source = intervals(tuple(o.region for o in plan.obligations if o.kind == 'source' and o.region))
            if source != admitted:
                raise ValueError('each stage must retain the declared source scope')


@dataclass(frozen=True, kw_only=True)
class Qualification(e.Record):
    qualification_ref: str
    owner_approval_ref: str
    variant: str
    run_ref: str
    deployment_ref: str
    observer_ref: str
    scope_ref: str
    effective_from: int
    expires_at: int
    revoked: bool

    def validate(self):
        if self.effective_from >= self.expires_at:
            raise ValueError('invalid qualification interval')


@dataclass(frozen=True, kw_only=True)
class Admission(e.Record):
    evaluator_version: str
    approval_ref: str
    run: e.Run
    qualification: Qualification
    observer: e.ObserverAuthority
    deployment: e.Deployment
    scope: Scope
    observer_effective_from: int
    observer_expires_at: int
    observer_revoked: bool

    def validate(self):
        q = self.qualification
        self.run.snapshot.source_bytes.decode('utf-8', 'strict')
        if (self.evaluator_version != EVALUATOR_VERSION or
                q.run_ref != self.run.integrity_digest or
                q.deployment_ref != self.deployment.integrity_digest or
                q.observer_ref != self.observer.integrity_digest or
                q.scope_ref != self.scope.integrity_digest or
                q.qualification_ref != self.deployment.qualification_ref or
                self.approval_ref != self.run.admission_ref or
                tuple(p.stage_id for p in self.scope.plans) != self.run.stage_roster):
            raise ValueError('admission identity/version/scope conflict')
        for region in self.scope.original_scope:
            artifact = next(a for a in self.scope.inventory if a.artifact_id == region.artifact_id)
            if artifact.data != self.run.snapshot.source_bytes:
                raise ValueError('source inventory must bind exact single-upload snapshot')
        if self.observer_effective_from >= self.observer_expires_at:
            raise ValueError('invalid observer interval')


@dataclass(frozen=True, kw_only=True)
class ReviewReceipt(e.Record):
    """Independent operator-reviewed A1 fact, pinned outside producer evidence.

    subject_ref binds the entire attempt (including history, duties, consent
    references and invocation). observed_ref binds the specific reviewed object.
    A PASS must be backed by preserved underlying evidence, not auto-issued.
    """
    kind: str
    subject_ref: str
    observed_ref: str
    authority_ref: str
    evidence_ref: str
    state: GateState
    invoked_at: int
    reviewed_at: int
    expires_at: int
    revoked: bool

    def validate(self):
        if self.kind not in ('connection', 'deployment', 'envelope', 'context',
                             'completion', 'governance', 'independent_acceptance'):
            raise ValueError('unsupported review method')
        if not self.invoked_at <= self.reviewed_at < self.expires_at:
            raise ValueError('invalid review interval')


@dataclass(frozen=True, kw_only=True)
class RegionEvidence(e.Record):
    attempt_ref: str
    scope_ref: str
    artifacts: tuple[Artifact, ...]
    transformations: tuple[Transformation, ...]
    final_artifact_id: str


@dataclass(frozen=True, kw_only=True)
class Observation(e.Record):
    """Actual client observations retained in every outward representation."""
    stage_id: str
    attempt_id: str
    snapshot_ref: str
    deployment: e.Deployment
    connection_ref: str
    configured_url: str
    requested_destination: str
    actual_peer: str
    listener_ref: str
    process_ref: str
    network_namespace_ref: str
    capture_point: str
    capture_kind: str
    send_outcome: str
    fresh_invocation: bool
    invoked_at: int | None
    request_entity_digest: str | None
    raw_response_digest: str | None
    result_text_digest: str | None


@dataclass(frozen=True, kw_only=True)
class Verification(e.Record):
    evaluator_version: str
    admission_ref: str
    qualification_ref: str
    scope_ref: str
    run_ref: str
    variant: str
    observer_ref: str
    evaluated_at: int
    expires_at: int
    attempt_refs: tuple[str, ...]
    stage_ids: tuple[str, ...]
    stage_statuses: tuple[str, ...]
    boundary_statuses: tuple[str, ...]
    provenance_statuses: tuple[str, ...]
    obligation_statuses: tuple[str, ...]
    gates: tuple[Gate, ...]
    actual_observations: tuple[Observation, ...]
    observations: tuple[str, ...]
    unknowns: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    revocation_status: str

    def validate(self):
        if self.evaluator_version != EVALUATOR_VERSION or self.revocation_status != 'effective':
            raise ValueError('unknown evaluator/authority state')
        arrays = (self.stage_ids, self.stage_statuses, self.boundary_statuses,
                  self.provenance_statuses, self.obligation_statuses, self.attempt_refs)
        if any(len(a) != 2 for a in arrays) or len(set(self.stage_ids)) != 2:
            raise ValueError('both fixed stages required')
        if tuple(o.stage_id for o in self.actual_observations) != self.stage_ids:
            raise ValueError('observations for both stages required')
        if set(g.name for g in self.gates) != set(GateName) or len(self.gates) != len(GateName):
            raise ValueError('all acceptance gates required exactly once')
        for status in (*self.stage_statuses, *self.boundary_statuses,
                       *self.provenance_statuses, *self.obligation_statuses):
            StageStatus(status)
        for ref in (*self.evidence_refs, *self.attempt_refs):
            e.require_ref(ref)

    @property
    def status(self):
        self.verify_integrity()
        return ('LBS_ACCEPTED' if all(s == StageStatus.SUBMISSION_VERIFIED for s in
                (*self.stage_statuses, *self.boundary_statuses, *self.provenance_statuses,
                 *self.obligation_statuses)) and all(g.state is GateState.PASS for g in self.gates)
                else 'LBS_NOT_ACCEPTED')


def _references(record):
    """External dependencies; embedded content is separately recomputed recursively."""
    embedded, refs = set(), set()
    def walk(value):
        if isinstance(value, e.Record):
            value.verify_integrity()
            embedded.add(value.integrity_digest)
            for f in fields(value):
                child = getattr(value, f.name)
                if f.name in ('integrity_digest', 'policy_digest'):
                    continue
                if f.name.endswith(('_ref', '_digest')) and isinstance(child, str):
                    refs.add(child)
                if f.name.endswith(('_refs', '_digests', 'obligations')) and isinstance(child, tuple):
                    refs.update(v for v in child if isinstance(v, str))
                walk(child)
        elif isinstance(value, tuple):
            for child in value:
                walk(child)
        elif isinstance(value, bytes):
            embedded.add(e.digest(value))
    walk(record)
    # Extracted text digest is checked against strict UTF-8 by Result.validate.
    def texts(value):
        if isinstance(value, e.Result):
            embedded.add(e.digest(value.result_text.encode('utf-8', 'strict')))
        if isinstance(value, e.Record):
            for f in fields(value):
                texts(getattr(value, f.name))
        elif isinstance(value, tuple):
            for child in value:
                texts(child)
    texts(record)
    return refs - embedded


def _reconcile(plan, scope, proof, attempt, upstream):
    """Byte-coordinate equivalent of the pure interval/chain algorithm.

    Existing mapping helpers live inside the legacy evaluator module, so this
    implementation stays independent. No evaluator or boundary code is reused.
    """
    unknown, loss = [], []
    if proof is None:
        return StageStatus.INCONCLUSIVE, ('region evidence missing',)
    proof.verify_integrity()
    if proof.attempt_ref != attempt.integrity_digest or proof.scope_ref != scope.integrity_digest:
        return StageStatus.MISMATCH, ('attempt/scope changed after admission',)
    artifacts = {a.artifact_id: a.data for a in proof.artifacts}
    if len(artifacts) != len(proof.artifacts):
        return StageStatus.INCONCLUSIVE, ('ambiguous artifact inventory',)
    roots = {a.artifact_id: a.data for a in scope.inventory}
    upstream_region = None
    if upstream is not None:
        aid, data = upstream
        roots[aid] = data
        if data:
            upstream_region = Region(artifact_id=aid, start=0, end=len(data))
    if any(artifacts.get(aid) != data for aid, data in roots.items()):
        return StageStatus.MISMATCH, ('original/context/upstream inventory changed',)
    final = artifacts.get(proof.final_artifact_id)
    if attempt.submission.decoded_prompt is None or final != attempt.submission.decoded_prompt.encode('utf-8'):
        return StageStatus.MISMATCH, ('final artifact differs from decoded submitted bytes',)
    available = set(roots)
    def valid(r):
        return r.artifact_id in artifacts and r.end <= len(artifacts[r.artifact_id])
    for t in proof.transformations:
        if t.operation not in ('exact-copy', 'concatenate'):
            return StageStatus.INCONCLUSIVE, ('unsupported transformation',)
        if t.output in available or t.output not in artifacts or not t.inputs or any(i not in available for i in t.inputs):
            return StageStatus.INCONCLUSIVE, ('cyclic/missing/overwritten chain',)
        if len(set(t.inputs)) != len(t.inputs):
            return StageStatus.INCONCLUSIVE, ('ambiguous input order',)
        coverage, order = [], []
        for m in t.mappings:
            s, d = m.source, m.target
            if s.artifact_id not in t.inputs or d.artifact_id != t.output or not valid(s) or not valid(d):
                return StageStatus.INCONCLUSIVE, ('invalid byte mapping',)
            if artifacts[s.artifact_id][s.start:s.end] != artifacts[d.artifact_id][d.start:d.end]:
                return StageStatus.MISMATCH, ('mapped bytes changed',)
            coverage.append((d.start, d.end))
            order.append((d.start, t.inputs.index(s.artifact_id), s.start, s.end))
        previous = None
        for _, index, start, end in sorted(order):
            if previous and (index < previous[0] or (index == previous[0] and start < previous[1])):
                return StageStatus.INCONCLUSIVE, ('unsupported source reordering',)
            previous = (index, end)
        for literal in t.literals:
            r = literal.target
            if r.artifact_id != t.output or not valid(r) or artifacts[r.artifact_id][r.start:r.end] != literal.data:
                return StageStatus.INCONCLUSIVE, ('unsupported literal',)
            coverage.append((r.start, r.end))
        cursor = 0
        for lo, hi in sorted(coverage):
            if lo != cursor:
                return StageStatus.INCONCLUSIVE, ('output map gap/overlap',)
            cursor = hi
        if cursor != len(artifacts[t.output]):
            return StageStatus.INCONCLUSIVE, ('output tail unmapped',)
        if t.operation == 'exact-copy' and (len(t.inputs) != 1 or len(t.mappings) != 1 or t.literals or
                t.mappings[0].source.start != 0 or t.mappings[0].target.start != 0 or
                t.mappings[0].source.end != len(artifacts[t.inputs[0]]) or
                t.mappings[0].target.end != len(artifacts[t.output])):
            return StageStatus.INCONCLUSIVE, ('exact-copy unsupported',)
        available.add(t.output)
    if proof.final_artifact_id not in available:
        return StageStatus.INCONCLUSIVE, ('no derivation to submitted artifact',)
    for o in plan.obligations:
        r = upstream_region if o.kind == 'upstream' else o.region
        if r is None or not valid(r):
            unknown.append('required region unavailable: ' + o.obligation_ref)
            continue
        positions = [(r.artifact_id, r.start, r.end, r.start)]
        for t in proof.transformations:
            additions = []
            for aid, start, end, origin in positions:
                for m in t.mappings:
                    if aid == m.source.artifact_id:
                        lo, hi = max(start, m.source.start), min(end, m.source.end)
                        if lo < hi:
                            additions.append((m.target.artifact_id, m.target.start + lo - m.source.start,
                                              m.target.start + hi - m.source.start, origin + lo - start))
            positions.extend(additions)
        intervals = sorted((origin, origin + hi - lo) for aid, lo, hi, origin in positions
                           if aid == proof.final_artifact_id)
        cursor = r.start
        gaps = []
        for lo, hi in intervals:
            if lo > cursor:
                gaps.append((cursor, lo))
            cursor = max(cursor, hi)
        if cursor < r.end:
            gaps.append((cursor, r.end))
        for lo, hi in gaps:
            message = 'required region not mapped: ' + o.obligation_ref
            (unknown if artifacts[r.artifact_id][lo:hi] in final else loss).append(message)
    return (StageStatus.MISMATCH if loss else StageStatus.INCONCLUSIVE if unknown
            else StageStatus.SUBMISSION_VERIFIED), tuple(loss + unknown)


class LBSVerifier:
    """Construct only from authenticated admission and independent receipt roots.

    read_blob(ref) must return preserved bytes or raise KeyError. It is invoked
    for every external dependency; supplied digest strings are never trusted.
    Neither this class nor the registry accepts Stage 2A checklist acceptance.
    """
    def __init__(self, *, approved_standard, evaluator_version, run_identity,
                 admission, trusted_admission_ref, review_authority_ref,
                 trusted_receipt_refs, read_blob):
        if approved_standard != e.STANDARD or evaluator_version != EVALUATOR_VERSION:
            raise AdmissionError('explicit approved LBS version required')
        try:
            admission.verify_integrity()
            e.require_ref(trusted_admission_ref)
            e.require_ref(review_authority_ref)
            if not isinstance(trusted_receipt_refs, tuple):
                raise ValueError('immutable receipt roots required')
            for ref in trusted_receipt_refs:
                e.require_ref(ref)
            if admission.integrity_digest != trusted_admission_ref or admission.run.integrity_digest != run_identity:
                raise ValueError('untrusted admission or run identity')
        except (ValueError, AttributeError, TypeError) as exc:
            raise AdmissionError(str(exc)) from exc
        self.admission = admission
        self._admission_ref = trusted_admission_ref
        self._authority = review_authority_ref
        self._receipts = frozenset(trusted_receipt_refs)
        self._read_blob = read_blob

    def _readback(self, record):
        for ref in sorted(_references(record)):
            payload = self._read_blob(ref)
            if type(payload) is not bytes or e.digest(payload) != ref:
                raise ValueError('stored dependency digest mismatch: ' + ref)

    def _admit(self, attempts, now):
        a, q = self.admission, self.admission.qualification
        a.verify_integrity()
        if a.integrity_digest != self._admission_ref:
            raise AdmissionError('admission changed')
        if q.revoked or a.observer_revoked or not (q.effective_from <= now < q.expires_at and
                a.observer_effective_from <= now < a.observer_expires_at):
            raise AdmissionError('qualification/observer revoked, expired or not effective')
        if len(attempts) != 2 or tuple(t.binding.stage.stage_id for t in attempts) != a.run.stage_roster:
            raise AdmissionError('exact fixed stage roster required')
        for t, plan in zip(attempts, a.scope.plans):
            # Check metadata separately: corrupt artifacts become MISMATCH at gate 2.
            def versions(value):
                if isinstance(value, e.Record):
                    if (value.standard, value.policy_digest, value.evidence_version,
                        value.schema_version, value.verifier_version, value.boundary_basis, value.limitation) != (
                            e.STANDARD, e.POLICY_DIGEST, e.EVIDENCE_VERSION, e.SCHEMA_VERSION,
                            e.VERIFIER_VERSION, e.BOUNDARY, e.A3_LIMITATION):
                        raise AdmissionError('unknown or mixed standard/policy/version')
                    for f in fields(value):
                        versions(getattr(value, f.name))
                elif isinstance(value, tuple):
                    for child in value:
                        versions(child)
            versions(t)
            if (t.binding.stage.run != a.run or t.submission.observer != a.observer or
                    t.submission.deployment != a.deployment or t.binding.stage.duty_ref != plan.duty_ref or
                    t.binding.stage.obligations != tuple(o.obligation_ref for o in plan.obligations) or
                    t.prework_election_ref != a.scope.prework_ref):
                raise AdmissionError('attempt outside admitted run/deployment/observer/duties/scope')

    def evaluate(self, *, attempts, region_evidence, receipts, now, retained_attempts=()):
        self._admit(attempts, now)
        a, q = self.admission, self.admission.qualification
        if len(region_evidence) != 2:
            raise AdmissionError('both stage region records required, use None for missing proof')
        diagnostics, evidence_refs = [], [a.integrity_digest]
        integrity_state = GateState.PASS
        try:
            self._readback(a)
        except KeyError:
            integrity_state = GateState.UNKNOWN
            diagnostics.append('admission dependency missing')
        except ValueError as exc:
            integrity_state = GateState.FAIL
            diagnostics.append(str(exc))
        retained = {t.integrity_digest: t for t in retained_attempts}
        try:
            if len(retained) != len(retained_attempts):
                raise ValueError('ambiguous retained attempt inventory')
            visited = set()
            def history(t, active):
                if t.integrity_digest in active:
                    raise ValueError('cyclic attempt history')
                t.verify_integrity()
                self._readback(t)
                for ref in t.retained_attempt_refs:
                    prior = retained[ref]
                    if (prior.binding.stage.run != t.binding.stage.run or
                            prior.binding.stage.stage_id != t.binding.stage.stage_id or
                            prior.binding.attempt_id == t.binding.attempt_id):
                        raise ValueError('retained attempt belongs to another chain')
                    visited.add(ref)
                    history(prior, active | {t.integrity_digest})
            for t in attempts:
                history(t, set())
            if visited != set(retained):
                raise ValueError('unbound retained attempts')
        except KeyError:
            if integrity_state is GateState.PASS:
                integrity_state = GateState.UNKNOWN
            diagnostics.append('retained attempt or its dependency missing')
        except (ValueError, TypeError, AttributeError) as exc:
            integrity_state = GateState.FAIL
            diagnostics.append(str(exc))
        boundary, provenance, obligations, statuses = [], [], [], []
        review_expiries, invocation_times = [], []
        receipt_states = {kind: [] for kind in ('connection', 'deployment', 'envelope', 'context',
                                               'completion', 'governance', 'independent_acceptance')}
        for index, (t, plan, proof) in enumerate(zip(attempts, a.scope.plans, region_evidence)):
            local = check_submission(t)
            bstatus = local.status
            diagnostics.append(local.reason)
            stage_integrity = GateState.PASS
            try:
                self._readback(t)
                if proof is not None:
                    self._readback(proof)
                    evidence_refs.append(proof.integrity_digest)
            except KeyError:
                stage_integrity = GateState.UNKNOWN
                diagnostics.append('attempt/region dependency missing')
            except (ValueError, TypeError, AttributeError) as exc:
                stage_integrity = GateState.FAIL
                diagnostics.append(str(exc))
            states = {}
            stage_invocations = set()
            expected = dict(connection=t.submission.connection.integrity_digest,
                            deployment=t.submission.deployment.integrity_digest,
                            envelope=t.submission.deployment.operating_envelope_ref,
                            context=t.binding.stage.integrity_digest,
                            completion=(t.submission.result.integrity_digest if t.submission.result else None),
                            governance=t.integrity_digest, independent_acceptance=t.integrity_digest)
            for kind in receipt_states:
                matches = [r for r in receipts if r.kind == kind and r.subject_ref == t.integrity_digest]
                state = GateState.UNKNOWN
                if len(matches) == 1:
                    r = matches[0]
                    try:
                        r.verify_integrity()
                        self._readback(r)
                        times = tuple(_timestamp(event.occurred_at) for event in t.history)
                        if (r.integrity_digest in self._receipts and r.authority_ref == self._authority and
                                r.observed_ref == expected[kind] and not r.revoked and
                                r.reviewed_at <= now < r.expires_at and
                                max(q.effective_from, a.observer_effective_from) <= r.invoked_at <
                                min(q.expires_at, a.observer_expires_at) and
                                a.scope.declared_at < r.invoked_at and
                                a.scope.declared_at <= times[0] <= r.invoked_at <= times[-1] <= r.reviewed_at and
                                times == tuple(sorted(times)) and
                                (index == 0 or _timestamp(attempts[0].history[-1].occurred_at) <= r.invoked_at)):
                            state = r.state
                            evidence_refs.append(r.integrity_digest)
                            review_expiries.append(r.expires_at)
                            stage_invocations.add(r.invoked_at)
                    except KeyError:
                        diagnostics.append('review dependency missing')
                    except (ValueError, TypeError, AttributeError):
                        stage_integrity = GateState.FAIL
                states[kind] = state
                receipt_states[kind].append(state)
            invocation_times.append(next(iter(stage_invocations)) if len(stage_invocations) == 1 else None)
            if stage_integrity is GateState.FAIL:
                bstatus = StageStatus.MISMATCH
            elif stage_integrity is GateState.UNKNOWN or any(states[k] is not GateState.PASS
                    for k in ('connection', 'deployment', 'envelope')) or len(stage_invocations) != 1:
                if bstatus is not StageStatus.MISMATCH:
                    bstatus = StageStatus.INCONCLUSIVE
            boundary.append(bstatus.value)
            # Exactly the same boundary result gates provenance AND obligations.
            if bstatus is StageStatus.SUBMISSION_VERIFIED:
                upstream = None
                if index == 1 and attempts[0].submission.result is not None:
                    upstream = ('upstream:' + attempts[0].binding.stage.stage_id,
                                attempts[0].submission.result.result_text.encode('utf-8'))
                try:
                    rstatus, reasons = _reconcile(plan, a.scope, proof, t, upstream)
                except (ValueError, TypeError, AttributeError) as exc:
                    rstatus, reasons = StageStatus.MISMATCH, (str(exc),)
                diagnostics.extend(reasons)
            else:
                rstatus = bstatus
            provenance.append(rstatus.value)
            obligations.append(rstatus.value)
            status = rstatus
            if any(states[k] is not GateState.PASS for k in ('context', 'completion')) and status is not StageStatus.MISMATCH:
                status = StageStatus.INCONCLUSIVE
            statuses.append(status.value)
            if stage_integrity is GateState.FAIL:
                integrity_state = GateState.FAIL
            elif stage_integrity is GateState.UNKNOWN and integrity_state is GateState.PASS:
                integrity_state = GateState.UNKNOWN
        def combine(values):
            return (GateState.FAIL if GateState.FAIL in values else GateState.UNKNOWN
                    if GateState.UNKNOWN in values else GateState.PASS)
        gate_states = {GateName.QUALIFICATION: combine(receipt_states['deployment'] + receipt_states['envelope']),
                       GateName.CONTEXT: combine(receipt_states['context']),
                       GateName.COMPLETION: combine(receipt_states['completion']),
                       GateName.INTEGRITY: integrity_state,
                       GateName.GOVERNANCE: combine(receipt_states['governance']),
                       GateName.INDEPENDENT_ACCEPTANCE: combine(receipt_states['independent_acceptance'])}
        # Upstream is mandatory in stage two and prohibited in the first stage.
        if (any(o.kind == 'upstream' for o in a.scope.plans[0].obligations) or
                not any(o.kind == 'upstream' and o.producing_stage == a.run.stage_roster[0]
                        for o in a.scope.plans[1].obligations) or
                any(o.kind == 'upstream' and o.producing_stage != a.run.stage_roster[0]
                    for o in a.scope.plans[1].obligations)):
            statuses[1] = StageStatus.INCONCLUSIVE.value
            diagnostics.append('complete fixed upstream duty missing or wrong producer')
        refs = tuple(sorted(set(evidence_refs)))
        observed = tuple(Observation(stage_id=t.binding.stage.stage_id, attempt_id=t.binding.attempt_id,
            snapshot_ref=t.binding.stage.run.snapshot.integrity_digest, deployment=t.submission.deployment,
            connection_ref=t.submission.connection.content_digest(),
            configured_url=t.submission.connection.configured_url,
            requested_destination=t.submission.connection.requested_destination,
            actual_peer=t.submission.connection.actual_peer,
            listener_ref=t.submission.connection.listener_ref,
            process_ref=t.submission.connection.process_ref,
            network_namespace_ref=t.submission.connection.network_namespace_ref,
            capture_point=t.submission.capture_point,
            capture_kind=t.submission.capture_kind, send_outcome=t.submission.send_outcome,
            fresh_invocation=t.submission.fresh_invocation, invoked_at=invocation_times[index],
            request_entity_digest=e.digest(t.submission.delivered_entity) if t.submission.delivered_entity is not None else None,
            raw_response_digest=e.digest(t.submission.result.raw_response) if t.submission.result else None,
            result_text_digest=e.digest(t.submission.result.result_text.encode('utf-8')) if t.submission.result else None)
            for index, t in enumerate(attempts))
        return Verification(evaluator_version=EVALUATOR_VERSION, admission_ref=a.integrity_digest,
            qualification_ref=q.qualification_ref, scope_ref=a.scope.integrity_digest,
            run_ref=a.run.integrity_digest, variant=q.variant, observer_ref=a.observer.integrity_digest,
            evaluated_at=now, expires_at=min(q.expires_at, a.observer_expires_at,
                *review_expiries), attempt_refs=tuple(t.content_digest() for t in attempts),
            stage_ids=a.run.stage_roster, stage_statuses=tuple(statuses), boundary_statuses=tuple(boundary),
            provenance_statuses=tuple(provenance), obligation_statuses=tuple(obligations),
            gates=tuple(Gate(name=n, state=gate_states[n], evidence_ref=a.integrity_digest) for n in GateName),
            actual_observations=observed,
            observations=tuple(diagnostics), unknowns=('Model-analyzed subset: UNKNOWN',
                'Actual downstream preservation: UNKNOWN', 'Weights execution: UNKNOWN'),
            evidence_refs=refs, revocation_status='effective')


def _timestamp(text):
    from datetime import datetime
    result = datetime.fromisoformat(text.replace('Z', '+00:00'))
    if result.tzinfo is None:
        raise ValueError('attributable UTC/offset timestamp required')
    return int(result.timestamp())


def _encode(value):
    if isinstance(value, e.Record):
        return {'type': type(value).__name__, 'fields': {f.name: _encode(getattr(value, f.name))
                for f in fields(value)}}
    if isinstance(value, bytes):
        return {'bytes': value.hex()}
    if isinstance(value, tuple):
        return [_encode(v) for v in value]
    return value


def encode_record(record, *, purpose):
    """Lossless disclosure/envelope/export representation; grants no release."""
    if purpose not in ('decision', 'acceptance', 'disclosure', 'delivery-envelope', 'export'):
        raise ValueError('unknown record purpose')
    record.verify_integrity()
    return json.dumps({'namespace': 'lbs', 'codec': CODEC_VERSION, 'purpose': purpose,
                       'record': _encode(record)}, sort_keys=True, separators=(',', ':')).encode('utf-8')


def decode_record(payload, *, purpose):
    """Strict allowlisted codec; reconstruct and compare stored integrity seals."""
    if purpose not in ('decision', 'acceptance', 'disclosure', 'delivery-envelope', 'export'):
        raise ValueError('unknown record purpose')
    obj = e.decode_json(payload)
    if set(obj) != {'namespace', 'codec', 'purpose', 'record'} or obj['namespace'] != 'lbs' or obj['codec'] != CODEC_VERSION or obj['purpose'] != purpose:
        raise ValueError('foreign namespace/codec/purpose')
    classes = {c.__name__: c for c in (Verification, Observation, Gate, e.Deployment,
        e.Connection, e.Binding, e.Stage, e.Run, e.Snapshot)}
    def decode(value):
        if isinstance(value, list):
            return tuple(decode(v) for v in value)
        if isinstance(value, dict):
            if set(value) == {'bytes'}:
                return bytes.fromhex(value['bytes'])
            if set(value) != {'type', 'fields'} or value['type'] not in classes:
                raise ValueError('unsupported record type')
            cls = classes[value['type']]
            if set(value['fields']) != {f.name for f in fields(cls)}:
                raise ValueError('missing or unknown versioned record field')
            kwargs = {k: decode(v) for k, v in value['fields'].items() if k != 'integrity_digest'}
            if cls is Gate:
                kwargs['name'], kwargs['state'] = GateName(kwargs['name']), GateState(kwargs['state'])
            result = cls(**kwargs)
            if result.integrity_digest != value['fields'].get('integrity_digest'):
                raise ValueError('stored record digest mismatch')
            return result
        return value
    result = decode(obj['record'])
    if not isinstance(result, Verification):
        raise ValueError('verification record required')
    return result
