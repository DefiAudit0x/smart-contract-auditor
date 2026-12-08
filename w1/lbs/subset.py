"""Offline interface-submitted source accounting in original byte coordinates.

Positive provenance only. Exclusions are omissions, never submission evidence.
Context and upstream duties remain separate from source intersection.
"""
from dataclasses import dataclass, replace
from enum import Enum
from . import evidence as e
from . import verifier as v
from .outcomes import StageStatus as S, check_submission


class SubsetState(str, Enum):
    KNOWN = 'KNOWN'
    UNKNOWN = 'UNKNOWN'
    CONFLICTING = 'CONFLICTING'
    UNSUPPORTED = 'UNSUPPORTED'


@dataclass(frozen=True, kw_only=True)
class StageSubset(e.Record):
    snapshot_ref: str
    run_ref: str
    stage_id: str
    attempt_ref: str
    attempt_id: str
    region_evidence_ref: str | None
    state: SubsetState
    interface_submitted_subset: tuple[v.Region, ...]
    known_omissions: tuple[v.Region, ...]
    source_duty_status: str
    context_duty_status: str
    upstream_duty_status: str
    diagnostics: tuple[str, ...]

    def validate(self):
        if self.state not in ('KNOWN', 'UNKNOWN', 'CONFLICTING', 'UNSUPPORTED'):
            raise ValueError('unknown subset state')
        for status in (self.source_duty_status, self.context_duty_status, self.upstream_duty_status):
            S(status)
        if self.state in ('UNKNOWN', 'UNSUPPORTED') and self.interface_submitted_subset:
            raise ValueError('uncertain regions cannot be claimed submitted')


@dataclass(frozen=True, kw_only=True)
class SubmittedSubset(e.Record):
    snapshot_ref: str
    run_ref: str
    mandatory_stages: tuple[str, ...]
    stages: tuple[StageSubset, ...]
    state: SubsetState
    common_interface_submitted_subset: tuple[v.Region, ...]

    @property
    def model_analyzed_subset(self):
        return 'UNKNOWN'

    @property
    def downstream_preservation(self):
        return None

    def validate(self):
        expected_state, expected_regions = _intersection(self.snapshot_ref, self.run_ref,
                                                        self.mandatory_stages, self.stages)
        if (self.state, self.common_interface_submitted_subset) != (expected_state, expected_regions):
            raise ValueError('common subset must be independently derived from all fixed stages')


def _normalize(regions):
    merged = []
    for r in sorted(regions, key=lambda r: (r.artifact_id, r.start, r.end)):
        if merged and merged[-1].artifact_id == r.artifact_id and r.start <= merged[-1].end:
            merged[-1] = replace(merged[-1], end=max(merged[-1].end, r.end))
        else:
            merged.append(r)
    return tuple(merged)


def _subtract(original, submitted):
    result = []
    for r in original:
        cursor = r.start
        for s in submitted:
            if s.artifact_id != r.artifact_id or s.end <= cursor or s.start >= r.end:
                continue
            if cursor < s.start:
                result.append(replace(r, start=cursor, end=s.start))
            cursor = max(cursor, s.end)
        if cursor < r.end:
            result.append(replace(r, start=cursor))
    return tuple(result)


def _intersection(snapshot_ref, run_ref, roster, stages):
    if len(roster) != 2 or len(set(roster)) != 2:
        return 'CONFLICTING', ()
    if len({s.stage_id for s in stages}) != len(stages):
        return 'CONFLICTING', ()
    if any(s.snapshot_ref != snapshot_ref or s.run_ref != run_ref or s.stage_id not in roster for s in stages):
        return 'CONFLICTING', ()
    if len(stages) != len(roster):
        return 'UNKNOWN', ()
    for state in ('CONFLICTING', 'UNSUPPORTED', 'UNKNOWN'):
        if any(s.state == state for s in stages):
            return state, ()
    common = stages[0].interface_submitted_subset
    for stage in stages[1:]:
        common = _normalize(tuple(v.Region(artifact_id=a.artifact_id, start=max(a.start, b.start),
            end=min(a.end, b.end)) for a in common for b in stage.interface_submitted_subset
            if a.artifact_id == b.artifact_id and max(a.start, b.start) < min(a.end, b.end)))
    return 'KNOWN', common


def intersect(run, stages):
    run.verify_integrity()
    state, regions = _intersection(run.snapshot.integrity_digest, run.integrity_digest,
                                   run.stage_roster, stages)
    return SubmittedSubset(snapshot_ref=run.snapshot.integrity_digest, run_ref=run.integrity_digest,
        mandatory_stages=run.stage_roster, stages=stages, state=SubsetState(state),
        common_interface_submitted_subset=regions)


def map_stage(*, scope, plan, attempt, proof, upstream=None):
    """Check the entire chain with Stage 2B, then trace only positive source maps.

    Source duties may fail even when a smaller submitted subset is known. No
    narrowing here changes the prospectively admitted scope or its duties.
    """
    for record in (scope, plan, attempt):
        record.verify_integrity()
    regions, diagnostics = (), ()
    statuses = {kind: S.INCONCLUSIVE.value for kind in ('source', 'context', 'upstream')}
    boundary = check_submission(attempt).status
    state = 'UNKNOWN'
    if proof is not None and boundary is S.SUBMISSION_VERIFIED:
        # An empty obligation view checks all transformation semantics without
        # conflating missing required regions with a malformed chain.
        class ChainOnly:
            obligations = ()
        chain_status, diagnostics = v._reconcile(ChainOnly(), scope, proof, attempt, upstream)
        if chain_status is S.SUBMISSION_VERIFIED:
            if (plan not in scope.plans or plan.stage_id != attempt.binding.stage.stage_id or
                    plan.duty_ref != attempt.binding.stage.duty_ref or
                    tuple(o.obligation_ref for o in plan.obligations) != attempt.binding.stage.obligations):
                state, diagnostics = 'CONFLICTING', ('stage duty binding differs',)
            else:
                state = 'KNOWN'
                positions = [(r.artifact_id, r.start, r.end, r.artifact_id, r.start)
                             for r in scope.original_scope]
                for t in proof.transformations:
                    additions = []
                    for aid, lo, hi, original_id, origin in positions:
                        for m in t.mappings:
                            if aid != m.source.artifact_id:
                                continue
                            start, end = max(lo, m.source.start), min(hi, m.source.end)
                            if start < end:
                                additions.append((m.target.artifact_id,
                                    m.target.start + start - m.source.start,
                                    m.target.start + end - m.source.start, original_id, origin + start - lo))
                    positions.extend(additions)
                regions = _normalize(tuple(v.Region(artifact_id=aid, start=origin, end=origin+hi-lo)
                    for final, lo, hi, aid, origin in positions if final == proof.final_artifact_id))
                if _subtract(regions, scope.admitted_scope):
                    state = 'CONFLICTING'
                    diagnostics = ('positively mapped source exceeds prospectively admitted scope',)
                for kind in statuses:
                    class Duties:
                        obligations = tuple(o for o in plan.obligations if o.kind == kind)
                    statuses[kind] = v._reconcile(Duties(), scope, proof, attempt, upstream)[0].value
                # The second stage must consume the complete first-stage report.
                if (plan.stage_id == attempt.binding.stage.run.stage_roster[1] and
                        (upstream is None or not any(o.kind == 'upstream' and
                         o.producing_stage == attempt.binding.stage.run.stage_roster[0] for o in plan.obligations))):
                    statuses['upstream'] = S.INCONCLUSIVE.value
        else:
            state = 'CONFLICTING' if chain_status is S.MISMATCH else 'UNSUPPORTED'
    elif boundary is S.MISMATCH:
        state = 'CONFLICTING'
    return StageSubset(snapshot_ref=attempt.binding.stage.run.snapshot.integrity_digest,
        run_ref=attempt.binding.stage.run.integrity_digest, stage_id=plan.stage_id,
        attempt_ref=attempt.integrity_digest, attempt_id=attempt.binding.attempt_id,
        region_evidence_ref=proof.integrity_digest if proof else None, state=SubsetState(state),
        interface_submitted_subset=regions, known_omissions=_subtract(scope.original_scope, regions),
        source_duty_status=statuses['source'], context_duty_status=statuses['context'],
        upstream_duty_status=statuses['upstream'], diagnostics=diagnostics)


def map_run(*, admission, attempts, proofs):
    admission.verify_integrity()
    if len(attempts) != 2 or len(proofs) != 2:
        return intersect(admission.run, ())
    stages = []
    for index, (plan, attempt, proof) in enumerate(zip(admission.scope.plans, attempts, proofs)):
        upstream = None
        if index and attempts[0].submission.result is not None:
            upstream = ('upstream:' + admission.run.stage_roster[0],
                        attempts[0].submission.result.result_text.encode('utf-8'))
        stages.append(map_stage(scope=admission.scope, plan=plan, attempt=attempt,
                                proof=proof, upstream=upstream))
    return intersect(admission.run, tuple(stages))
