"""Opt-in Multi/Parallel duties; no route qualification or import-time I/O.

The invocation-local coordinator emits frozen observations and versioned JSON
artifacts through W1Service (the closed schema-2 codec is unchanged). A supplied
boundary observer is a trusted assertion, never inferred from transport success.
"""
from dataclasses import dataclass, replace
import json
from types import SimpleNamespace
from uuid import uuid4

from .api import ExecutionContext, StageRun, public, _segments
from .authority import Specification
from .delivery import Delivery, NON_CLAIMS, deliver, disclosure_for_outcome, observe_final
from .execution import Attempt, GateOutcome
from .models import (Artifact, CompletionState, Evidence, Immutable, InventoryEntry, Kind, Literal,
                     MatchDecision, MatchRecord, Obligation, ProofReferences, Region,
                     RegionMapping, RunCoverage, RunSnapshotIdentity, Selection,
                     StageCompletion, StageDeclaration, StageIdentity, Status,
                     SubmissionEvent, Transformation)
from .admission import Admission
from .outcomes import Dimension, Outcome
from .snapshot import artifact, create_snapshot, digest, source_text
from .transport import TransportAttempt, TransportObservation
from .store import DependencyCheck

VERSION = 'w1-duties-v1'
MARKER = 'W1-RECORD: '


@dataclass(frozen=True)
class Roster(Immutable):
    profile: str
    participants: tuple[str, ...]
    downstream: str
    fallback: str | None

    def __post_init__(self):
        super().__post_init__()
        if self.profile not in ('Multi', 'Parallel') or not self.participants:
            raise ValueError('nonempty Multi or Parallel roster required')
        expected = 'Discussion and synthesis' if self.profile == 'Multi' else 'Aggregation'
        if self.downstream != expected:
            raise ValueError('profile and downstream duty differ')


@dataclass(frozen=True)
class ProfileDeclaration(Immutable):
    admission: Admission
    specification: Specification
    roster: Roster
    stages: tuple[StageDeclaration, ...]
    # All possible attempts are fixed up front; only these original duties are
    # mandatory. Conditional fallback/retry slots remain explicitly unattempted
    # when unused, rather than changing the roster after work starts.
    required: tuple[int, ...]

    def __post_init__(self):
        super().__post_init__()
        stages = tuple(s.stage for s in self.stages)
        if (self.admission.profile != self.roster.profile or not stages or
                len(set(stages)) != len(stages) or not self.required or
                len(set(self.required)) != len(self.required) or
                any(type(i) is not int or i < 0 or i >= len(stages) for i in self.required)):
            raise ValueError('profile, roster and mandatory duties must be fixed and unambiguous')
        primary = 'Analyst' if self.roster.profile == 'Multi' else 'Worker'
        if sum(s.stage == primary for s in stages) != len(self.roster.participants):
            raise ValueError('every fixed roster occurrence requires a separate primary duty')
        for slot in self.stages:
            if (slot.run_id != self.admission.run_id or slot.snapshot_digest != self.admission.snapshot_digest or
                    slot.stage.profile != self.roster.profile or slot.fixed_before_execution is not True or
                    slot.required_stages != stages or not slot.evidence_ref or not slot.obligations):
                raise ValueError('stage binding, fixed input duties or planned attempts differ')
        mandatory = tuple(i for i, s in enumerate(stages) if s.stage in (primary, 'Branch validation', self.roster.downstream)
                          and i != len(stages) - 1) if self.roster.profile == 'Multi' else tuple(range(len(stages)))
        if self.required != mandatory:
            raise ValueError('required roster duties cannot be removed or silently reduced')

    @property
    def identity(self):
        return digest(self)


@dataclass(frozen=True)
class MultiRecord(ProfileDeclaration):
    def __post_init__(self):
        super().__post_init__()
        if self.roster.profile != 'Multi':
            raise ValueError('Multi record requires Multi roster')


@dataclass(frozen=True)
class ParallelRecord(ProfileDeclaration):
    def __post_init__(self):
        super().__post_init__()
        if self.roster.profile != 'Parallel':
            raise ValueError('Parallel record requires Parallel roster')


def validate_profile(record, profile):
    expected = {'Multi': MultiRecord, 'Parallel': ParallelRecord}.get(profile)
    if expected is None or type(record) is not expected or record.roster.profile != profile:
        raise ValueError('cross-profile duty reuse refused')
    return record


def validate_summary(obligation, declaration):
    """Admissible role only, NOT a proof that the summary fulfills that role."""
    if (obligation not in (declaration.obligations or ()) or
            obligation.kind != Kind.SUMMARY or not obligation.role):
        raise ValueError('summary requires a predeclared derived-information role')
    return obligation


@dataclass(frozen=True)
class ParticipantOutcome(Outcome):
    declaration: MultiRecord | ParallelRecord


@dataclass(frozen=True)
class DutyRecord(Immutable):
    duty_id: str
    fallback_for: str | None
    completion: StageCompletion
    failure_reason: str | None
    transport: tuple[TransportAttempt, ...]
    result: Artifact | None
    match: MatchRecord
    evidence: Evidence
    delivery: Delivery


class ParticipantExecutionContext:
    """Explicit service injection; one context per invocation.

    `records` includes every planned attempt, including blocked/unattempted work.
    `outcome` and `delivery` are independent of legacy report text. No fallback
    consent is presumed: the failed original remains an incomplete duty.
    """
    def __init__(self, service, *, support_variant=None):
        if service.lbs_mode:
            raise ValueError('LBS mode supports only gated two-stage Standard')
        self.service = service
        self.support_variant = support_variant
        self.declaration = None
        self.records = ()
        self.observations = []
        self.problems = []
        self.preservation_failures = []
        self.runs = {}
        self.failures = {}
        self.outcome = self.delivery = None
        self._fallback_for = {}
        self._branches = {}
        self._workers = []
        self.disclosure = None
        self._finished = False

    def save(self, value, attempt='duties'):
        try:
            return self.service.put(self.run, json.dumps(dict(duties_schema=1,
                type=type(value).__name__, record=public(value)), sort_keys=True), attempt)
        except Exception:
            self.problems.append('evidence preservation failed')
            self.preservation_failures.append('evidence preservation failed')
            return None

    def dependencies(self, refs=None):
        try:
            refs = self.service.refs(self.run) if refs is None else refs
            return self.service.check(refs)
        except Exception:
            self.problems.append('dependency read-back failed')
            self.preservation_failures.append('dependency read-back failed')
            return DependencyCheck(tuple(refs or ()), ('unavailable dependency closure',), ())

    def start(self, profile, code, roster, *, lead=None, fallback=None):
        if self.declaration is not None:
            raise ValueError('context already bound; roster cannot change')
        from config import FREE_MODELS
        if not roster:
            raise ValueError('empty fixed roster')
        if self.support_variant is not None and self.support_variant not in self.service.qualified_variants:
            raise ValueError('support variant not explicitly configured')
        self.run = uuid4().hex
        self.code = code
        unit = source_text(self.run + ':source', 'submitted-source', 0, code)
        scope = Selection(self.run + ':scope', (Region(unit.decoded.artifact_id, 0, len(code)),), self.run + ':submission')
        self.snapshot = create_snapshot(SubmissionEvent(self.run, None, None), (unit,),
            (InventoryEntry(self.run + ':entry', unit.path, 0, unit.unit_id, 'received', None),), scope, ())
        admission = Admission(self.run, self.snapshot.digest, scope, profile, self.support_variant,
            None, len(code), None, None, (), 'ADMITTED', ())
        self.roster = Roster(profile, tuple(roster), 'Discussion and synthesis' if profile == 'Multi' else 'Aggregation', fallback)
        slots, required = [], []
        source = Obligation('entire-declared-source', Kind.SOURCE, scope.regions[0], True, 'available', True, None, None)
        context = (Obligation('required-import-context', Kind.CONTEXT, None, True, None, None, None,
                              'required context not established'),) if 'import' in code else ()
        def add(name, participant, duty, obligations):
            index = len(slots)
            identity = StageIdentity(profile, name, VERSION, self.run + ':' + str(index), participant, duty)
            slots.append((identity, obligations))
            return index
        for i, key in enumerate(roster):
            model = FREE_MODELS[key]['id']
            audit = add('Analyst' if profile == 'Multi' else 'Worker', model,
                        f'{profile} participant {i + 1}: source analysis', (source,) + context)
            required.append(audit)
            self._workers.append(audit)
            if profile in ('Multi', 'Parallel'):
                up = Obligation('entire-audit-result', Kind.UPSTREAM, None, True, None, None, slots[audit][0], 'entire-producing-stage-result')
                validation = add('Branch validation', model, f'{profile} participant {i + 1}: report validation', (source, up) + context)
                required.append(validation)
                self._branches[i, False] = (audit, validation)
            if profile == 'Multi':
                fa = add('Fallback analyst', FREE_MODELS[fallback]['id'], slots[audit][0].duty, (source,) + context)
                fu = replace(up, upstream_stage=slots[fa][0])
                fv = add('Fallback validation', FREE_MODELS[fallback]['id'], slots[validation][0].duty, (source, fu) + context)
                self._branches[i, True] = (fa, fv)
                self._fallback_for[fa], self._fallback_for[fv] = slots[audit][0].attempt, slots[validation][0].attempt
        upstream = tuple(Obligation('entire-result-' + str(i), Kind.UPSTREAM, None, True, None, None,
            slots[i][0], 'entire-producing-stage-result') for i in required if profile == 'Parallel' or slots[i][0].stage != 'Analyst')
        # Multi requires every original analyst's validated output; fallbacks are
        # separately attributable additional inputs, never replacements.
        if profile == 'Multi':
            upstream += tuple(Obligation('fallback-result-' + str(i), Kind.UPSTREAM, None, False, None, None,
                slots[i][0], 'entire-producing-stage-result') for i in self._fallback_for if slots[i][0].stage == 'Fallback validation')
        self.downstream = add(self.roster.downstream, FREE_MODELS[lead]['id'] if lead else 'local aggregation',
            'Compare all analyst outputs with source/context' if lead else 'Bind every worker result or failure to combined report',
            ((source,) if lead else ()) + upstream + context)
        required.append(self.downstream)
        self.retry = add(self.roster.downstream, FREE_MODELS[lead]['id'], slots[self.downstream][0].duty,
                         slots[self.downstream][1]) if lead else None
        identities = tuple(s[0] for s in slots)
        declarations = tuple(StageDeclaration(digest((self.run, s, o)), self.run, self.snapshot.digest, s, o,
            True, self.run + ':fixed-roster', identities) for s, o in slots)
        cls = MultiRecord if profile == 'Multi' else ParallelRecord
        self.declaration = cls(admission, Specification(), self.roster, declarations, tuple(required))
        self.fixed_refs = (self.save(self.snapshot), self.save(self.declaration))
        # Required context cannot be intentionally waived by starting this run.
        if context or not code:
            self.problems.append('required context unresolved or source empty; work blocked')
        if len(code) > (2000 if profile == 'Multi' else 3000):
            self.problems.append('known source omission; revise submission before intentionally limited work')
        if profile == 'Multi':
            from agents.pipeline import truncate_code, _strip_untrusted_fences
            if any(_strip_untrusted_fences(truncate_code(code, key)) != code for key in tuple(roster) + (fallback,)):
                self.problems.append('known branch preparation loss; revise submission before work')
        self.g0 = GateOutcome(self.declaration.identity, 'G0', 'blocked' if self.problems else 'passed',
            tuple(r for r in self.fixed_refs if r), tuple(self.problems))
        self.save(self.g0)
        return not self.problems

    def observation(self, index):
        return TransportObservation(self.run, self.declaration.stages[index].stage, self.sink, cache_allowed=False)

    def sink(self, record):
        if not isinstance(record, TransportAttempt) or record.run_id != self.run or record.stage not in tuple(s.stage for s in self.declaration.stages):
            self.problems.append('unbound transport observation')
            return
        self.observations.append(record)
        self.save(record, record.stage.attempt)

    def invoke(self, index, prompt, callback, source=None, *, local=False):
        slot = self.declaration.stages[index]
        if index in self.runs:
            raise ValueError('attempt identity already observed')
        prompt_art = artifact(slot.stage.attempt + ':input', prompt)
        result, boundary, problems = None, None, []
        failure = None
        state = CompletionState.FAILED
        self.save(prompt_art, slot.stage.attempt)
        try:
            text = callback(self.observation(index))
            if not isinstance(text, str) or not text.strip() or text.startswith(('ERROR:', '### Validation Warning')):
                raise ValueError('no successful analysis result')
            result = artifact(slot.stage.attempt + ':result', text)
            self.save(result, slot.stage.attempt)
            state = CompletionState.COMPLETE
        except Exception as exc:
            failure = type(exc).__name__ + ': ' + str(exc)
            problems.append(failure)
        transports = tuple(t for t in self.observations if t.stage == slot.stage)
        try:
            if local:
                boundary = observe_final(observation_id=slot.stage.attempt + ':local-boundary', run_id=self.run,
                    snapshot_digest=self.snapshot.digest, stage=slot.stage, serialized_input=prompt_art,
                    after_controlled_limits=True, downstream_preserved=True,
                    observer='local aggregation', evidence_ref=prompt_art.digest)
            else:
                successful = tuple(t for t in transports if t.outcome == 'success')
                if not successful or result is None or successful[-1].response_digest != digest(result.text):
                    raise ValueError('missing result-bound transport')
                if any(t.model_id != slot.stage.participant for t in transports):
                    raise ValueError('transport participant differs')
                transport = successful[-1]
                payload = json.loads(transport.serialized_input.text)
                if payload.get('model') != slot.stage.participant or not (payload.get('prompt') == prompt or any(
                        m.get('content') == prompt for m in payload.get('messages', ()) if isinstance(m, dict))):
                    raise ValueError('serialized model/input differs')
                if self.service.boundary_observer:
                    boundary = self.service.boundary_observer(transport, prompt_art, self.snapshot, slot)
                    if (boundary.run_id != self.run or boundary.stage != slot.stage or boundary.snapshot_digest != self.snapshot.digest or
                            boundary.artifact_id != prompt_art.artifact_id or boundary.after_controlled_limits is not True or
                            boundary.point != 'final' or not boundary.evidence_ref or not boundary.observer):
                        raise ValueError('final boundary binding differs')
                else:
                    problems.append('downstream availability unknown')
        except Exception as exc:
            boundary = None
            problems.append(str(exc))
        completion = StageCompletion(self.run, slot.stage, boundary.observation_id if boundary else None,
            result.artifact_id if result else None, state, slot.stage.attempt + ':completion')
        self.failures[index] = failure
        run = StageRun(index, prompt_art, result, completion, transports, tuple(problems), boundary, source)
        self.runs[index] = run
        self.save(run, slot.stage.attempt)
        return result.text if result else ''

    def analyst(self, i, code, model_key, analyze, *, fallback=False):
        indices = self._branches[i, fallback]
        child = _Branch(self, indices)
        # Existing pipeline delegation supplies unchanged audit/validation prompts.
        try:
            text = analyze(code, model_key=model_key, execution_context=child)
            if any(index not in self.runs for index in indices):
                raise ValueError('analyst bypassed execution context; missing branch observations')
        except Exception as exc:
            if indices[0] not in self.runs:
                slot = self.declaration.stages[indices[0]]
                failure = type(exc).__name__ + ': ' + str(exc)
                self.failures[indices[0]] = failure
                self.runs[indices[0]] = StageRun(indices[0], None, None,
                    StageCompletion(self.run, slot.stage, None, None, CompletionState.FAILED,
                                    slot.stage.attempt + ':completion'), (), (failure,), None, None)
            raise
        if not text or any(self.runs[n].completion.state != CompletionState.COMPLETE for n in indices):
            raise RuntimeError(self.failures.get(indices[0]) or self.failures.get(indices[1]) or 'branch failed')
        return text

    def discussion(self, prompt, call, model_id, *, retry=False):
        index = self.retry if retry else self.downstream
        slot = self.declaration.stages[index]
        for obligation in slot.obligations:
            if obligation.kind != Kind.UPSTREAM or not obligation.required:
                continue
            producer = next((r for r in self.runs.values() if r.completion.stage == obligation.upstream_stage), None)
            if producer is None or producer.result is None or producer.result.text not in prompt:
                reason = 'discussion blocked: entire required output unavailable in unchanged prompt'
                self.runs[index] = StageRun(index, None, None,
                    StageCompletion(self.run, slot.stage, None, None, CompletionState.BLOCKED,
                                    slot.stage.attempt + ':blocked'), (), (reason,), None, None)
                self.save(self.runs[index], slot.stage.attempt)
                raise RuntimeError(reason)
        text = self.invoke(index, prompt, lambda obs: call(model_id, prompt, timeout=300, observation=obs))
        if not text:
            raise RuntimeError(self.failures[index] or 'discussion failed')
        return text

    def work_items(self, items):
        return [dict(item, observation=self.observation(self._workers[i])) for i, item in enumerate(items)]

    def parallel_results(self, prompt, results):
        self.save(results)
        if not isinstance(results, (list, tuple)) or any(not isinstance(r, (list, tuple)) or len(r) != 3 for r in results):
            self.problems.append('malformed worker result envelope')
            results = ()
        labels = self.roster.participants
        for i, label in enumerate(labels):
            found = tuple(r for r in results if r[0] == label)
            def result(obs):
                if len(found) != 1:
                    raise ValueError('missing or ambiguous worker result')
                _, text, error = found[0]
                if error:
                    raise RuntimeError(str(error))
                return text
            audit, validation = self._branches[i, False]
            text = self.invoke(audit, prompt, result, self.code[:3000])
            if text:
                from agents.validation import validate_report
                child = _Branch(self, (audit, validation))
                validate_report(text, self.code, 'english', execution_context=child)
        if any(r[0] not in labels for r in results):
            self.problems.append('result from outside fixed roster')

    def aggregate(self, combined):
        pieces = []
        for index in self.declaration.required:
            if index == self.downstream:
                continue
            run = self.runs.get(index)
            slot = self.declaration.stages[index]
            pieces.append(slot.stage.attempt + ': ' + (run.completion.state.value if run else 'unattempted'))
            if run and run.result:
                pieces.append(run.result.text)
            elif self.failures.get(index):
                pieces.append('Failure: ' + self.failures[index])
        actual = '\n'.join(pieces) + '\nCombined report:\n' + combined
        return self.invoke(self.downstream, actual, lambda obs: combined, local=True)

    def evidence_material(self, index):
        return ()

    def _evidence(self, index, coverage):
        slot, run = self.declaration.stages[index], self.runs[index]
        arts = [u.decoded for u in self.snapshot.units]
        arts += [r.result for r in self.runs.values() if r.result]
        arts += list(self.evidence_material(index))
        events = ()
        if run.prompt:
            arts.append(run.prompt)
            mappings = []
            # Bind the actual carried source/report spans; a summary prefix never
            # changes the entire-producing-stage-result requirement.
            candidates = [self.snapshot.units[0].decoded] if any(o.kind == Kind.SOURCE for o in slot.obligations) else []
            candidates += list(self.evidence_material(index))
            for o in slot.obligations:
                if o.kind == Kind.UPSTREAM:
                    producer = next((r for r in self.runs.values() if r.completion.stage == o.upstream_stage), None)
                    if producer and producer.result:
                        candidates.append(producer.result)
            occupied = []
            for a in candidates:
                position = run.prompt.text.find(a.text) if a.text else -1
                while position >= 0 and any(position < hi and position + len(a.text) > lo for lo, hi in occupied):
                    position = run.prompt.text.find(a.text, position + 1)
                segments = ((0, position, len(a.text)),) if position >= 0 else _segments(a.text, run.prompt.text)
                for start, target, length in segments:
                    if not any(target < hi and target + length > lo for lo, hi in occupied):
                        mappings.append(RegionMapping(Region(a.artifact_id, start, start + length),
                                                      Region(run.prompt.artifact_id, target, target + length)))
                        occupied.append((target, target + length))
            mappings.sort(key=lambda m: m.target.start)
            inputs = tuple(dict.fromkeys(m.source.artifact_id for m in mappings))
            literals, cursor = [], 0
            for m in mappings:
                if cursor < m.target.start:
                    literals.append(Literal(Region(run.prompt.artifact_id, cursor, m.target.start), run.prompt.text[cursor:m.target.start]))
                cursor = m.target.end
            if cursor < len(run.prompt.text):
                literals.append(Literal(Region(run.prompt.artifact_id, cursor, len(run.prompt.text)), run.prompt.text[cursor:]))
            events = (Transformation(slot.stage.attempt + ':assembly', 0, 'concatenate', inputs,
                run.prompt.artifact_id, tuple(mappings), tuple(literals), self.service.actor, slot.evidence_ref),)
        refs = (self.snapshot.digest,) + tuple(e.event_id for e in events) + ((run.boundary.observation_id,) if run.boundary else ())
        provenance = ProofReferences(refs)
        preservation = ProofReferences((slot.declaration_id,) + ((run.boundary.observation_id,) if run.boundary else ()))
        match = MatchRecord(RunSnapshotIdentity(self.run, self.snapshot, self.declaration.specification.contract_sha256),
            self.snapshot.selection, events, (), slot, slot.stage, run.boundary, provenance, preservation,
            MatchDecision(Status.INCONCLUSIVE, ('pending reconciliation',), refs), coverage)
        evidence = Evidence(self.snapshot, slot, tuple(arts), run.boundary, events, provenance, preservation,
                            coverage.record_refs, coverage.completions)
        from .reconcile import evaluate_match
        checked = evaluate_match(match, evidence)
        match = replace(match, match_status=MatchDecision(checked.decision.status,
            tuple(b.code + ': ' + b.detail for b in checked.decision.blockers) or ('independently reconciled',),
            checked.decision.evidence_refs))
        return match, evidence

    def outcome_record(self, *args):
        return ParticipantOutcome(*args)

    def finish(self, report, *, observed_merge=False):
        if self._finished:
            raise ValueError('invocation already finalized; use release for a delivery recheck')
        self._finished = True
        if observed_merge:
            self.save(artifact(self.run + ':merge-without-discussion', report))
        for i, slot in enumerate(self.declaration.stages):
            if i not in self.runs:
                self.runs[i] = StageRun(i, None, None, StageCompletion(self.run, slot.stage, None, None,
                    CompletionState.UNATTEMPTED, None), (), (), None, None)
        stages = tuple(s.stage for s in self.declaration.stages)
        coverage = RunCoverage(stages, tuple((s, s.attempt + ':match') for s in stages),
                               tuple(self.runs[i].completion for i in range(len(stages))))
        pairs = tuple(self._evidence(i, coverage) for i in range(len(stages)))
        for i, pair in enumerate(pairs):
            ref = self.save(pair)
            if ref:
                try:
                    self.service.event('w1-duty-match', self.run,
                        logical_id=self.declaration.stages[i].stage.attempt + ':match', ref=ref)
                except Exception:
                    self.problems.append('Match reference preservation failed')
                    self.preservation_failures.append('Match reference preservation failed')
        required = self.declaration.required
        blockers = tuple(self.declaration.stages[i].stage.attempt + ': input/completion duty unfulfilled'
            for i in required if self.runs[i].completion.state != CompletionState.COMPLETE or
            pairs[i][0].match_status.status != Status.MATCH or self.runs[i].problems)
        if self.support_variant is None:
            blockers += ('support variant undeclared',)
        deps = self.dependencies()
        valid = deps.valid and not self.preservation_failures
        failures = tuple(self.failures[i] for i in self.failures if self.failures[i])
        history = tuple(Attempt(self.declaration.identity, self.snapshot.digest, self.runs[i].completion,
            self.declaration.stages[i].stage.participant,
            'predeclared single legacy fallback; no consent presumed' if i in self._fallback_for else None,
            self.runs[i].result.digest if i in self._fallback_for and self.runs[i].result else None)
            for i in range(len(stages)))
        g1 = GateOutcome(self.declaration.identity, 'G1', 'passed' if not blockers and not self.problems and valid else 'blocked',
            deps.checked, () if not blockers and not self.problems and valid else blockers + tuple(self.problems))
        self.save(g1)
        def outcome(indices, good, candidate):
            bs = tuple(b for b in blockers if any(self.declaration.stages[i].stage.attempt in b for i in indices))
            if not good:
                bs += ('Incomplete Profile: required participant/stage duty unfulfilled',)
            source_good = all(pairs[i][0].match_status.status == Status.MATCH for i in indices)
            source_state = ('MATCH' if source_good else 'MISMATCH' if any(
                pairs[i][0].match_status.status == Status.MISMATCH for i in indices) else 'INCONCLUSIVE')
            uncertainty = tuple(reason for i in indices if pairs[i][0].match_status.status != Status.MATCH
                                for reason in pairs[i][0].match_status.reasons)
            # Failed/unobserved work is not proven source loss. This increment
            # refuses known source clipping before work; downstream upstream-
            # result loss remains an explicit profile/Match limitation.
            source_blockers = ()
            g = GateOutcome(self.declaration.identity, 'G2', 'passed' if valid else 'blocked', deps.checked,
                            () if valid else ('evidence preservation failed',))
            return self.outcome_record(self.declaration, Dimension(source_state, source_blockers),
                Dimension('Complete' if good and valid else 'Incomplete Profile', bs),
                Dimension('Stage Failure' if any(self.runs[i].completion.state == CompletionState.FAILED for i in indices) else 'none',
                          tuple(self.failures[i] for i in indices if self.failures.get(i))),
                Dimension('ADMITTED', ()), Dimension('resolved' if source_good else 'INCONCLUSIVE', uncertainty),
                self.runs[indices[-1]].completion.state, history, (self.g0, g1, g), failures, (candidate,) if candidate else (), candidate or None,
                (), (), (), deps.checked, valid)
        good = not blockers and not self.problems
        self.outcome = outcome(required, good, report)
        # Keep aggregate/profile blockers visible even when no individual stage
        # was responsible (e.g. undeclared support).
        self.outcome = replace(self.outcome, profile_completion=Dimension(
            'Complete' if good and valid else 'Incomplete Profile', blockers + tuple(self.problems)))
        self.save(self.outcome)
        records = []
        for i, (match, evidence) in enumerate(pairs):
            run = self.runs[i]
            complete = (run.completion.state == CompletionState.COMPLETE and match.match_status.status == Status.MATCH and not run.problems)
            # Aggregation input Match is separate from worker completion/profile.
            if i == self.downstream:
                complete = complete and all(self.runs[j].completion.state == CompletionState.COMPLETE for j in required if j != i)
            stage_outcome = outcome((i,), complete, run.result.text if run.result else None)
            disposition = deliver(stage_outcome, dependencies=deps, actor=self.service.actor)
            record = DutyRecord(run.completion.stage.duty, self._fallback_for.get(i), run.completion,
                self.failures.get(i), run.transport, run.result, match, evidence, disposition)
            records.append(record)
            self.save(record)
        self.records = tuple(records)
        self.delivery = deliver(self.outcome, dependencies=deps, actor=self.service.actor)
        self.save(self.delivery)
        full = self.dependencies()
        if self.preservation_failures or not full.valid:
            self.outcome = replace(self.outcome, storage_valid=False,
                profile_completion=Dimension('Incomplete Profile', ('evidence preservation failed',)))
            self.delivery = Delivery('WITHHELD', (), ('evidence preservation failed',), None)
            self.records = tuple(replace(r, delivery=Delivery('WITHHELD', (), ('evidence preservation failed',), None)) for r in self.records)
        return self.release()

    def release(self, *, authorizations=()):
        """Invocation-local G2 recheck; caller supplies deliberate authorizations.

        No HTTP continuation or authenticated identity is invented. Unknown
        source scope cannot be authorized into a release. Changed disclosures
        invalidate prior authorizations through Phase 3's existing gate.
        """
        if self.outcome is None:
            raise ValueError('no finalized outcome')
        deps = self.dependencies(self.outcome.evidence_dependencies)
        full = self.dependencies()
        if not full.valid or self.preservation_failures:
            self.outcome = replace(self.outcome, storage_valid=False,
                profile_completion=Dimension('Incomplete Profile', ('evidence preservation failed',)))
        # A full-scope attributable branch can support a limited findings offer;
        # a successful transport alone never establishes this subset.
        attributable = any(r.completion.stage.stage in ('Analyst', 'Worker') and
                           r.completion.state == CompletionState.COMPLETE and
                           r.match.match_status.status == Status.MATCH for r in self.records)
        subset = self.snapshot.selection if attributable else None
        self.disclosure = disclosure_for_outcome(self.outcome, subset=subset,
            service=self.roster.profile, unexpected=True) if not self.outcome.complete else None
        if self.disclosure:
            self.save(self.disclosure)
        for authorization in authorizations:
            self.save(authorization)
        self.delivery = deliver(self.outcome, dependencies=deps, disclosure=self.disclosure,
            authorizations=tuple(authorizations), actor=self.service.actor)
        self.save(self.delivery)
        if self.preservation_failures or not self.dependencies().valid:
            self.outcome = replace(self.outcome, storage_valid=False,
                profile_completion=Dimension('Incomplete Profile', ('evidence preservation failed',)))
            self.delivery = Delivery('WITHHELD', (), ('evidence preservation failed',), None)
            self.records = tuple(replace(r, delivery=self.delivery) for r in self.records)
        metadata = dict(run_id=self.run, disposition=self.delivery.disposition,
            profile=self.roster.profile, profile_completion=self.outcome.profile_completion.status,
            source_coverage=self.outcome.source_coverage.status, stage_failure=self.outcome.stage_failure.status,
            non_claims=NON_CLAIMS, disclosure=public(self.disclosure),
            disclosure_id=self.disclosure.identity if self.disclosure else None,
            prompt=self.disclosure.prompt if self.disclosure else None,
            actions={d: self.disclosure.actions(d) for d in ('source', 'profile')} if self.disclosure else {},
            blockers=self.delivery.blockers)
        body = self.delivery.envelope.report if self.delivery.envelope else 'Substantive findings withheld; revise submission or cancel.'
        return MARKER + json.dumps(metadata, sort_keys=True) + '\n\n' + (body or '')



class _Branch(ExecutionContext):
    """Reuse Phase 3 audit/validation prompt construction and transport routing."""
    def __init__(self, owner, indices):
        self.owner, self.indices = owner, indices
        declaration = SimpleNamespace(stages=tuple(owner.declaration.stages[i] for i in indices))
        super().__init__(owner.service, owner.run, owner.snapshot, declaration)

    def sink(self, record):
        self.owner.sink(record)

    def stage(self, index, prompt, source=None):
        global_index = self.indices[index]
        text = self.owner.invoke(global_index, prompt, lambda obs: self._call(index, prompt), source)
        self.stages.append(replace(self.owner.runs[global_index], index=index))
        return text

    def unattempted(self, index):
        slot = self.declaration.stages[index]
        run = StageRun(index, None, None, StageCompletion(self.run, slot.stage, None, None,
            CompletionState.UNATTEMPTED, None), (), (), None, None)
        self.stages.append(run)
        self.owner.runs[self.indices[index]] = replace(run, index=self.indices[index])
