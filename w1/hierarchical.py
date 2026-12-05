"""Opt-in ordered Hierarchical duties, using Phase 5A's proof/delivery engine.

Checkpoints are protected, invocation-bound evidence bundles, not legacy counts.
No provider, support variant, clock or storage location is selected here.
"""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
import json
from uuid import uuid4

from .admission import Admission
from .api import StageRun, public
from .authority import Specification
from .duties import ParticipantExecutionContext, validate_summary
from .execution import GateOutcome
from .models import (Artifact, CompletionState, Evidence, Exclusion, Immutable, InventoryEntry, Kind,
                     MatchDecision, MatchRecord, Obligation, Snapshot, Region, RunCoverage, Selection, StageCompletion,
                     StageDeclaration, StageIdentity, Status, SubmissionEvent)
from .outcomes import Outcome
from .reconcile import evaluate_match
from .snapshot import artifact, create_snapshot, digest, source_text

VERSION = 'w1-hierarchical-v1'
SUMMARY_ROLE = 'derived Layer 1 navigation; full outputs required separately'


@dataclass(frozen=True)
class Agent(Immutable):
    layer: int
    key: str
    name: str
    model: str
    prompt: str
    chain: tuple[str, ...]
    chain_keys: tuple[str, ...]


@dataclass(frozen=True)
class Hierarchy(Immutable):
    participants: tuple[Agent, ...]
    profile: str = 'Hierarchical'
    downstream: str = 'Critic'
    fallback: str | None = None


@dataclass(frozen=True)
class HierarchicalRecord(Immutable):
    admission: Admission
    specification: Specification
    roster: Hierarchy
    stages: tuple[StageDeclaration, ...]
    required: tuple[int, ...]
    extra_context: str | None

    @property
    def identity(self):
        return digest(self)

    def __post_init__(self):
        super().__post_init__()
        if (self.admission.profile != 'Hierarchical' or not self.roster.participants or
                tuple(a.name for a in self.roster.participants if a.layer == 2) !=
                ('Investigator', 'Skeptic', 'Critic')):
            raise ValueError('fixed ordered Crucible required')
        identities = tuple(s.stage for s in self.stages)
        if len(set(identities)) != len(identities):
            raise ValueError('unique attempts required')
        source = Obligation('entire-declared-source', Kind.SOURCE, self.admission.declared_scope.regions[0],
                            True, 'available', True, None, None)
        expected, cursor = [], 0
        for agent in self.roster.participants:
            expected.append(cursor)
            for position, model in enumerate(agent.chain):
                slot = self.stages[cursor]
                if (slot.stage.participant != model or slot.stage.duty != agent.key or
                        slot.stage.stage != ('Analyst' if agent.layer == 1 else agent.name) or
                        slot.stage.profile != 'Hierarchical' or
                        slot.stage.attempt != self.admission.run_id + ':' + str(cursor) or
                        slot.required_stages != identities or slot.fixed_before_execution is not True or
                        slot.run_id != self.admission.run_id or
                        slot.snapshot_digest != self.admission.snapshot_digest or not slot.obligations):
                    raise ValueError('hierarchy/attempt binding differs')
                if source not in slot.obligations:
                    raise ValueError('entire original source duty cannot be removed')
                if agent.layer == 2:
                    upstream = {identities[i] for i in expected[:-1]}
                    upstream.update(s for s in identities if s.stage == 'opcode')
                    actual = tuple(o for o in slot.obligations if o.kind == Kind.UPSTREAM and o.required)
                    if (len(actual) != len(upstream) or {o.upstream_stage for o in actual} != upstream or
                            any(o.region is not None or o.role != 'entire-producing-stage-result' for o in actual)):
                        raise ValueError('entire producing-stage duties cannot be reduced')
                    summary = tuple(o for o in slot.obligations if o.kind == Kind.SUMMARY)
                    if len(summary) != 1 or summary[0].required or summary[0].role != SUMMARY_ROLE:
                        raise ValueError('summary is a derived navigation role only')
                cursor += 1
        for slot in self.stages[cursor:]:
            if slot.stage.stage in ('opcode', 'storage', 'inheritance'):
                expected.append(cursor)
            if (slot.stage.stage not in ('opcode', 'storage', 'inheritance', 'slither', 'mythril') or
                    slot.run_id != self.admission.run_id or slot.snapshot_digest != self.admission.snapshot_digest or
                    slot.required_stages != identities or not slot.fixed_before_execution):
                raise ValueError('unknown auxiliary binding')
            cursor += 1
        if self.required != tuple(expected) or cursor != len(self.stages):
            raise ValueError('mandatory participants cannot be removed')


@dataclass(frozen=True)
class HierarchicalOutcome(Outcome):
    declaration: HierarchicalRecord


@dataclass(frozen=True)
class SummaryRecord(Immutable):
    result: Artifact
    producers: tuple[str, ...]
    role: str
    known_omissions: tuple[str, ...]


@dataclass(frozen=True)
class CheckpointEntry(Immutable):
    run: StageRun
    match: MatchRecord
    evidence: Evidence
    preserved_ref: str


@dataclass(frozen=True)
class HierarchicalCheckpoint(Immutable):
    declaration: HierarchicalRecord
    snapshot: Snapshot
    entries: tuple[CheckpointEntry, ...]
    dependencies: tuple[str, ...]


@dataclass(frozen=True)
class AttachmentBinding(Immutable):
    run_id: str
    report: Artifact
    attachments: tuple[Artifact, ...]
    role: str = 'attachments; not analysis'


class HierarchicalExecutionContext(ParticipantExecutionContext):
    """One invocation, optionally restored from a protected same-run checkpoint.

    A checkpoint object alone is insufficient: every preserved entry is checked
    against its stored JSON, independently reconciled and rebound to this exact
    declaration. No decoding of arbitrary checkpoint-file records is trusted.
    """
    def __init__(self, service, *, support_variant=None, checkpoint=None):
        super().__init__(service, support_variant=support_variant)
        self.checkpoint = checkpoint
        self.checkpoint_events = []
        self.summary = None
        self.attachments = []
        self._agent_indices = {}
        self._extra_context = ''
        self.defer_finish = False
        self._aux_indices = {}

    def start_hierarchy(self, code, layer1, layer2, extra_context='', *, auxiliary=()):
        from config import FREE_MODELS, MODEL_FALLBACK_CHAIN
        if self.declaration is not None:
            raise ValueError('context already bound; roster cannot change')
        if self.support_variant is not None and self.support_variant not in self.service.qualified_variants:
            raise ValueError('support variant not explicitly configured')
        agents = []
        for layer, roster in ((1, layer1), (2, layer2)):
            if not roster or len({a['key'] for a in roster}) != len(roster) or len({a['name'] for a in roster}) != len(roster):
                raise ValueError('nonempty unambiguous roster required')
            for a in roster:
                keys = (a['model'],) + tuple(m for m in MODEL_FALLBACK_CHAIN if m != a['model'])
                # Unknown configured models are explicit unresolved identities.
                models = tuple(FREE_MODELS[k]['id'] if k in FREE_MODELS else k for k in keys)
                agents.append(Agent(layer, a['key'], a['name'], a['model'], a['prompt'], models, keys))
        self.roster = Hierarchy(tuple(agents))
        self.code, self._extra_context = code, extra_context
        cp = self.checkpoint
        if cp is not None:
            if (cp.declaration.roster != self.roster or cp.declaration.extra_context != (extra_context or None) or
                    cp.snapshot.units[0].decoded.text != code or cp.declaration.admission.support_variant != self.support_variant or
                    tuple(s.stage.stage for s in cp.declaration.stages if s.stage.stage in
                          ('opcode', 'storage', 'inheritance', 'slither', 'mythril')) != auxiliary):
                raise ValueError('checkpoint code/context/roster differs; new invocation required')
            self.run, self.snapshot, self.declaration = cp.declaration.admission.run_id, cp.snapshot, cp.declaration
        else:
            self.run = uuid4().hex
            unit = source_text(self.run + ':source', 'submitted-source', 0, code)
            scope = Selection(self.run + ':scope', (Region(unit.decoded.artifact_id, 0, len(code)),), self.run + ':submission')
            self.snapshot = create_snapshot(SubmissionEvent(self.run, None, None), (unit,),
                (InventoryEntry(self.run + ':entry', unit.path, 0, unit.unit_id, 'received', None),), scope, ())
            admission = Admission(self.run, self.snapshot.digest, scope, 'Hierarchical', self.support_variant,
                None, len(code), None, None, (), 'ADMITTED', ())
            source = Obligation('entire-declared-source', Kind.SOURCE, scope.regions[0], True, 'available', True, None, None)
            unresolved = (Obligation('required-import-context', Kind.CONTEXT, None, True, None, None, None,
                                    'required context not established'),) if 'import' in code else ()
            slots, required, prior = [], [], []
            for agent in agents:
                required.append(len(slots))
                obligations = (source,) + unresolved
                if extra_context and agent.layer == 2:
                    obligations += (Obligation('supplied-context', Kind.CONTEXT,
                        Region(self.run + ':extra-context', 0, len(extra_context)),
                        True, 'available', True, None, 'entire supplied context'),)
                if agent.layer == 2:
                    obligations += tuple(Obligation('entire-output-' + str(i), Kind.UPSTREAM, None, True, None, None,
                        slots[i][0], 'entire-producing-stage-result') for i in prior)
                    # Optional navigation aid: full producer outputs remain independently
                    # mandatory UPSTREAM duties. No semantic-summary proof is inferred.
                    obligations += (Obligation('layer1-summary', Kind.SUMMARY, None, False, None, None, None,
                                               SUMMARY_ROLE),)
                for position, model in enumerate(agent.chain):
                    identity = StageIdentity('Hierarchical', 'Analyst' if agent.layer == 1 else agent.name,
                        VERSION, self.run + ':' + str(len(slots)), model, agent.key)
                    slots.append((identity, obligations))
                prior.append(required[-1])
            for name in auxiliary:
                index = len(slots)
                slots.append((StageIdentity('Hierarchical', name, VERSION, self.run + ':' + str(index),
                                            'local static analysis' if name in ('opcode', 'storage', 'inheritance') else name,
                                            name), (source,)))
                if name in ('opcode', 'storage', 'inheritance'):
                    required.append(index)
            opcode = next((s for s, _ in slots if s.stage == 'opcode'), None)
            if opcode is not None:
                for i, (stage, obligations) in enumerate(slots):
                    if stage.stage in ('Investigator', 'Skeptic', 'Critic'):
                        slots[i] = (stage, obligations + (Obligation('entire-opcode-context', Kind.UPSTREAM, None,
                            True, None, None, opcode, 'entire-producing-stage-result'),))
            identities = tuple(s[0] for s in slots)
            stages = tuple(StageDeclaration(digest((self.run, s, o)), self.run, self.snapshot.digest, s, o,
                True, self.run + ':fixed-hierarchy', identities) for s, o in slots)
            self.declaration = HierarchicalRecord(admission, Specification(), self.roster, stages, tuple(required), extra_context or None)
        cursor = 0
        for a in agents:
            indices = tuple(range(cursor, cursor + len(a.chain)))
            self._agent_indices[a.layer, a.key] = indices
            self._workers.append(cursor)
            for index in indices[1:]:
                self._fallback_for[index] = self.declaration.stages[cursor].stage.attempt
            cursor += len(a.chain)
        self.downstream = self._agent_indices[2, 'critic'][0] if (2, 'critic') in self._agent_indices else next(
            i for i in self.declaration.required if self.declaration.stages[i].stage.stage == 'Critic')
        self.retry = None
        self._aux_indices = {s.stage.stage: i for i, s in enumerate(self.declaration.stages) if i >= cursor}
        self.fixed_refs = (self.save(self.snapshot), self.save(self.declaration))
        if not code or 'import' in code:
            self.problems.append('source empty or Required Context unresolved')
        self.g0 = GateOutcome(self.declaration.identity, 'G0', 'blocked' if self.problems else 'passed',
                              tuple(r for r in self.fixed_refs if r), tuple(self.problems))
        if len(code) > 3000:
            self.problems.append('known source omission at legacy Crucible [:3000]; revise submission')
            self.g0 = replace(self.g0, state='blocked', blockers=tuple(self.problems))
        self.save(self.g0)
        if cp is not None:
            self._restore(cp)
        return not self.problems

    def evidence_material(self, index):
        material = []
        if self.declaration.extra_context and self.declaration.stages[index].stage.stage in ('Investigator', 'Skeptic', 'Critic'):
            material.append(artifact(self.run + ':extra-context', self.declaration.extra_context))
        if self.summary and self.declaration.stages[index].stage.stage in ('Investigator', 'Skeptic', 'Critic'):
            material.append(self.summary.result)
        return tuple(material)

    def _evidence(self, index, coverage):
        match, evidence = super()._evidence(index, coverage)
        omissions = tuple(Exclusion(b.region, b.detail, self.declaration.stages[index].stage.attempt, False)
                          for b in evaluate_match(match, evidence).decision.blockers if b.proven_loss)
        if self.summary and self.declaration.stages[index].stage.stage in ('Investigator', 'Skeptic', 'Critic'):
            omissions += tuple(Exclusion(None, reason, 'layer1-summary', True) for reason in self.summary.known_omissions)
        if omissions:
            match = replace(match, exclusions_truncation=omissions)
            checked = evaluate_match(match, evidence)
            match = replace(match, match_status=MatchDecision(checked.decision.status,
                tuple(b.code + ': ' + b.detail for b in checked.decision.blockers), checked.decision.evidence_refs))
        return match, evidence

    def finish(self, report, *, observed_merge=False):
        for i in self.declaration.required:
            if i in self.runs:
                self.problems.extend(self.declaration.stages[i].stage.stage + ': ' + p
                                     for p in self.runs[i].problems)
        self.problems[:] = list(dict.fromkeys(self.problems))
        return super().finish(report, observed_merge=observed_merge)

    def outcome_record(self, *args):
        return HierarchicalOutcome(*args)

    def _coverage(self):
        stages = tuple(s.stage for s in self.declaration.stages)
        completions = tuple(self.runs[i].completion if i in self.runs else StageCompletion(
            self.run, s, None, None, CompletionState.UNATTEMPTED, None) for i, s in enumerate(stages))
        return RunCoverage(stages, tuple((s, s.attempt + ':match') for s in stages), completions)

    def _restore(self, cp):
        from .store import Purpose
        valid = self.dependencies(cp.dependencies).valid
        # Verify immutable snapshot/declaration correspondence, not just content.
        valid = valid and cp.snapshot.digest == self.declaration.admission.snapshot_digest
        for entry in cp.entries:
            r = entry.run
            try:
                stored = self.service.store.read_artifact(entry.preserved_ref, identity=self.service.actor, purpose=Purpose.REVIEW).content
                expected = json.dumps(public((r, entry.match, entry.evidence)), sort_keys=True)
                good = (valid and stored == expected and r.index not in self.runs and
                    entry.preserved_ref in cp.dependencies and not r.problems and r.prompt is not None and
                    entry.match.identity.run_id == self.run and entry.match.final_analyzer_input == r.boundary and
                    entry.evidence.boundary == r.boundary and r.completion in entry.evidence.completions and
                    r.result in entry.evidence.artifacts and r.prompt in entry.evidence.artifacts and
                    r.completion.result_ref == r.result.artifact_id and
                    any(t.run_id == self.run and t.stage == r.completion.stage and t.outcome == 'success' and
                        t.model_id == r.completion.stage.participant and t.response_digest == digest(r.result.text) and
                        (json.loads(t.serialized_input.text).get('prompt') == r.prompt.text or any(
                            m.get('content') == r.prompt.text for m in json.loads(t.serialized_input.text).get('messages', ())))
                        for t in r.transport) and
                    r.completion.stage == self.declaration.stages[r.index].stage and
                    r.completion.run_id == self.run and r.result is not None and r.result.text != '(failed)' and
                    r.completion.state == CompletionState.COMPLETE and r.transport and
                    entry.match.identity.snapshot == self.snapshot and entry.evidence.declaration == self.declaration.stages[r.index] and
                    entry.match.match_status.status == Status.MATCH and
                    evaluate_match(entry.match, entry.evidence).decision.status == Status.MATCH)
                if not good:
                    raise ValueError('unbound checkpoint entry')
                self.runs[r.index] = r
                self.observations.extend(r.transport)
                self.failures[r.index] = None
                self.checkpoint_events.append((r.index, 'VERIFIED'))
            except Exception:
                self.checkpoint_events.append((r.index, 'UNVERIFIED; rerun required'))
        self.save(tuple(self.checkpoint_events))

    def export_checkpoint(self):
        entries = []
        for i, r in sorted(self.runs.items()):
            if not r.result or r.problems or r.completion.state != CompletionState.COMPLETE or not r.transport:
                continue
            match, evidence = self._evidence(i, self._coverage())
            if match.match_status.status == Status.MATCH:
                ref = self.save_json_entry(r, match, evidence)
                if ref:
                    entries.append(CheckpointEntry(r, match, evidence, ref))
        cp = HierarchicalCheckpoint(self.declaration, self.snapshot, tuple(entries), self.dependencies().checked)
        self.save(cp)
        return cp

    def save_json_entry(self, r, match, evidence):
        try:
            return self.service.put(self.run, json.dumps(public((r, match, evidence)), sort_keys=True), 'hierarchy-checkpoint')
        except Exception:
            self.problems.append('checkpoint preservation failed')
            self.preservation_failures.append('checkpoint preservation failed')
            return None

    def _agent(self, agent, prompt, callback):
        indices = self._agent_indices[agent.layer, agent.key]
        original = indices[0]
        if original in self.runs:
            r = self.runs[original]
            if (r.prompt and r.prompt.text == prompt and not r.problems and
                    self._evidence(original, self._coverage())[0].match_status.status == Status.MATCH):
                return r.result.text
            del self.runs[original]
            self.checkpoint_events.append((original, 'UNVERIFIED changed producer/input; rerun required'))
        text = ''
        for position, index in enumerate(indices):
            if index in self.runs:
                r = self.runs[index]
                if (r.result and r.prompt and r.prompt.text == prompt and not r.problems and
                        self._evidence(index, self._coverage())[0].match_status.status == Status.MATCH):
                    return r.result.text
                del self.runs[index]
            def call(obs):
                value = callback(agent, prompt, position, obs)
                if value == '(failed)':
                    raise RuntimeError('agent returned failure sentinel')
                return value
            text = self.invoke(index, prompt, call)
            if text:
                break
        return text or '(failed)'

    def preflight(self, auditor, code):
        if auditor._w1_source(code) != code:
            self.problems.append('known source omission by controlled preparation; revise submission')
            self.g0 = replace(self.g0, state='blocked', blockers=tuple(self.problems))
            self.save(self.g0)

    def layer1(self, auditor, code, callback):
        self._check_roster(auditor, code)
        self._legacy_checkpoint(auditor, 'layer1', code)
        source = auditor._w1_source(code)
        agents = tuple(a for a in self.roster.participants if a.layer == 1)
        def work(a):
            value = self._agent(a, a.prompt + '\n\n### Original code\n```solidity\n' + source + '\n```\n\n', callback)
            return a.name, value
        from config import PARALLEL_MAX_WORKERS
        with ThreadPoolExecutor(max_workers=PARALLEL_MAX_WORKERS) as executor:
            results = dict(executor.map(work, agents))
        return results

    def _check_roster(self, auditor, code):
        current = tuple((layer, a['key'], a['name'], a['model'], a['prompt']) for layer, roster in
                        ((1, auditor.layer1_agents), (2, auditor.layer2_agents)) for a in roster)
        expected = tuple((a.layer, a.key, a.name, a.model, a.prompt) for a in self.roster.participants)
        if current != expected or code != self.code:
            raise ValueError('roster/source changed after hierarchy fixed')

    def _legacy_checkpoint(self, auditor, layer, code, context=''):
        saved = auditor._load_progress(auditor._progress_key(layer, code, context))
        if saved:
            event = (layer, 'UNVERIFIED legacy checkpoint; count is not evidence')
            self.checkpoint_events.append(event)
            self.save((event, saved))

    def layer2(self, auditor, code, results, extra_context, callback):
        self._check_roster(auditor, code)
        if extra_context != self._extra_context:
            raise ValueError('context changed after hierarchy fixed')
        context = json.dumps(dict(layer1_results=results, extra_context=extra_context), sort_keys=True, ensure_ascii=False, default=str)
        self._legacy_checkpoint(auditor, 'layer2', code, context)
        expected = {}
        for a in (a for a in self.roster.participants if a.layer == 1):
            expected[a.name] = next((self.runs[i].result.text for i in self._agent_indices[1, a.key]
                                    if i in self.runs and self.runs[i].result), '(failed)')
        if results != expected:
            raise ValueError('Layer 1 envelope differs from observed fixed roster results')
        summary = auditor._summarize(results, max_chars=2500)
        omissions = tuple(name + ': summary max_chars truncation' for name, text in results.items()
                          if text != '(failed)' and len(auditor._extract_structured(text)) > 2500)
        self.summary = SummaryRecord(artifact(self.run + ':summary', summary),
            tuple(r.result.artifact_id for i, r in sorted(self.runs.items()) if
                  self.declaration.stages[i].stage.stage == 'Analyst' and r.result),
            SUMMARY_ROLE, omissions)
        self.save(self.summary)
        source = auditor._w1_source(code)[:3000]
        crucible = '### Original code\n```solidity\n' + source + '\n```\n\n### Layer 1 analyses\n' + summary + '\n'
        # W1 supplies original outputs independently of the derived summary.
        crucible += '\n### Full initial outputs\n' + '\n'.join(name + '\n' + text for name, text in results.items() if text != '(failed)')
        if extra_context:
            crucible += '\n' + extra_context + '\n'
        reviewed = {}
        for a in (a for a in self.roster.participants if a.layer == 2):
            slot = self.declaration.stages[self._agent_indices[2, a.key][0]]
            validate_summary(next(o for o in slot.obligations if o.kind == Kind.SUMMARY), slot)
            prompt = a.prompt + '\n\n' + crucible
            if reviewed:
                name = next(reversed(reviewed))
                prompt += '\n\n### Previous agent (' + name + ')\n' + reviewed[name][:3000]
            value = self._agent(a, prompt, callback)
            reviewed[a.name] = value
            for index in self._agent_indices[2, a.key]:
                if index not in self.runs:
                    continue
                r = self.runs[index]
                problems = list(r.problems) + list(omissions)
                for o in slot.obligations:
                    if o.kind == Kind.UPSTREAM and o.required:
                        producer = next((r for r in self.runs.values() if r.completion.stage == o.upstream_stage), None)
                        if not producer or not producer.result:
                            problems.append('known omission: failed/unavailable producing stage ' + o.upstream_stage.duty)
                        elif producer.result.text not in prompt:
                            problems.append('known omission: entire-producing-stage-result truncated ' + o.upstream_stage.duty)
                self.runs[index] = replace(r, problems=tuple(problems))
            if value != '(failed)':
                crucible += '\n\n### ' + a.name + '\n' + value[:3000] + '\n'
        return reviewed

    def critic_complete(self):
        r = self.runs.get(self.downstream)
        return bool(r and r.completion.state == CompletionState.COMPLETE and not r.problems and
                    self._evidence(self.downstream, self._coverage())[0].match_status.status == Status.MATCH and
                    not self.preservation_failures and self.dependencies().valid)

    def unavailable(self, name, reason):
        i = self._aux_indices[name]
        slot = self.declaration.stages[i]
        self.runs[i] = StageRun(i, None, None, StageCompletion(self.run, slot.stage, None, None,
            CompletionState.BLOCKED, slot.stage.attempt + ':unavailable'), (), (reason,), None, None)
        self.failures[i] = None
        self.save(self.runs[i])

    def auxiliary_stage(self, name, callback, *, observed_only=False):
        """Local static stages have own Match/completion; opaque tools stay unknown."""
        i = self._aux_indices[name]
        def observed(obs):
            value = callback()
            if value.strip() in ('## Storage Analysis\n\nFailed.', '## Inheritance Analysis\n\nFailed.', '(failed)'):
                raise RuntimeError('static analyzer returned failure sentinel')
            return value
        value = self.invoke(i, self.code, observed, local=True)
        if observed_only:
            r = self.runs[i]
            if r.result:
                self.runs[i] = replace(r, boundary=None, completion=replace(r.completion, state=CompletionState.UNKNOWN, boundary_ref=None),
                    problems=r.problems + ('external tool execution outcome unknown; wrapper suppresses failures',))
        if value and name in ('opcode', 'storage', 'inheritance'):
            self.attachments.append(self.runs[i].result)
        return value

    def attachment_report(self, report):
        binding = AttachmentBinding(self.run, artifact(self.run + ':analysis-report', report), tuple(self.attachments))
        self.save(binding)
        return report + '\n\n---\n\n## Attachments\n\n' + '\n'.join(a.text for a in self.attachments)
