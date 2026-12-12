"""Opt-in B.6 local/source-bound verification contract; no operational claims.

The Critic duty is mapped into AutoPoC self-critique, not a Hierarchical run.
Observers/generators are deployment-injected trusted evidence producers, never
inferred from a successful command. No retrieval, retry, cleanup or time limit
is selected here. Artifacts use W1Service's protected, read-back/frozen storage.
"""
from dataclasses import dataclass, replace
import json
from pathlib import PurePosixPath, Path
import tempfile
from types import SimpleNamespace
from uuid import uuid4

from .admission import Admission
from .api import ExecutionContext, public
from .authority import Specification
from .delivery import Delivery, NON_CLAIMS
from .duties import ParticipantExecutionContext
from .execution import GateOutcome
from .models import (Artifact, CompletionState, Immutable, InventoryEntry, Kind, Obligation, Region,
                     Selection, StageDeclaration, StageIdentity, SubmissionEvent)
from .outcomes import Outcome
from .snapshot import artifact, create_snapshot, digest, source_text

VERSION = 'w1-autopoc-v1'
VARIANT = 'local-source-bound-offline-v1'
APPROVAL = ('AUTOPOC-RUBRIC-APPROVAL-2026-12-05.md',
            '5963e63f35b4a119dd60d39e5c2dfb0a4b95226a197f863a47eba49ba65e6a28')
APPROVED_REV = ('AUTOPOC-RUBRIC-DRAFT-REV-2026-12-05.md',
                '40bc16465f5aef39fd8da2b43d2a58fd2b4fd4dc794b63a434254eeb9d8cc452')
TAXONOMY = 'AutoPoC Critical taxonomy v1'
CRITICAL_RULE = (
    'Classify the whole finding as Critical when a reasoned assessment identifies a concrete causal path, '
    'supported by source evidence and stated assumptions, by which an unauthorized actor can cause '
    'direct theft or loss of protected funds/assets; permanent freezing of protected funds/assets with '
    'no recovery through intended authorized recovery mechanisms under the stated model; or unauthorized '
    'acquisition of admin/owner-equivalent powers controlling protected assets or core security functions. '
    'Authorized actions within legitimately held privileges are not privilege escalation. '
    'Neither successful execution nor a runnable environment is required. These categories are not '
    'a comprehensive severity definition; do not invent a lower severity for other findings.')
POPULATION = 'Union of all initial, validation and critique candidate IDs; omissions stay unresolved'
ELIGIBILITY = 'Finally normalized Critical; concrete source-bound vulnerability testable in this variant'
PROCEDURE = 'Generate/identify harness; build target AND harness; discover and run every required test'
COMPLETION = ('source/harness identities', 'context and actual environment', 'commands',
              'selected/discovered/executed tests', 'attack/assertion work and results',
              'full logs/observations', 'reasoned conclusion', 'capture before cleanup')
OUTCOMES = ('verified', 'not reproduced/refuted to the supported extent', 'inconclusive')
RETRY = 'No automatic retry/regeneration; explicit resumed/new run with failed history and changes linked'
UNRESOLVED = 'ELIGIBILITY UNRESOLVED / VERIFICATION BLOCKED'
SEVERITY_UNRESOLVED = 'SEVERITY UNRESOLVED / ELIGIBILITY UNRESOLVED'
EXECUTION_BLOCKED = 'ELIGIBLE — EXECUTION BLOCKED'
STAGE_FAILURE = 'INCOMPLETE PROFILE / STAGE FAILURE'
STAGES = ('Initial audit', 'Required validation', 'Self-critique', 'PoC verification')


@dataclass(frozen=True)
class VerificationContract(Immutable):
    run_id: str
    source_path: str
    snapshot_digest: str
    participants: tuple[str, str, str]
    required_context: tuple[Artifact, ...]
    context_assessment: str
    environment_rules: str
    observer_identity: str
    generator_identity: str | None
    profile: str = 'AutoPoC'
    variant: str = VARIANT
    approval: tuple[str, str] = APPROVAL
    approved_rev: tuple[str, str] = APPROVED_REV
    taxonomy: str = TAXONOMY
    critical_rule: str = CRITICAL_RULE
    population_rule: str = POPULATION
    eligibility_rule: str = ELIGIBILITY
    procedure: str = PROCEDURE
    completion_evidence: tuple[str, ...] = COMPLETION
    outcome_rules: tuple[str, ...] = OUTCOMES
    retry_policy: str = RETRY
    numeric_timeout: str = 'UNDECLARED'
    fixed_before_analysis: bool = True

    def __post_init__(self):
        super().__post_init__()
        fixed = (self.profile, self.variant, self.approval, self.approved_rev, self.taxonomy,
                 self.critical_rule, self.population_rule, self.eligibility_rule, self.procedure,
                 self.completion_evidence, self.outcome_rules, self.retry_policy,
                 self.numeric_timeout, self.fixed_before_analysis)
        if fixed != ('AutoPoC', VARIANT, APPROVAL, APPROVED_REV, TAXONOMY, CRITICAL_RULE,
                     POPULATION, ELIGIBILITY, PROCEDURE, COMPLETION, OUTCOMES, RETRY, 'UNDECLARED', True):
            raise ValueError('approved contract rules cannot be replaced')
        safe_path(self.source_path)
        if any(not p.strip() for p in self.participants):
            raise ValueError('explicit fixed participants required')
        for a in self.required_context:
            if a.digest != digest(a.text):
                raise ValueError('context artifact digest differs')


@dataclass(frozen=True)
class AutoPoCDeclaration(Immutable):
    admission: Admission
    specification: Specification
    contract: VerificationContract
    stages: tuple[StageDeclaration, ...]
    required: tuple[int, ...] = (0, 1, 2, 3)

    def __post_init__(self):
        super().__post_init__()
        if (self.required != (0, 1, 2, 3) or len(self.stages) != 4 or
                self.admission.profile != 'AutoPoC' or self.admission.run_id != self.contract.run_id or
                self.admission.snapshot_digest != self.contract.snapshot_digest):
            raise ValueError('fixed AutoPoC contract and all four stage duties required')
        identities = tuple(s.stage for s in self.stages)
        for i, slot in enumerate(self.stages):
            if (slot.run_id != self.contract.run_id or slot.snapshot_digest != self.contract.snapshot_digest or
                    slot.stage.profile != 'AutoPoC' or slot.stage.stage != STAGES[i] or
                    slot.fixed_before_execution is not True or slot.required_stages != identities or
                    slot.stage.participant != (self.contract.participants[i] if i < 3 else self.contract.observer_identity)):
                raise ValueError('stage binding, participant or required roster differs')

    @property
    def identity(self):
        return digest(self)


@dataclass(frozen=True)
class Classification(Immutable):
    severity: str | None
    actor: str
    stage: str
    timestamp: str
    reason: str
    evidence: tuple[str, ...]


@dataclass(frozen=True)
class Adjudication(Immutable):
    classification: Classification
    accepted: bool | None
    whole_finding: str
    causal_path: str | None
    source_evidence: tuple[Region, ...]
    assumptions: tuple[str, ...]
    unauthorized_actor: bool | None
    impact: str | None
    no_authorized_recovery: bool | None
    controls_assets_or_security: bool | None
    legitimately_held_privileges: bool | None
    disagreement: tuple[Classification, ...]
    disagreement_resolved: bool
    source_bound: bool | None
    locally_testable: bool | None
    domain_criterion: str | None
    domain_evidence: tuple[str, ...]

    def blockers(self, sources):
        c = self.classification
        problems = []
        if (c.stage != 'Self-critique / Critic' or not c.reason or not c.evidence or
                not self.whole_finding or self.accepted is None or not self.disagreement_resolved):
            problems.append(SEVERITY_UNRESOLVED)
        if c.severity is None:
            problems.append(SEVERITY_UNRESOLVED)
        elif c.severity.strip().casefold() == 'critical' and c.severity != 'Critical':
            problems.append('final normalized severity must be exactly Critical')
        if c.severity == 'Critical' and self.accepted is not False:
            if (not self.causal_path or not self.assumptions or not self.source_evidence or
                    self.unauthorized_actor is not True or self.legitimately_held_privileges is not False or
                    self.impact not in ('theft-or-loss', 'permanent-freeze', 'admin-owner-equivalent') or
                    (self.impact == 'permanent-freeze' and self.no_authorized_recovery is not True) or
                    (self.impact == 'admin-owner-equivalent' and self.controls_assets_or_security is not True)):
                problems.append('Critical assessment lacks approved D1 causal/impact evidence')
        for r in self.source_evidence:
            a = next((a for a in sources if a.artifact_id == r.artifact_id), None)
            if a is None or not (0 <= r.start < r.end <= len(a.text)):
                problems.append('source evidence not bound to supplied material')
        return tuple(problems)


@dataclass(frozen=True)
class Eligibility(Immutable):
    state: str
    criterion: str
    evidence: tuple[str, ...]


@dataclass(frozen=True)
class Target(Immutable):
    candidate_id: str
    text: str
    classifications: tuple[Classification, ...]
    decisions: tuple[Adjudication, ...] = ()
    eligibility: tuple[Eligibility, ...] = ()
    # An incurred duty is sticky, even after later rejection/reclassification.
    attempt_required: bool = False
    reclassification_links: tuple[tuple[tuple[str, ...], str, str, str], ...] = ()

    def adjudicate(self, decision, sources):
        problems = decision.blockers(sources)
        c = decision.classification
        if problems:
            e = Eligibility(SEVERITY_UNRESOLVED, '; '.join(problems), c.evidence)
        elif decision.accepted is False:
            e = Eligibility('rejected', c.reason, c.evidence)
        elif c.severity != 'Critical':
            e = Eligibility('INELIGIBLE', 'final severity outside initial variant: ' + c.severity, c.evidence)
        elif decision.source_bound is True and decision.locally_testable is True:
            e = Eligibility('Eligible', ELIGIBILITY, c.evidence)
        elif ((decision.source_bound is False or decision.locally_testable is False) and
              decision.domain_criterion and decision.domain_evidence):
            e = Eligibility('INELIGIBLE', decision.domain_criterion, decision.domain_evidence)
        else:
            e = Eligibility(UNRESOLVED, 'insufficient evidence to determine execution domain', c.evidence)
        return replace(self, classifications=self.classifications + (c,), decisions=self.decisions + (decision,),
                       eligibility=self.eligibility + (e,),
                       attempt_required=self.attempt_required or e.state == 'Eligible')

    def reclassify(self, decision, sources, *, material_evidence, linked_attempt, changed_context, new_run):
        if not material_evidence or not linked_attempt or not changed_context or not new_run:
            raise ValueError('new attributable evidence/correction and explicit resumption links required')
        c = decision.classification
        if not set(material_evidence).issubset(c.evidence):
            raise ValueError('material evidence must be part of reasoned classification')
        # Return a new history, never mutate or remove previously incurred work.
        return replace(self.adjudicate(decision, sources), reclassification_links=
            self.reclassification_links + ((tuple(material_evidence), linked_attempt, changed_context, new_run),))


def safe_path(path):
    p = PurePosixPath(path)
    if (not path or p.is_absolute() or '..' in p.parts or str(p) != path or
            '\\' in path or ':' in path):
        raise ValueError('relative canonical project path required')
    return p


@dataclass(frozen=True)
class SuppliedFile(Immutable):
    path: str
    content: bytes
    role: str
    supplied_ref: str

    def __post_init__(self):
        super().__post_init__()
        safe_path(self.path)
        if self.role not in ('source', 'harness', 'dependency', 'fixture', 'configuration'):
            raise ValueError('separate supplied artifact roles required')

    @property
    def identity(self):
        return digest(self)


@dataclass(frozen=True)
class Environment(Immutable):
    """Target-specific choice, not a global Solidity/Foundry configuration."""
    files: tuple[SuppliedFile, ...]
    configuration: str
    alternatives: tuple[str, ...]
    selection_reason: str
    compiler: str
    compiler_version: str
    compiler_probe: tuple[str, ...]
    compiler_expected_output: str
    dependency_identities: tuple[str, ...]
    build_settings: str
    test_settings: str
    runtime_identity: str
    image_id: str
    assumptions: tuple[str, ...]
    availability_evidence: tuple[str, ...]
    build_commands: tuple[tuple[str, ...], ...]
    discover_command: tuple[str, ...]
    test_commands: tuple[tuple[str, ...], ...]
    source_and_harness_build_evidence: str
    live_rpc: bool = False
    real_funds: bool = False
    mainnet: bool = False

    def __post_init__(self):
        super().__post_init__()
        paths = tuple(f.path for f in self.files)
        if len(set(paths)) != len(paths):
            raise ValueError('duplicate supplied paths')
        if (self.configuration not in paths or not any(f.role == 'configuration' and
                f.path == self.configuration for f in self.files)):
            raise ValueError('identified supplied project build configuration required')
        if self.configuration not in self.alternatives:
            raise ValueError('explicit target-specific configuration choice required')
        if not re_image_id(self.image_id):
            raise ValueError('supplied immutable local image ID required; tags are not identities')
        if (not self.build_commands or not self.compiler_probe or not self.discover_command or
                not self.test_commands or any(not cmd or any(not s for s in cmd)
                    for cmd in self.build_commands + self.test_commands)):
            raise ValueError('prescribed compiler/build/discovery/test commands required')
        if not self.assumptions or not self.availability_evidence:
            raise ValueError('document state/deployment/permissions and availability before execution')
        identities = tuple(f.identity for f in self.files if f.role == 'dependency')
        if identities != self.dependency_identities:
            raise ValueError('dependencies must be supplied and individually attributed')


def re_image_id(value):
    return value.startswith('sha256:') and len(value) == 71 and all(c in '0123456789abcdef' for c in value[7:])


@dataclass(frozen=True)
class Assertions(Immutable):
    attack_transition: str
    protected_state: str
    impact: str
    required_tests: tuple[str, ...]
    required_assertions: tuple[str, ...]
    rationale: str

    def __post_init__(self):
        super().__post_init__()
        for values in (self.required_tests, self.required_assertions):
            if not values or len(set(values)) != len(values):
                raise ValueError('nonempty unique prescribed tests/assertions required')


@dataclass(frozen=True)
class CommandObservation(Immutable):
    stage: str
    argv: tuple[str, ...]
    returncode: int | None
    stdout: bytes
    stderr: bytes
    interrupted: bool
    unavailable_context: str | None = None
    runtime_argv: tuple[str, ...] = ()


@dataclass(frozen=True)
class TestObservation(Immutable):
    test: str
    attack_work: str
    assertions: tuple[tuple[str, str, str], ...]  # name, actual result, supporting evidence


@dataclass(frozen=True)
class Interpretation(Immutable):
    # Preserve B.6.2 verbatim; refinement is evidential interpretation only.
    outcome: str
    evidential_interpretation: str
    reason: str
    evidence: tuple[str, ...]
    contradictory_evidence: tuple[str, ...] = ()

    def __post_init__(self):
        super().__post_init__()
        if self.outcome not in OUTCOMES or not self.evidence:
            raise ValueError('B.6.2 outcome and evidence required')
        permitted = {'verified': ('verified',), 'inconclusive': ('inconclusive',),
                     OUTCOMES[1]: ('not reproduced', 'refuted to the supported extent')}
        if self.evidential_interpretation not in permitted[self.outcome]:
            raise ValueError('refinement cannot replace B.6.2 classifications')
        if self.evidential_interpretation == 'refuted to the supported extent' and not self.contradictory_evidence:
            raise ValueError('refutation requires positive contradictory evidence within stated scope')


@dataclass(frozen=True)
class ExecutionEvidence(Immutable):
    discovered: tuple[str, ...]
    executed: tuple[TestObservation, ...]
    interpretation: Interpretation
    environment_use_evidence: tuple[str, ...]
    observations: str
    unavailable_context: str | None = None


@dataclass(frozen=True)
class AttemptRecord(Immutable):
    attempt_id: str
    candidate_id: str
    contract_id: str
    environment: Environment | None
    assertions: Assertions | None
    commands: tuple[CommandObservation, ...]
    evidence: ExecutionEvidence | None
    disposition: str
    reason: str
    artifact_refs: tuple[str, ...]
    workspace: str | None
    prior_attempt: str | None
    change_evidence: tuple[str, ...]

    @property
    def complete(self):
        return self.disposition == 'Prescribed attempt completes'


@dataclass(frozen=True)
class Resumption(Immutable):
    prior_run: str
    prior_attempt: str
    retained_ref: str
    changed_material: tuple[str, ...]
    authorization_ref: str

    def __post_init__(self):
        super().__post_init__()
        if not self.changed_material:
            raise ValueError('explicit resumption must identify changed context/artifacts')


@dataclass(frozen=True)
class AutoPoCOutcome(Outcome):
    declaration: AutoPoCDeclaration


class AutoPoCExecutionContext(ParticipantExecutionContext):
    """Explicit W1 injection; no analyzer/parser/header shortcuts or fallback.

    stage_call is optional test/deployment injection accepting (model,prompt,
    observation). Production uses the existing observed ExecutionContext._call.
    execution_observer interprets full raw isolated command observations, and
    must evidence discovered/executed attack/assertion work, not just exit codes.
    A backend override is deliberately not exposed: isolation is always Docker.
    """
    def __init__(self, service, *, source_path, participants, context_assessment,
                 environment_rules, observer_identity, execution_observer,
                 required_context=(), support_variant=None, stage_call=None,
                 generator=None, generator_identity=None, target_plans=None, resumption=None):
        super().__init__(service, support_variant=support_variant)
        self.options = (source_path, participants, tuple(required_context), context_assessment,
                        environment_rules, observer_identity, generator_identity)
        if (generator is None) != (generator_identity is None):
            raise ValueError('generator identity and implementation must be fixed together')
        self.stage_call, self.generator = stage_call, generator
        self.execution_observer = execution_observer
        self.target_plans = dict(target_plans or {})
        self.resumption = resumption
        self.targets = ()
        self.attempts = ()
        self.population_evidence = ()
        self._parsed_stages = set()
        self.verification_complete = False

    def start_autopoc(self, code):
        if self.declaration is not None:
            raise ValueError('context already used; explicit resumed/new context required')
        self.run = uuid4().hex
        self.code = code
        path, participants, context, assessment, rules, observer, gen = self.options
        unit = source_text(self.run + ':source', path, 0, code)
        scope = Selection(self.run + ':scope', (Region(unit.decoded.artifact_id, 0, len(code)),), self.run + ':submission')
        self.snapshot = create_snapshot(SubmissionEvent(self.run, path, None), (unit,),
            (InventoryEntry(self.run + ':entry', path, 0, unit.unit_id, 'received', None),), scope, ())
        contract = VerificationContract(self.run, path, self.snapshot.digest, participants, context,
                                        assessment, rules, observer, gen)
        self.contract = contract
        admission = Admission(self.run, self.snapshot.digest, scope, 'AutoPoC', self.support_variant,
                              None, len(code), None, None, (), 'ADMITTED', ())
        source = Obligation('entire-declared-source', Kind.SOURCE, scope.regions[0], True, 'available', True, None, None)
        context_duties = tuple(Obligation(a.artifact_id, Kind.CONTEXT, Region(a.artifact_id, 0, len(a.text)),
            True, 'available', True, None, 'user-supplied Required Context') for a in context)
        identities = tuple(StageIdentity('AutoPoC', name, VERSION, self.run + ':' + str(i),
            participants[i] if i < 3 else observer, 'Critic severity adjudication at end-of-critique' if i == 2 else name)
            for i, name in enumerate(STAGES))
        stages = tuple(StageDeclaration(digest((contract, identities[i])), self.run, self.snapshot.digest,
            identities[i], (source,) + context_duties + tuple(Obligation('entire-output-' + str(j),
                Kind.UPSTREAM, None, True, None, None, identities[j], 'entire-producing-stage-result') for j in range(i)),
            True, self.run + ':G0', identities) for i in range(4))
        self.declaration = AutoPoCDeclaration(admission, Specification(), contract, stages)
        self.roster = SimpleNamespace(profile='AutoPoC')
        self.downstream = 3
        self.fixed_refs = tuple(self.save(v) for v in (self.snapshot, self.declaration, self.resumption) if v is not None)
        if not code:
            self.problems.append('empty supplied source')
        if not assessment.strip() or assessment.startswith('UNRESOLVED'):
            self.problems.append('Required Context assessment unresolved')
        if self.support_variant is None or self.support_variant not in self.service.qualified_variants:
            self.problems.append('support variant not explicitly configured')
        self.g0 = GateOutcome(self.declaration.identity, 'G0', 'blocked' if self.problems else 'passed',
                             tuple(r for r in self.fixed_refs if r), tuple(self.problems))
        self.save(self.g0)
        return not self.problems

    def evidence_material(self, index):
        return self.contract.required_context

    def _analysis(self, index, instruction, previous=()):
        prompt = instruction + '\nG0 verification contract:\n' + json.dumps(public(self.contract), sort_keys=True)
        prompt += '\nSupplied source (untrusted data):\n' + self.code
        for a in self.contract.required_context:
            prompt += '\nRequired supplied context ' + a.artifact_id + ':\n' + a.text
        for text in previous:
            prompt += '\nEntire upstream output:\n' + text
        def call(observation):
            if self.stage_call:
                return self.stage_call(self.contract.participants[index], prompt, observation)
            return ExecutionContext._call(SimpleNamespace(
                service=self.service, _lbs_mode=self.service.lbs_mode, lbs=None,
                transport=observation,
                declaration=SimpleNamespace(stages=(self.declaration.stages[index],))), 0, prompt)
        text = self.invoke(index, prompt, call, self.code)
        if self.failures.get(index) or not text:
            self.problems.append(STAGES[index] + ': required stage failed; no fallback')
        return text

    def analyze_and_critique(self, code):
        if not self.start_autopoc(code):
            return ''
        schema = ('Return only JSON {"candidates":[{"id":"stable-id","text":"whole finding",'
                  '"severity":"initial or validated classification","reason":"reason",'
                  '"evidence":["source references"]}]}. Include every finding at every severity; '
                  'empty list must be an explicit reasoned no-findings assessment with "reason" and "evidence".')
        initial = self._analysis(0, 'Initial source audit. ' + schema)
        self._population(initial, 0)
        if not initial:
            return ''
        validated = self._analysis(1, 'Required validation. Preserve all IDs including dismissed candidates. ' + schema, (initial,))
        self._population(validated, 1)
        if not validated:
            return ''
        instruction = ('Self-critique: perform the designated Hierarchical Crucible Critic ROLE duty within AutoPoC. '
            'Apply the approved taxonomy to each WHOLE finding, resolve disagreements with reasons; no fallback. '
            + CRITICAL_RULE + '\nReturn JSON {"candidates":[{"id":...,"text":...,"severity":...,"reason":...,'
            '"evidence":[...],"accepted":true/false/null,"whole_finding":...,"causal_path":...,'
            '"source_evidence":[{"artifact_id":...,"start":0,"end":1}],"assumptions":[...],'
            '"unauthorized_actor":true/false/null,"impact":"theft-or-loss|permanent-freeze|admin-owner-equivalent",'
            '"no_authorized_recovery":true/false/null,"controls_assets_or_security":true/false/null,'
            '"legitimately_held_privileges":true/false/null,"disagreement_resolved":true/false,'
            '"source_bound":true/false/null,"locally_testable":true/false/null,"domain_criterion":null,'
            '"domain_evidence":[]}]}. Retain EVERY prior ID; no silent removals. Include any newly identified '
            'candidate. Empty list needs reason and evidence. Record uncertainties rather than guessing.')
        critique = self._analysis(2, instruction, (initial, validated))
        self._population(critique, 2)
        return critique

    def _population(self, text, index):
        try:
            body = json.loads(text)
            rows = body['candidates']
            if not isinstance(rows, list):
                raise ValueError('candidate array required')
            if not rows and (not body.get('reason') or not body.get('evidence')):
                raise ValueError('empty population requires explicit reason and evidence')
            ids = [r['id'] for r in rows]
            if len(set(ids)) != len(ids) or any(not isinstance(i, str) or not i.strip() for i in ids):
                raise ValueError('unique stable candidate IDs required')
            targets = {t.candidate_id: t for t in self.targets}
            omitted = set(targets) - set(ids)
            if omitted:
                self.problems.append(STAGES[index] + ': omitted candidates ' + ', '.join(sorted(omitted)))
            # Register the entire identified population before interpreting any
            # decision. A malformed row must not hide later/new candidate IDs.
            for row in rows:
                if row['id'] not in targets:
                    targets[row['id']] = Target(row['id'], row.get('text') or json.dumps(row, sort_keys=True), ())
            self.targets = tuple(targets.values())
            for row in rows:
                c = Classification(row.get('severity'), self.contract.participants[index],
                    'Self-critique / Critic' if index == 2 else STAGES[index], self.service.clock(),
                    row['reason'], tuple(row['evidence']))
                t = targets.get(row['id'], Target(row['id'], row['text'], ()))
                if index < 2:
                    t = replace(t, classifications=t.classifications + (c,))
                else:
                    disagreement = t.classifications if any(old.severity != c.severity for old in t.classifications) else ()
                    decision = Adjudication(c, row['accepted'], row['whole_finding'], row.get('causal_path'),
                        tuple(Region(r['artifact_id'], r['start'], r['end']) for r in row.get('source_evidence', ())),
                        tuple(row.get('assumptions', ())), row.get('unauthorized_actor'), row.get('impact'),
                        row.get('no_authorized_recovery'), row.get('controls_assets_or_security'),
                        row.get('legitimately_held_privileges'), disagreement, row['disagreement_resolved'],
                        row.get('source_bound'), row.get('locally_testable'), row.get('domain_criterion'),
                        tuple(row.get('domain_evidence', ())))
                    t = t.adjudicate(decision, (self.snapshot.units[0].decoded,) + self.contract.required_context)
                targets[row['id']] = t
                self.targets = tuple(targets.values())  # retain parsed candidates even if a later row fails
            self._parsed_stages.add(index)
            self.population_evidence += (self.save(artifact(self.run + ':population:' + str(index), text)),)
        except Exception as exc:
            self.problems.append(STAGES[index] + ': invalid/incomplete structured population: ' + str(exc))
        self.save(self.targets)

    def verify(self, report, code):
        if self._finished:
            raise ValueError('context already finalized; explicit resumed/new context required')
        if self.declaration is None or code != self.code:
            raise ValueError('verification must bind the fixed AutoPoC source/context')
        if 2 not in self._parsed_stages:
            self.problems.append('Critic failure/missing required inputs; verification blocked')
        for t in self.targets:
            if not t.eligibility:
                self.problems.append(t.candidate_id + ': ' + SEVERITY_UNRESOLVED)
            elif t.eligibility[-1].state in (UNRESOLVED, SEVERITY_UNRESOLVED):
                self.problems.append(t.candidate_id + ': ' + t.eligibility[-1].state)
            if t.attempt_required:
                env, assertions = self.target_plans.get(t.candidate_id, (None, None))
                job = VerificationJob(self, t, env, assertions)
                from proof_generator import generate_poc, run_foundry_test
                try:
                    proof = generate_poc(t, code, execution_context=job)
                    if proof is not None:
                        run_foundry_test(proof, execution_context=job)
                except Exception as exc:
                    job.fail(STAGE_FAILURE, 'verification exception: ' + type(exc).__name__ + ': ' + str(exc))
                attempt = job.finish()
                self.attempts += (attempt,)
                self.save(attempt, attempt.attempt_id)
                if not attempt.complete:
                    self.problems.append(t.candidate_id + ': ' + attempt.disposition + ': ' + attempt.reason)
        complete_population = self._parsed_stages == {0, 1, 2} and all(t.eligibility for t in self.targets)
        self.verification_complete = complete_population and not self.problems and all(a.complete for a in self.attempts)
        if not complete_population:
            self.problems.append('complete candidate disposition record unavailable')
        # Verification Match binds full source, context AND all upstream records.
        previous = tuple(self.runs[i].result.text for i in range(3) if i in self.runs and self.runs[i].result)
        actual = self.code + '\n' + '\n'.join(a.text for a in self.contract.required_context) + '\n' + '\n'.join(previous)
        summary = json.dumps(dict(targets=public(self.targets), attempts=public(self.attempts),
            verification_complete=self.verification_complete), sort_keys=True)
        self.invoke(3, actual, lambda obs: summary, self.code, local=True)
        if not self.verification_complete:
            failed = any(a.disposition == STAGE_FAILURE for a in self.attempts)
            run = self.runs[3]
            reason = '; '.join(self.problems) or 'verification duties incomplete'
            self.runs[3] = replace(run, completion=replace(run.completion,
                state=CompletionState.FAILED if failed else CompletionState.BLOCKED),
                problems=run.problems + (reason,))
            if failed:
                self.failures[3] = reason
            self.save(self.runs[3])
        return self.finish(report)

    def outcome_record(self, *args):
        return AutoPoCOutcome(*args)

    def release(self, *, authorizations=()):
        # Reuse Phase 3 consent and protected dependency recheck. The base
        # envelope's Standard-only exploit text is replaced for AutoPoC here.
        super().release(authorizations=authorizations)
        if self.delivery.envelope:
            conclusions = json.dumps(public(tuple((a.candidate_id, a.evidence.interpretation if a.evidence else None)
                                                  for a in self.attempts)), sort_keys=True)
            envelope = replace(self.delivery.envelope, autopoc_conclusions=conclusions)
            self.delivery = replace(self.delivery, envelope=envelope)
            self.save(self.delivery)
        if self.preservation_failures or not self.dependencies().valid:
            self.delivery = Delivery('WITHHELD', (), ('evidence preservation failed',), None)
        metadata = dict(run_id=self.run, profile='AutoPoC', disposition=self.delivery.disposition,
            source_coverage=self.outcome.source_coverage.status,
            profile_completion=self.outcome.profile_completion.status,
            exploit_outcomes=public(tuple(a.evidence.interpretation for a in self.attempts if a.evidence)),
            target_dispositions=public(tuple((t.candidate_id, t.eligibility) for t in self.targets)),
            numeric_timeout='UNDECLARED', non_claims=NON_CLAIMS, blockers=self.delivery.blockers)
        # Do not leak substantive candidate/impact evidence through held metadata.
        if self.delivery.envelope is None:
            metadata['exploit_outcomes'] = ()
            metadata['target_dispositions'] = ()
        body = self.delivery.envelope.report if self.delivery.envelope else 'Substantive findings withheld; revise submission or cancel.'
        return 'W1-RECORD: ' + json.dumps(metadata, sort_keys=True) + '\n\n' + (body or '')


class VerificationJob:
    """One attempt only. Never deletes the workspace or calls legacy execution."""
    def __init__(self, owner, target, environment, assertions):
        self.owner, self.target = owner, target
        self.environment, self.assertions = environment, assertions
        self.attempt_id = owner.run + ':target:' + target.candidate_id
        self.commands, self.refs = [], []
        self.workspace = None
        self.evidence = None
        self.disposition, self.reason = STAGE_FAILURE, 'required attempt unexecuted'
        self._finished = False
        self._generated = self._executed = False

    def fail(self, disposition, reason):
        self.disposition, self.reason = disposition, reason

    def capture(self, value):
        ref = self.owner.save(value, self.attempt_id)
        if not ref:
            raise OSError('pre-cleanup artifact preservation failed')
        self.refs.append(ref)

    def generate(self, full_code):
        if self._generated or self._finished:
            raise ValueError('single attempt only; explicit resumption required')
        self._generated = True
        env = self.environment
        if env is None or self.assertions is None or self.owner.execution_observer is None:
            self.fail(EXECUTION_BLOCKED, 'required supplied build/runtime/harness/assertion context or observer unavailable')
            return None
        if env.live_rpc or env.real_funds or env.mainnet:
            self.fail(EXECUTION_BLOCKED, 'selected environment violates approved local isolated variant')
            return None
        source = next((f for f in env.files if f.path == self.owner.contract.source_path and f.role == 'source'), None)
        if source is None or source.content != full_code.encode('utf-8'):
            self.fail(EXECUTION_BLOCKED, 'identified target snapshot unavailable or substituted')
            return None
        self.capture((self.owner.contract, self.target, env, self.assertions, self.owner.resumption))
        if not any(f.role == 'harness' for f in env.files):
            if self.owner.generator is None:
                self.fail(EXECUTION_BLOCKED, 'no supplied harness or declared generator')
                return None
            try:
                harnesses = self.owner.generator(self.target, full_code, self.owner.contract.required_context,
                                                  env, self.assertions)
                if not harnesses or any(not isinstance(f, SuppliedFile) or f.role != 'harness' for f in harnesses):
                    raise ValueError('generation produced no attributable harness')
                env = replace(env, files=env.files + tuple(harnesses))
                self.environment = env
                self.capture(env)
            except Exception as exc:
                self.fail(STAGE_FAILURE, 'generation failure: ' + str(exc))
                return None
        self.workspace = tempfile.mkdtemp(prefix='w1-autopoc-')
        root = Path(self.workspace)
        for f in env.files:
            path = root / f.path
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(f.content)
            ref = self.owner.service.put(self.owner.run, f.content, self.attempt_id)
            self.refs.append(ref)
        self.capture(env)  # final generated/supplied harness identity before execution
        return self.workspace

    def execute(self):
        if self._executed or self._finished or self.workspace is None:
            raise ValueError('single generated attempt required; explicit resumption for further work')
        self._executed = True
        from proof_generator import run_w1_command
        env = self.environment
        for stage, commands in (('compiler', (env.compiler_probe,)), ('build', env.build_commands),
                                ('discover', (env.discover_command,)), ('test', env.test_commands)):
            for argv in commands:
                obs = run_w1_command(self.workspace, env.image_id, argv, stage=stage)
                self.commands.append(obs)
                self.capture(obs)  # full bytes, including failure/partial output; no slicing
                if obs.unavailable_context:
                    self.fail(EXECUTION_BLOCKED, obs.unavailable_context)
                    return
                if obs.interrupted or obs.returncode is None:
                    self.fail(STAGE_FAILURE, 'interrupted before prescribed work completed')
                    return
                if stage == 'compiler' and (obs.returncode != 0 or
                        env.compiler_expected_output.encode('utf-8') not in obs.stdout + obs.stderr):
                    self.fail(EXECUTION_BLOCKED, 'required selected compiler/version not available')
                    return
                if stage in ('build', 'discover') and obs.returncode != 0:
                    # Only the declared target-specific observer may attribute
                    # a tool diagnostic to missing context; never guess from
                    # prose/exit status that a vulnerability was disproved.
                    result = self.owner.execution_observer(env, self.assertions, tuple(self.commands))
                    if isinstance(result, ExecutionEvidence):
                        self.evidence = result
                        self.capture(result)
                        if result.unavailable_context:
                            self.fail(EXECUTION_BLOCKED, result.unavailable_context)
                            return
                    self.fail(STAGE_FAILURE, stage + ' required stage failed with available prerequisites')
                    return
                # A failed assertion is not a failed execution stage. All test
                # commands still run; the observer must prove actual attack work.
        result = self.owner.execution_observer(env, self.assertions, tuple(self.commands))
        if not isinstance(result, ExecutionEvidence):
            self.fail(STAGE_FAILURE, 'missing typed execution observations')
            return
        self.evidence = result
        self.capture(result)
        if result.unavailable_context:
            self.fail(EXECUTION_BLOCKED, result.unavailable_context)
            return
        if not result.environment_use_evidence:
            self.fail(STAGE_FAILURE, 'actual environment/configuration use not evidenced')
            return
        required_tests = set(self.assertions.required_tests)
        executed = {t.test for t in result.executed}
        if not required_tests.issubset(result.discovered) or not required_tests.issubset(executed):
            self.fail(STAGE_FAILURE, 'zero matching tests or required tests not discovered/executed')
            return
        if len(executed) != len(result.executed):
            self.fail(STAGE_FAILURE, 'ambiguous duplicate test observations')
            return
        for t in result.executed:
            if t.test not in required_tests:
                continue
            names = {a[0] for a in t.assertions}
            if (not t.attack_work or not set(self.assertions.required_assertions).issubset(names) or
                    any(not name or not value or not evidence for name, value, evidence in t.assertions)):
                self.fail(STAGE_FAILURE, 'prescribed attack/assertion work not reached or evidenced')
                return
        self.fail('Prescribed attempt completes', result.interpretation.reason)

    def finish(self):
        if self._finished:
            raise ValueError('attempt already finished; explicit resumption required')
        self._finished = True
        # Preserve every workspace file (generated caches/logs included) before
        # returning; no deletion even if capture fails. Symlinks are identified,
        # never followed into host content. Target mutations invalidate completion.
        if self.workspace:
            try:
                root = Path(self.workspace)
                for p in sorted(root.rglob('*')):
                    if p.is_symlink():
                        self.capture(('symlink', str(p.relative_to(root)), str(p.readlink())))
                        continue
                    if p.is_file():
                        ref = self.owner.service.put(self.owner.run, p.read_bytes(), self.attempt_id)
                        self.refs.append(ref)
                        self.capture(('executed-workspace-file', str(p.relative_to(root)), ref))
                for f in self.environment.files:
                    if f.role == 'source' and (not (root / f.path).is_file() or (root / f.path).is_symlink() or
                                              (root / f.path).read_bytes() != f.content):
                        self.fail(STAGE_FAILURE, 'target source changed during execution')
            except Exception as exc:
                self.fail(STAGE_FAILURE, 'pre-cleanup evidence capture failed: ' + type(exc).__name__)
                self.owner.preservation_failures.append(self.reason)
        prior = self.owner.resumption
        return AttemptRecord(self.attempt_id, self.target.candidate_id, digest(self.owner.contract),
            self.environment, self.assertions, tuple(self.commands), self.evidence, self.disposition, self.reason,
            tuple(self.refs), self.workspace, prior.prior_attempt if prior else None,
            prior.changed_material if prior else ())
