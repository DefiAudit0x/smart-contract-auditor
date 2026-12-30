"""Closure Batch 7: independent closure campaign planner/checklist.

Planning and evidence-intake mechanisms only; this module produces
no evidence and closes nothing:

- A campaign catalog maps every closing step in the Batch 0
  register (G1-G9, K13; 35 steps) to exactly one named exercise:
  who must run it (owner, operator, or an independent party), what
  evidence kind it must produce, which artifacts the evidence
  package must contain, and which owner decisions must be settled
  before the exercise can even start.
- ``plan_campaign`` builds the checklist from the live register
  state, refusing an inconsistent register (validate_register) or
  catalog outright: a step whose owner decision is still pending is
  BLOCKED_BY_DECISION, a step with no qualifying evidence is
  READY_TO_RUN or EVIDENCE_INSUFFICIENT, and a step with evidence
  of at least the required kind present in a Batch 6 bundle is
  EVIDENCE_SUBMITTED_AWAITING_REVIEW. That last state is the
  strongest this planner ever reports: submitted evidence is not
  reviewed evidence, reviewed evidence is not a closed step, and
  no checklist state here closes a step or a gate. Synthetic or
  integration evidence never satisfies a live or independent
  requirement, and an empty bundle leaves every step a gap.
- ``evaluate_submission`` is the intake gate for one evidence
  package: fail-closed on weaker-than-required kind, missing
  required artifacts, a submitter reviewing their own package, an
  independent-kind package submitted or reviewed by a party who is
  not named independent, a package not bound to the exact
  artifact digest under review, or a still-pending owner decision
  linked to the step itself (even if the exercise catalog omits
  it). Passing intake means only ACCEPTED_FOR_REVIEW.

There is no function here that marks a step verified or closed;
that remains a recorded owner decision over independently
reviewed evidence. All gates remain OPEN and Q6 remains
GATE FAIL / DO NOT QUALIFY.
"""
from dataclasses import dataclass

from .closure import (
    DECISION_REGISTER,
    EVIDENCE_KINDS,
    GATE_REQUIREMENTS,
    validate_register,
)
from .closure_batch6 import EvidenceBundle

# Actor roles. "independent" means a party other than the owner and
# other than the implementer of the mechanism under test.
OWNER = "owner"
OPERATOR = "operator"
INDEPENDENT = "independent"
ACTOR_ROLES = (OWNER, OPERATOR, INDEPENDENT)

BLOCKED_BY_DECISION = "BLOCKED_BY_DECISION"
READY_TO_RUN = "READY_TO_RUN"
EVIDENCE_INSUFFICIENT = "EVIDENCE_INSUFFICIENT"
EVIDENCE_SUBMITTED_AWAITING_REVIEW = "EVIDENCE_SUBMITTED_AWAITING_REVIEW"
CHECKLIST_STATES = (BLOCKED_BY_DECISION, READY_TO_RUN,
                    EVIDENCE_INSUFFICIENT,
                    EVIDENCE_SUBMITTED_AWAITING_REVIEW)

ACCEPTED_FOR_REVIEW = "ACCEPTED_FOR_REVIEW"
REJECTED_AT_INTAKE = "REJECTED_AT_INTAKE"


@dataclass(frozen=True)
class CampaignExercise:
    exercise_id: str
    gate_id: str
    step_ids: tuple
    title: str
    actor_role: str
    required_kind: str  # strongest kind among its steps
    decision_ids: tuple  # owner decisions that must settle first
    required_artifacts: tuple  # names an evidence package must carry


@dataclass(frozen=True)
class ChecklistItem:
    step_id: str
    gate_id: str
    exercise_id: str
    state: str  # one of CHECKLIST_STATES, never a closure state
    required_kind: str
    present_kinds: tuple = ()
    blocking_decisions: tuple = ()


@dataclass(frozen=True)
class CampaignPlan:
    items: tuple  # of ChecklistItem, register order
    counts: tuple  # of (state, count) in CHECKLIST_STATES order
    gates_closed: int  # always 0: a plan closes nothing
    q6: str


@dataclass(frozen=True)
class EvidenceSubmission:
    step_id: str
    kind: str
    submitter: str
    submitter_role: str
    reviewer: str
    reviewer_role: str
    artifact_digest: str  # exact artifact the evidence is about
    artifacts: tuple  # names present in the package
    ref: str


@dataclass(frozen=True)
class IntakeResult:
    status: str  # ACCEPTED_FOR_REVIEW / REJECTED_AT_INTAKE
    reasons: tuple = ()


def _ex(exercise_id, gate_id, steps, title, actor, kind, decisions,
        artifacts):
    return CampaignExercise(exercise_id, gate_id, steps, title,
                            actor, kind, decisions, artifacts)


# One exercise per gate area; together they cover all 35 steps
# exactly once (enforced by validate_campaign). Kinds and decision
# prerequisites mirror the register; nothing here asserts that any
# exercise has been run.
CAMPAIGN_EXERCISES = (
    _ex("EX-G1-REPRO", "G1", ("G1-1", "G1-2", "G1-3", "G1-4"),
        "Independent clean-build reproduction and seal verification",
        INDEPENDENT, "independent", ("D-SEALING-AUTHORITY",),
        ("sealed-manifest", "recompute-transcript",
         "reproduced-package-digest", "acquisition-log")),
    _ex("EX-G2-CONSENT", "G2", ("G2-1", "G2-2", "G2-3", "G2-4"),
        "Real consent lifecycle and restart validation",
        INDEPENDENT, "independent", ("D-CONSENT-SEMANTICS",),
        ("consent-schema", "lifecycle-transcript",
         "restart-fence-log")),
    _ex("EX-G3-ANCHOR", "G3", ("G3-1", "G3-2", "G3-3"),
        "Target-storage power-loss and multi-writer exercise",
        INDEPENDENT, "independent", ("D-ANCHOR-INFRA",),
        ("anchor-topology-record", "power-loss-transcript",
         "multiwriter-transcript")),
    _ex("EX-G4-CAPTURE", "G4", ("G4-1", "G4-2", "G4-3"),
        "Live trusted-clock capture",
        INDEPENDENT, "independent",
        ("D-CAPTURE-METHOD", "D-TRUSTED-CLOCK"),
        ("capture-method-record", "clock-source-record",
         "live-capture-evidence")),
    _ex("EX-G5-CUSTODY", "G5", ("G5-1", "G5-2", "G5-3", "G5-4"),
        "Custody, grant and rotation exercise with review",
        INDEPENDENT, "independent", ("D-ROOT-CUSTODY",),
        ("custody-record", "grant-issuance-log",
         "rotation-transcript", "review-report")),
    _ex("EX-G6-PRODUCER", "G6", ("G6-1", "G6-2", "G6-3", "G6-4"),
        "Authoritative producer integration and recompute",
        INDEPENDENT, "independent", ("D-PRODUCERS",),
        ("producer-registry", "signed-envelopes",
         "source-binding-record", "recompute-transcript")),
    _ex("EX-G7-DELIVERY", "G7", ("G7-1", "G7-2", "G7-3", "G7-4"),
        "Live release, delivery and output reconciliation",
        OPERATOR, "live", (),
        ("bypass-route-inventory", "release-event-log",
         "delivery-receipts", "output-reconciliation")),
    _ex("EX-G8-REVIEW", "G8", ("G8-1", "G8-2"),
        "Independent review and recorded adoption",
        INDEPENDENT, "independent", ("D-ADOPTION",),
        ("review-signoff", "spec-digest-record",
         "adoption-record")),
    _ex("EX-G9-MIGRATION", "G9", ("G9-1", "G9-2"),
        "Approved policy migration and reconciliation",
        INDEPENDENT, "independent", ("D-COMPAT-POLICY",),
        ("signed-policy", "no-invention-review",
         "migration-reconciliation")),
    _ex("EX-K13-PROVIDER", "K13",
        ("K13-1", "K13-2", "K13-3", "K13-4", "K13-5"),
        "Provider-backed conformance validation",
        INDEPENDENT, "independent", ("D-K13-STANDARD",),
        ("provider-qualification", "stage-match-evidence",
         "variant-record", "subset-record",
         "contractual-standard")),
)


def _strength(kind):
    for index, known in enumerate(EVIDENCE_KINDS):
        if known == kind:
            return index
    return -1


def _is_name(value):
    return type(value) is str and len(value) > 0 and \
        value == value.strip()


def _is_hex_digest(value):
    if type(value) is not str or len(value) != 64:
        return False
    for char in value:
        if char not in "0123456789abcdef":
            return False
    return True


def validate_campaign(exercises=CAMPAIGN_EXERCISES,
                      gates=GATE_REQUIREMENTS,
                      decisions=DECISION_REGISTER):
    """Fail closed on a catalog that drifts from the register.

    Every register step must be covered exactly once, by an
    exercise of its own gate, at a kind at least as strong as the
    step requires; independent-kind exercises need an independent
    actor; prerequisites must be known decisions; every exercise
    must name its required artifacts.
    """
    problems = []
    known_decisions = [d.decision_id for d in decisions]
    steps_by_id = {}
    for gate in gates:
        for step in gate.steps:
            steps_by_id[step.step_id] = (gate.gate_id, step)
    covered = []
    exercise_ids = []
    for exercise in exercises:
        exercise_ids.append(exercise.exercise_id)
        if exercise.actor_role not in ACTOR_ROLES:
            problems.append(exercise.exercise_id + ": unknown actor")
        if exercise.required_kind not in EVIDENCE_KINDS:
            problems.append(exercise.exercise_id + ": unknown kind")
        if exercise.required_kind == "independent" and \
                exercise.actor_role != INDEPENDENT:
            problems.append(exercise.exercise_id +
                            ": independent evidence needs "
                            "independent actor")
        if len(exercise.required_artifacts) == 0:
            problems.append(exercise.exercise_id +
                            ": no required artifacts")
        if len(set(exercise.required_artifacts)) != \
                len(exercise.required_artifacts):
            problems.append(exercise.exercise_id +
                            ": duplicate artifacts")
        for decision_id in exercise.decision_ids:
            if decision_id not in known_decisions:
                problems.append(exercise.exercise_id +
                                ": unknown decision " + decision_id)
        for step_id in exercise.step_ids:
            covered.append(step_id)
            entry = steps_by_id.get(step_id)
            if entry is None:
                problems.append(exercise.exercise_id +
                                ": unknown step " + step_id)
                continue
            gate_id, step = entry
            if gate_id != exercise.gate_id:
                problems.append(step_id + ": exercise gate mismatch")
            if _strength(exercise.required_kind) < \
                    _strength(step.required_evidence):
                problems.append(step_id +
                                ": exercise kind weaker than step")
    if len(set(exercise_ids)) != len(exercise_ids):
        problems.append("duplicate exercise id")
    if len(set(covered)) != len(covered):
        problems.append("step covered more than once")
    for step_id in sorted(steps_by_id):
        if step_id not in covered:
            problems.append(step_id + ": not covered by campaign")
    return problems


def plan_campaign(bundle=None, exercises=CAMPAIGN_EXERCISES,
                  gates=GATE_REQUIREMENTS,
                  decisions=DECISION_REGISTER):
    """Checklist over the register; closes and verifies nothing.

    ``bundle`` is an optional Batch 6 EvidenceBundle of submitted
    evidence. Pending owner decisions block first, whatever the
    bundle holds, so evidence cannot outrun its own authorization.
    An inconsistent register (validate_register) or campaign
    catalog is refused outright rather than planned over, so a
    checklist is never built on a register that fails its own
    consistency rules.
    """
    if bundle is not None and type(bundle) is not EvidenceBundle:
        raise ValueError("EvidenceBundle or None required")
    register_problems = validate_register(gates, decisions)
    if len(register_problems) > 0:
        raise ValueError("closure register invalid: " +
                         "; ".join(register_problems))
    problems = validate_campaign(exercises, gates, decisions)
    if len(problems) > 0:
        raise ValueError("campaign catalog invalid: " +
                         "; ".join(problems))
    pending = [d.decision_id for d in decisions
               if d.status == "pending"]
    exercise_by_step = {}
    for exercise in exercises:
        for step_id in exercise.step_ids:
            exercise_by_step[step_id] = exercise
    present = {}
    if bundle is not None:
        for item in bundle.items:
            present.setdefault(item.step_id, []).append(item.kind)
    items = []
    for gate in gates:
        for step in gate.steps:
            exercise = exercise_by_step[step.step_id]
            blocking = tuple(d for d in exercise.decision_ids
                             if d in pending)
            if step.owner_decision and \
                    step.owner_decision in pending and \
                    step.owner_decision not in blocking:
                blocking = blocking + (step.owner_decision,)
            kinds = tuple(sorted(set(present.get(step.step_id,
                                                  []))))
            if len(blocking) > 0:
                state = BLOCKED_BY_DECISION
            elif any(_strength(kind) >=
                     _strength(step.required_evidence)
                     for kind in kinds):
                state = EVIDENCE_SUBMITTED_AWAITING_REVIEW
            elif len(kinds) > 0:
                state = EVIDENCE_INSUFFICIENT
            else:
                state = READY_TO_RUN
            items.append(ChecklistItem(
                step.step_id, gate.gate_id, exercise.exercise_id,
                state, step.required_evidence, kinds, blocking))
    counts = tuple((state, sum(1 for item in items
                                if item.state == state))
                   for state in CHECKLIST_STATES)
    return CampaignPlan(tuple(items), counts, 0,
                        "GATE FAIL / REQUEST MORE EVIDENCE - "
                        "DO NOT QUALIFY")


def exercise_for_step(step_id, exercises=CAMPAIGN_EXERCISES):
    for exercise in exercises:
        if step_id in exercise.step_ids:
            return exercise
    return None


def evaluate_submission(submission, expected_digest,
                        exercises=CAMPAIGN_EXERCISES,
                        gates=GATE_REQUIREMENTS,
                        decisions=DECISION_REGISTER):
    """Intake gate for one evidence package; fail-closed.

    Passing means ACCEPTED_FOR_REVIEW only. It never verifies the
    evidence content and never closes the step.
    """
    if type(submission) is not EvidenceSubmission:
        raise ValueError("EvidenceSubmission required")
    reasons = []
    step = None
    for gate in gates:
        for candidate in gate.steps:
            if candidate.step_id == submission.step_id:
                step = candidate
    exercise = exercise_for_step(submission.step_id, exercises)
    if step is None or exercise is None:
        reasons.append("unknown step: " + submission.step_id)
        return IntakeResult(REJECTED_AT_INTAKE, tuple(reasons))
    if submission.kind not in EVIDENCE_KINDS:
        reasons.append("unknown evidence kind")
    elif _strength(submission.kind) < \
            _strength(step.required_evidence):
        reasons.append("evidence kind " + submission.kind +
                       " weaker than required " +
                       step.required_evidence)
    pending = [d.decision_id for d in decisions
               if d.status == "pending"]
    # The step's own owner decision blocks intake even when the
    # exercise catalog does not list it as a prerequisite, so a
    # catalog omission cannot let evidence outrun authorization.
    blocking = list(exercise.decision_ids)
    if step.owner_decision and \
            step.owner_decision not in blocking:
        blocking.append(step.owner_decision)
    known = [d.decision_id for d in decisions]
    for decision_id in blocking:
        if decision_id not in known:
            reasons.append("unknown decision: " + decision_id)
        elif decision_id in pending:
            reasons.append("blocking decision pending: " +
                           decision_id)
    if not _is_name(submission.submitter) or \
            not _is_name(submission.reviewer):
        reasons.append("submitter and reviewer required")
    elif submission.submitter == submission.reviewer:
        reasons.append("submitter cannot review own package")
    if submission.submitter_role not in ACTOR_ROLES or \
            submission.reviewer_role not in ACTOR_ROLES:
        reasons.append("unknown actor role")
    if step.required_evidence == "independent" and \
            submission.reviewer_role != INDEPENDENT:
        reasons.append("independent evidence needs "
                       "independent reviewer")
    if exercise.actor_role == INDEPENDENT and \
            submission.submitter_role != INDEPENDENT:
        reasons.append("exercise requires independent submitter")
    if not _is_hex_digest(submission.artifact_digest) or \
            submission.artifact_digest != expected_digest:
        reasons.append("package not bound to exact artifact digest")
    if not _is_name(submission.ref):
        reasons.append("evidence reference required")
    for artifact in exercise.required_artifacts:
        if artifact not in submission.artifacts:
            reasons.append("missing required artifact: " + artifact)
    if len(set(submission.artifacts)) != len(submission.artifacts):
        reasons.append("duplicate artifacts in package")
    status = ACCEPTED_FOR_REVIEW if len(reasons) == 0 \
        else REJECTED_AT_INTAKE
    return IntakeResult(status, tuple(reasons))
