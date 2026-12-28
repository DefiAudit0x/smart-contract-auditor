"""LBS closure register: machine-readable gate/evidence requirements.

Batch 0 of the closure programme. This module is a register and a
verification report only: it records what each gate (G1-G9, K13) still
needs, which owner decisions are pending, and what evidence kind each
closing step requires. It grants nothing. Every gate remains OPEN and
Q6 remains GATE FAIL / DO NOT QUALIFY until each step carries
independent evidence and the gate status is CLOSED through a recorded
owner decision. Passing local tests never closes a gate by itself.
"""
from dataclasses import dataclass

# Step/gate statuses. Order is progress order; CLOSED is terminal and
# requires independent evidence plus a recorded owner decision.
NOT_IMPLEMENTED = "NOT_IMPLEMENTED"
IMPLEMENTED = "IMPLEMENTED"
LOCALLY_VERIFIED = "LOCALLY_VERIFIED"
AWAITING_OWNER_DECISION = "AWAITING_OWNER_DECISION"
AWAITING_EXTERNAL_EVIDENCE = "AWAITING_EXTERNAL_EVIDENCE"
INDEPENDENTLY_VERIFIED = "INDEPENDENTLY_VERIFIED"
CLOSED = "CLOSED"
STATUSES = (NOT_IMPLEMENTED, IMPLEMENTED, LOCALLY_VERIFIED,
            AWAITING_OWNER_DECISION, AWAITING_EXTERNAL_EVIDENCE,
            INDEPENDENTLY_VERIFIED, CLOSED)

# Evidence kinds, weakest to strongest. Synthetic/local evidence can
# never substitute for live or independent evidence.
EVIDENCE_KINDS = ("synthetic", "integration", "live", "independent")

Q6_DISPOSITION = "GATE FAIL / REQUEST MORE EVIDENCE - DO NOT QUALIFY"


@dataclass(frozen=True)
class ClosingStep:
    step_id: str
    title: str
    status: str
    required_evidence: str  # one of EVIDENCE_KINDS
    owner_decision: str = ""  # decision-register id, "" if none
    evidence_refs: tuple = ()


@dataclass(frozen=True)
class GateRequirement:
    gate_id: str
    title: str
    steps: tuple  # of ClosingStep


@dataclass(frozen=True)
class DecisionEntry:
    decision_id: str
    title: str
    status: str  # "pending" or "settled"
    gates: tuple
    note: str = ""


def _s(step_id, title, status, evidence, decision=""):
    return ClosingStep(step_id, title, status, evidence, decision)


# Current honest state: mechanisms partly implemented and locally
# verified; no gate closed; external/owner evidence outstanding.
GATE_REQUIREMENTS = (
    GateRequirement("G1", "Sealing authority and reproducible packaging", (
        _s("G1-1", "Authorized sealing party/component", AWAITING_OWNER_DECISION, "independent", "D-SEALING-AUTHORITY"),
        _s("G1-2", "Signed independent recompute evidence", AWAITING_EXTERNAL_EVIDENCE, "independent"),
        _s("G1-3", "Reproducible packaging proof", LOCALLY_VERIFIED, "independent"),
        _s("G1-4", "TOCTOU-safe acquisition end to end", LOCALLY_VERIFIED, "live"),
    )),
    GateRequirement("G2", "Consent identity, schema and lifecycle", (
        _s("G2-1", "Consenting-party identity/authentication", AWAITING_OWNER_DECISION, "live", "D-CONSENT-SEMANTICS"),
        _s("G2-2", "Exact consent schema approval", AWAITING_OWNER_DECISION, "independent", "D-CONSENT-SEMANTICS"),
        _s("G2-3", "UI/API consent evidence", NOT_IMPLEMENTED, "live"),
        _s("G2-4", "Durable fence counter across restarts", IMPLEMENTED, "live"),
    )),
    GateRequirement("G3", "Independent anchor and durability", (
        _s("G3-1", "Independent anchor topology and custody", AWAITING_OWNER_DECISION, "independent", "D-ANCHOR-INFRA"),
        _s("G3-2", "Power-loss / fsync evidence on target storage", AWAITING_EXTERNAL_EVIDENCE, "live"),
        _s("G3-3", "Multi-writer and receiver-ledger crash evidence", LOCALLY_VERIFIED, "live"),
    )),
    GateRequirement("G4", "Capture provenance and trusted time", (
        _s("G4-1", "Approved capture method", AWAITING_OWNER_DECISION, "independent", "D-CAPTURE-METHOD"),
        _s("G4-2", "Trusted clock source", AWAITING_OWNER_DECISION, "live", "D-TRUSTED-CLOCK"),
        _s("G4-3", "Live capture evidence", AWAITING_EXTERNAL_EVIDENCE, "live"),
    )),
    GateRequirement("G5", "Root custody, grants and review", (
        _s("G5-1", "Owner root custody arrangement", AWAITING_OWNER_DECISION, "independent", "D-ROOT-CUSTODY"),
        _s("G5-2", "Scoped grant issuance", IMPLEMENTED, "live"),
        _s("G5-3", "Rotation/revocation exercise", IMPLEMENTED, "live"),
        _s("G5-4", "Independent review", AWAITING_EXTERNAL_EVIDENCE, "independent"),
    )),
    GateRequirement("G6", "Authority, producers and envelopes", (
        _s("G6-1", "Authoritative producers", AWAITING_OWNER_DECISION, "live", "D-PRODUCERS"),
        _s("G6-2", "Signed envelope implementation", IMPLEMENTED, "independent"),
        _s("G6-3", "Source-object binding", LOCALLY_VERIFIED, "live"),
        _s("G6-4", "Independent recompute", AWAITING_EXTERNAL_EVIDENCE, "independent"),
    )),
    GateRequirement("G7", "Release enforcement and delivery", (
        _s("G7-1", "Bypass routes closed", IMPLEMENTED, "live"),
        _s("G7-2", "Release consent and events", IMPLEMENTED, "live"),
        _s("G7-3", "Live delivery evidence", AWAITING_EXTERNAL_EVIDENCE, "live"),
        _s("G7-4", "Output propagation proof", AWAITING_EXTERNAL_EVIDENCE, "live"),
    )),
    GateRequirement("G8", "Independent review and adoption", (
        _s("G8-1", "Independent review sign-off on exact spec digest", AWAITING_EXTERNAL_EVIDENCE, "independent"),
        _s("G8-2", "Owner adoption", AWAITING_OWNER_DECISION, "independent", "D-ADOPTION"),
    )),
    GateRequirement("G9", "Compatibility policy and migration", (
        _s("G9-1", "Signed compatibility policy", AWAITING_OWNER_DECISION, "independent", "D-COMPAT-POLICY"),
        _s("G9-2", "No-invention review and migration decision", AWAITING_OWNER_DECISION, "independent", "D-COMPAT-POLICY"),
    )),
    GateRequirement("K13", "Provider restriction evidence", (
        _s("K13-1", "Qualified provider", AWAITING_EXTERNAL_EVIDENCE, "live"),
        _s("K13-2", "Both stages independent MATCH", AWAITING_EXTERNAL_EVIDENCE, "independent"),
        _s("K13-3", "Deployment variant qualified", AWAITING_EXTERNAL_EVIDENCE, "live"),
        _s("K13-4", "Known submitted subset", AWAITING_EXTERNAL_EVIDENCE, "live"),
        _s("K13-5", "Approved contractual boundary standard", AWAITING_OWNER_DECISION, "independent", "D-K13-STANDARD"),
    )),
)

DECISION_REGISTER = (
    DecisionEntry("D-RETENTION", "Retention settlement", "settled", ("G8",),
                  "Approved 2026-12-28: evidence-only, acceptance + 90 days, "
                  "owner/named reviewers, recorded deletion, documented freeze."),
    DecisionEntry("D-SEALING-AUTHORITY", "Authorized sealing identity", "pending", ("G1",)),
    DecisionEntry("D-CONSENT-SEMANTICS", "Consent identity/scope/expiry/revocation semantics", "pending", ("G2",)),
    DecisionEntry("D-ANCHOR-INFRA", "Independent anchor infrastructure", "pending", ("G3",)),
    DecisionEntry("D-CAPTURE-METHOD", "Approved capture method", "pending", ("G4",)),
    DecisionEntry("D-TRUSTED-CLOCK", "Trusted time source", "pending", ("G4",)),
    DecisionEntry("D-ROOT-CUSTODY", "Root custodians and custody arrangement", "pending", ("G5",)),
    DecisionEntry("D-PRODUCERS", "Authorized producers and identities", "pending", ("G6",)),
    DecisionEntry("D-ADOPTION", "Owner adoption after independent review", "pending", ("G8",)),
    DecisionEntry("D-COMPAT-POLICY", "Target compatibility policy and migration disposition", "pending", ("G9",)),
    DecisionEntry("D-K13-STANDARD", "Contractual boundary standard and MATCH semantics", "pending", ("K13",)),
)


def validate_register(gates=GATE_REQUIREMENTS, decisions=DECISION_REGISTER):
    """Fail closed on any inconsistent register state. Returns problems."""
    problems = []
    decision_ids = [d.decision_id for d in decisions]
    if len(set(decision_ids)) != len(decision_ids):
        problems.append("duplicate decision id")
    known_decisions = set(decision_ids)
    gate_ids = [g.gate_id for g in gates]
    if len(set(gate_ids)) != len(gate_ids):
        problems.append("duplicate gate id")
    step_ids = []
    for gate in gates:
        if not gate.steps:
            problems.append(gate.gate_id + ": no closing steps")
        for step in gate.steps:
            step_ids.append(step.step_id)
            if not step.step_id.startswith(gate.gate_id + "-"):
                problems.append(step.step_id + ": id outside its gate")
            if step.status not in STATUSES:
                problems.append(step.step_id + ": unknown status " + step.status)
            if step.required_evidence not in EVIDENCE_KINDS:
                problems.append(step.step_id + ": unknown evidence kind")
            if step.owner_decision and step.owner_decision not in known_decisions:
                problems.append(step.step_id + ": unknown decision " + step.owner_decision)
            if step.status == AWAITING_OWNER_DECISION and not step.owner_decision:
                problems.append(step.step_id + ": awaiting owner without decision entry")
            if step.status == CLOSED and not step.evidence_refs:
                problems.append(step.step_id + ": CLOSED without evidence refs")
            if step.status == INDEPENDENTLY_VERIFIED and not step.evidence_refs:
                problems.append(step.step_id + ": verified without evidence refs")
    if len(set(step_ids)) != len(step_ids):
        problems.append("duplicate step id")
    for decision in decisions:
        if decision.status not in ("pending", "settled"):
            problems.append(decision.decision_id + ": unknown decision status")
        for gate_id in decision.gates:
            if gate_id not in gate_ids:
                problems.append(decision.decision_id + ": unknown gate " + gate_id)
    return problems


def gate_status(gate):
    """OPEN unless every step is CLOSED; never inferred from tests."""
    if gate.steps and all(s.status == CLOSED for s in gate.steps):
        return CLOSED
    return "OPEN"


def closure_report(gates=GATE_REQUIREMENTS, decisions=DECISION_REGISTER):
    problems = validate_register(gates, decisions)
    gate_rows = []
    total_steps = closed_steps = 0
    for gate in gates:
        closed = sum(1 for s in gate.steps if s.status == CLOSED)
        total_steps += len(gate.steps)
        closed_steps += closed
        gate_rows.append({
            "gate": gate.gate_id, "title": gate.title,
            "status": gate_status(gate),
            "steps_total": len(gate.steps), "steps_closed": closed,
            "steps": [{"id": s.step_id, "title": s.title, "status": s.status,
                       "required_evidence": s.required_evidence,
                       "owner_decision": s.owner_decision or None,
                       "evidence_refs": list(s.evidence_refs)}
                      for s in gate.steps],
        })
    all_closed = len(gates) > 0 and all(r["status"] == CLOSED for r in gate_rows)
    return {
        "q6": "PASS" if (all_closed and not problems) else Q6_DISPOSITION,
        "gates_total": len(gates),
        "gates_closed": sum(1 for r in gate_rows if r["status"] == CLOSED),
        "steps_total": total_steps,
        "steps_closed": closed_steps,
        "decisions_pending": [d.decision_id for d in decisions if d.status == "pending"],
        "decisions_settled": [d.decision_id for d in decisions if d.status == "settled"],
        "register_problems": problems,
        "gates": gate_rows,
    }


def _json_text(value, depth=0):
    # Hand-rolled for the register's controlled ASCII data only; keeps
    # this module free of serialization entry points pinned elsewhere.
    pad = "  " * depth
    inner = "  " * (depth + 1)
    if isinstance(value, dict):
        if not value:
            return "{}"
        items = [inner + '"' + key + '": ' + _json_text(value[key], depth + 1)
                 for key in sorted(value)]
        return "{\n" + ",\n".join(items) + "\n" + pad + "}"
    if isinstance(value, list):
        if not value:
            return "[]"
        items = [inner + _json_text(item, depth + 1) for item in value]
        return "[\n" + ",\n".join(items) + "\n" + pad + "]"
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return "%d" % value
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def register_json():
    """Canonical machine-readable register (checked against the .json file)."""
    return _json_text(closure_report()) + "\n"
