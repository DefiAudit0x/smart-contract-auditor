"""LBS closure register: machine-readable gate/evidence requirements.

Batch 0 of the closure programme. This module is a register and a
verification report only: it records what each gate (G1-G9, K13) still
needs, which owner decisions have been settled, and what evidence
kind each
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
    # Kind of each evidence ref, parallel to evidence_refs, when the
    # register actually knows it. Empty means the refs carry no kind
    # data in the register; a ref may instead declare its kind with
    # a "<kind>:" prefix. Declared kinds are validated for
    # CLOSED/INDEPENDENTLY_VERIFIED steps (see validate_register);
    # undeclared refs are never upgraded by inference.
    evidence_kinds: tuple = ()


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
    chosen_option: str = ""  # e.g. "A" for packet decisions
    decided_on: str = ""  # ISO date the owner settled it
    choice_text: str = ""  # exact chosen option text


def _s(step_id, title, status, evidence, decision=""):
    return ClosingStep(step_id, title, status, evidence, decision)


# Current honest state: mechanisms partly implemented and locally
# verified; no gate closed; external/owner evidence outstanding.
GATE_REQUIREMENTS = (
    GateRequirement("G1", "Sealing authority and reproducible packaging", (
        _s("G1-1", "Authorized sealing party/component", AWAITING_EXTERNAL_EVIDENCE, "independent", "D-SEALING-AUTHORITY"),
        _s("G1-2", "Signed independent recompute evidence", AWAITING_EXTERNAL_EVIDENCE, "independent"),
        _s("G1-3", "Reproducible packaging proof", LOCALLY_VERIFIED, "independent"),
        _s("G1-4", "TOCTOU-safe acquisition end to end", LOCALLY_VERIFIED, "live"),
    )),
    GateRequirement("G2", "Consent identity, schema and lifecycle", (
        _s("G2-1", "Consenting-party identity/authentication", AWAITING_EXTERNAL_EVIDENCE, "live", "D-CONSENT-SEMANTICS"),
        _s("G2-2", "Exact consent schema approval", AWAITING_EXTERNAL_EVIDENCE, "independent", "D-CONSENT-SEMANTICS"),
        _s("G2-3", "UI/API consent evidence", LOCALLY_VERIFIED, "live"),
        _s("G2-4", "Durable fence counter across restarts", IMPLEMENTED, "live"),
    )),
    GateRequirement("G3", "Independent anchor and durability", (
        _s("G3-1", "Independent anchor topology and custody", AWAITING_EXTERNAL_EVIDENCE, "independent", "D-ANCHOR-INFRA"),
        _s("G3-2", "Power-loss / fsync evidence on target storage", AWAITING_EXTERNAL_EVIDENCE, "live"),
        _s("G3-3", "Multi-writer and receiver-ledger crash evidence", LOCALLY_VERIFIED, "live"),
    )),
    GateRequirement("G4", "Capture provenance and trusted time", (
        _s("G4-1", "Approved capture method", AWAITING_EXTERNAL_EVIDENCE, "independent", "D-CAPTURE-METHOD"),
        _s("G4-2", "Trusted clock source", AWAITING_EXTERNAL_EVIDENCE, "live", "D-TRUSTED-CLOCK"),
        _s("G4-3", "Live capture evidence", AWAITING_EXTERNAL_EVIDENCE, "live"),
    )),
    GateRequirement("G5", "Root custody, grants and review", (
        _s("G5-1", "Owner root custody arrangement", AWAITING_EXTERNAL_EVIDENCE, "independent", "D-ROOT-CUSTODY"),
        _s("G5-2", "Scoped grant issuance", IMPLEMENTED, "live"),
        _s("G5-3", "Rotation/revocation exercise", IMPLEMENTED, "live"),
        _s("G5-4", "Independent review", AWAITING_EXTERNAL_EVIDENCE, "independent"),
    )),
    GateRequirement("G6", "Authority, producers and envelopes", (
        _s("G6-1", "Authoritative producers", AWAITING_EXTERNAL_EVIDENCE, "live", "D-PRODUCERS"),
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
        _s("G8-2", "Owner adoption", AWAITING_EXTERNAL_EVIDENCE, "independent", "D-ADOPTION"),
    )),
    GateRequirement("G9", "Compatibility policy and migration", (
        _s("G9-1", "Signed compatibility policy", AWAITING_EXTERNAL_EVIDENCE, "independent", "D-COMPAT-POLICY"),
        _s("G9-2", "No-invention review and migration decision", AWAITING_EXTERNAL_EVIDENCE, "independent", "D-COMPAT-POLICY"),
    )),
    GateRequirement("K13", "Provider restriction evidence", (
        _s("K13-1", "Qualified provider", AWAITING_EXTERNAL_EVIDENCE, "live"),
        _s("K13-2", "Both stages independent MATCH", AWAITING_EXTERNAL_EVIDENCE, "independent"),
        _s("K13-3", "Deployment variant qualified", AWAITING_EXTERNAL_EVIDENCE, "live"),
        _s("K13-4", "Known submitted subset", AWAITING_EXTERNAL_EVIDENCE, "live"),
        _s("K13-5", "Approved contractual boundary standard", AWAITING_EXTERNAL_EVIDENCE, "independent", "D-K13-STANDARD"),
    )),
)

DECISION_REGISTER = (
    DecisionEntry(
        "D-RETENTION", "Retention settlement", "settled", ("G8",),
        "Evidence-only retention; live/independent closure evidence "
        "still required.",
        decided_on="2026-12-28",
        choice_text="Approved 2026-12-28: evidence-only, acceptance + "
                    "90 days, owner/named reviewers, recorded deletion, "
                    "documented freeze."),
    DecisionEntry(
        "D-SEALING-AUTHORITY", "Authorized sealing identity", "settled",
        ("G1",),
        "Approved option A 2026-12-30; signed independent recompute, "
        "independent reproducible packaging and live TOCTOU evidence "
        "still required; no step closed.",
        "A", "2026-12-30",
        "مكوّن ختم مخصص منفصل عن المنتج وعن المؤهِّل، يعمل بصلاحية "
        "`seal` محدودة النطاق وقصيرة العمر يمنحها الجذر، وقابلة "
        "للإلغاء. الختم يربط بصمة الحزمة والصلاحية واللحظة."),
    DecisionEntry(
        "D-CONSENT-SEMANTICS",
        "Consent identity/scope/expiry/revocation semantics", "settled",
        ("G2",),
        "Approved option A 2026-12-30; live identity/authentication, "
        "UI/API and durable-fence evidence still required; no step "
        "closed.",
        "A", "2026-12-30",
        "موافقة من طرف موثق الهوية، مربوطة بنطاق دقيق "
        "(Run/مرحلة/مخرجات بعينها) ولها انتهاء. الأحدث يفوز: الرفض أو "
        "السحب يلغي ما قبله فورًا، وبعد السحب لا تعود الموافقة إلا "
        "بمنح جديد صريح، ولا إحياء بانتهاء أو رجوع ساعة."),
    DecisionEntry(
        "D-ANCHOR-INFRA", "Independent anchor infrastructure", "settled",
        ("G3",),
        "Approved option A 2026-12-30; independent custody plus live "
        "power-loss and multi-writer evidence still required; existing "
        "B2 copy is additional, not the sole anchor; no step closed.",
        "A", "2026-12-30",
        "مرساة append-only عند جهة/حساب مستقل فعلًا عن التخزين "
        "الأساسي، مع كتابة مشروطة برأس متوقع (CAS) حتى لا يتفرع السجل "
        "بصمت، وسلسلة بصمات قابلة للتحقق. نسخة B2 الحالية بقفل Object "
        "Lock تبقى نسخة إضافية، لا المرساة الوحيدة، لأن الحساب نفسه "
        "يعني سلطة مشتركة."),
    DecisionEntry(
        "D-CAPTURE-METHOD", "Approved capture method", "settled",
        ("G4",),
        "Approved option A 2026-12-30; independent method evidence and "
        "live end-to-end capture evidence still required; no step "
        "closed.",
        "A", "2026-12-30",
        "رفع واحد لملف `.sol` واحد، UTF-8 صارم، التقاط عبر مجلد مثبت "
        "(dir_fd) ورفض الروابط الرمزية والملفات غير العادية والأحجام "
        "الزائدة، والبصمة تُحسب لحظة الالتقاط. هذا يطابق نطاق Phase 3 "
        "الحالي."),
    DecisionEntry(
        "D-TRUSTED-CLOCK", "Trusted time source", "settled", ("G4",),
        "Approved option A 2026-12-30; live deployment evidence for the "
        "source and rollback fence still required; no step closed.",
        "A", "2026-12-30",
        "مصدر وقت خارجي موثق قدر الإمكان، مع سياج رتيب يرفض رجوع "
        "الساعة عبر إعادة التشغيل، وحد عدم يقين معلن يُخصم من نافذة "
        "الحداثة، والفشل في الحصول على وقت موثوق يوقف القبول "
        "(fail-closed) لا يمرره."),
    DecisionEntry(
        "D-ROOT-CUSTODY", "Root custodians and custody arrangement",
        "settled", ("G5",),
        "Approved option A 2026-12-30; live grant/rotation evidence and "
        "independent review still required. This records custody only "
        "and authorizes no key, signing or transfer operation; no step "
        "closed.",
        "A", "2026-12-30",
        "الجذر خارج الخادم نهائيًا (ورقي/غير متصل كما هو الآن)، ولا "
        "يوقّع إلا منحًا محدودة النطاق قصيرة العمر، مع إجراء تدوير "
        "وإلغاء واسترداد مكتوب ومجرَّب. أي عملية توقيع أو نقل بالجذر "
        "تبقى بقرارك الصريح كل مرة."),
    DecisionEntry(
        "D-PRODUCERS", "Authorized producers and identities", "settled",
        ("G6",),
        "Approved option A 2026-12-30; live producer/envelope/source "
        "binding and independent recompute evidence still required; "
        "no step closed.",
        "A", "2026-12-30",
        "سجل منتجين مسمّين: منتج واحد موثوق لكل نوع سجل، بصلاحية "
        "ونطاق ونسخة سياسة محددة، وقابل للإلغاء والانتهاء، والمظروف "
        "يربط المنتج والمصدر والبصمة ومرجع التوقيع. أي منتج غير مسجل "
        "أو منتهٍ أو ملغى يُرفض."),
    DecisionEntry(
        "D-ADOPTION", "Owner adoption after independent review",
        "settled", ("G8",),
        "Approved option A 2026-12-30: organized deferral, not adoption. "
        "Independent review on the exact spec digest and a later "
        "recorded adoption still required; no step closed.",
        "A", "2026-12-30",
        "لا اعتماد الآن. الاعتماد يكون بعد توقيع مراجعة مستقلة على "
        "بصمة المواصفة بالضبط، ويكون الاعتماد مربوطًا بتلك البصمة مع "
        "قائمة استثناءات صريحة إن وجدت. أي تغيير مادي بعدها يبطل "
        "الاعتماد ويحتاج مراجعة جديدة."),
    DecisionEntry(
        "D-COMPAT-POLICY",
        "Target compatibility policy and migration disposition",
        "settled", ("G9",),
        "Approved option A 2026-12-30; actual signed policy, independent "
        "no-invention review and migration decision/evidence still "
        "required; no step closed.",
        "A", "2026-12-30",
        "سياسة موقعة ومُصدَّرة بنسخ: متوافق فقط إذا حُفظ المعنى، قابل "
        "للترحيل فقط بتحويل صريح مع مطابقة ورجوع كامل، وما عدا ذلك "
        "محظور. لا قيم افتراضية مخترعة، ولا تخمين عند الغموض أو تعارض "
        "الأسماء أو تكرار المعرفات. الترحيل لا يُنفذ إلا بموافقة "
        "مربوطة ببصمة الخطة بالضبط."),
    DecisionEntry(
        "D-K13-STANDARD",
        "Contractual boundary standard and MATCH semantics", "settled",
        ("K13",),
        "Approved option A 2026-12-30; qualified provider, independent "
        "MATCH in both stages, deployment variant and known subset "
        "evidence still required; no step closed.",
        "A", "2026-12-30",
        "العقد الحتمي المنفذ محليًا: النتيجة واحدة من MATCH / "
        "MISMATCH / INCONCLUSIVE، والدليل الناقص أو الغامض لا يكون "
        "MATCH أبدًا، والمطابقة مطلوبة في المرحلتين معًا، مربوطة "
        "بمتغير النشر وبالمجموعة الفرعية المعروفة المُسلَّمة."),
)


def _evidence_strength(kind):
    for index, known in enumerate(EVIDENCE_KINDS):
        if known == kind:
            return index
    return -1


def _declared_evidence_kinds(step):
    """Evidence kinds the register actually carries for a step.

    Sources, in order: the explicit ``evidence_kinds`` tuple, and
    any evidence ref declaring its kind with a "<kind>:" prefix.
    Refs without either carry no kind data and contribute nothing;
    their kind is unknown, not assumed to satisfy the requirement.
    """
    kinds = []
    if type(step.evidence_kinds) is tuple:
        kinds.extend(step.evidence_kinds)
    if type(step.evidence_refs) is tuple:
        for ref in step.evidence_refs:
            if type(ref) is str:
                prefix, separator, _rest = ref.partition(":")
                if separator and prefix in EVIDENCE_KINDS:
                    kinds.append(prefix)
    return kinds


def validate_register(gates=GATE_REQUIREMENTS, decisions=DECISION_REGISTER):
    """Fail closed on any inconsistent register state. Returns problems."""
    problems = []
    decision_ids = [d.decision_id for d in decisions]
    if len(set(decision_ids)) != len(decision_ids):
        problems.append("duplicate decision id")
    known_decisions = set(decision_ids)
    decisions_by_id = {d.decision_id: d for d in decisions}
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
            linked = decisions_by_id.get(step.owner_decision)
            if linked is not None and linked.status == "settled" and \
                    step.status == AWAITING_OWNER_DECISION:
                problems.append(step.step_id +
                                ": awaiting owner after decision settled")
            if linked is not None and linked.status == "pending" and \
                    step.status != AWAITING_OWNER_DECISION:
                problems.append(step.step_id +
                                ": linked decision still pending")
            if step.status == CLOSED and not step.evidence_refs:
                problems.append(step.step_id + ": CLOSED without evidence refs")
            if step.status == INDEPENDENTLY_VERIFIED and not step.evidence_refs:
                problems.append(step.step_id + ": verified without evidence refs")
            if type(step.evidence_refs) is not tuple or any(
                    type(ref) is not str or not ref
                    for ref in step.evidence_refs):
                problems.append(step.step_id +
                                ": evidence refs must be non-empty strings")
            if type(step.evidence_kinds) is not tuple:
                problems.append(step.step_id + ": evidence kinds must be a tuple")
            elif step.evidence_kinds and (
                    type(step.evidence_refs) is not tuple or
                    len(step.evidence_kinds) != len(step.evidence_refs)):
                problems.append(step.step_id +
                                ": evidence kinds do not match evidence refs")
            for kind in _declared_evidence_kinds(step):
                if kind not in EVIDENCE_KINDS:
                    problems.append(step.step_id +
                                    ": unknown declared evidence kind")
            if step.status in (CLOSED, INDEPENDENTLY_VERIFIED) and \
                    step.required_evidence in EVIDENCE_KINDS:
                declared = [kind for kind in
                            _declared_evidence_kinds(step)
                            if kind in EVIDENCE_KINDS]
                # Only when kind data is available: a step closed or
                # verified on evidence declared weaker than required
                # (e.g. synthetic for an independent requirement) is
                # inconsistent. Undeclared refs carry no kind data to
                # check and are not treated as qualifying by kind.
                if declared and max(_evidence_strength(kind)
                                    for kind in declared) < \
                        _evidence_strength(step.required_evidence):
                    problems.append(
                        step.step_id + ": " + step.status +
                        " on evidence weaker than required " +
                        step.required_evidence)
    if len(set(step_ids)) != len(step_ids):
        problems.append("duplicate step id")
    for decision in decisions:
        if decision.status not in ("pending", "settled"):
            problems.append(decision.decision_id + ": unknown decision status")
        if decision.status == "settled" and (
                not decision.decided_on or not decision.choice_text):
            problems.append(decision.decision_id +
                            ": settled without date/choice text")
        if decision.status == "pending" and (
                decision.chosen_option or decision.decided_on or
                decision.choice_text):
            problems.append(decision.decision_id +
                            ": pending with recorded choice")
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
        step_rows = []
        for s in gate.steps:
            row = {"id": s.step_id, "title": s.title, "status": s.status,
                   "required_evidence": s.required_evidence,
                   "owner_decision": s.owner_decision or None,
                   "evidence_refs": list(s.evidence_refs)}
            # Only when kind data is actually carried, so the
            # canonical register JSON is unchanged while no step
            # declares evidence kinds.
            if s.evidence_kinds:
                row["evidence_kinds"] = list(s.evidence_kinds)
            step_rows.append(row)
        gate_rows.append({
            "gate": gate.gate_id, "title": gate.title,
            "status": gate_status(gate),
            "steps_total": len(gate.steps), "steps_closed": closed,
            "steps": step_rows,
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
        "decision_details": [{
            "id": d.decision_id, "title": d.title,
            "status": d.status, "gates": list(d.gates),
            "chosen_option": d.chosen_option or None,
            "decided_on": d.decided_on or None,
            "choice_text": d.choice_text or None,
            "note": d.note or None,
        } for d in decisions],
        "register_problems": problems,
        "gates": gate_rows,
    }


_JSON_ESCAPES = {
    '"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f",
    "\n": "\\n", "\r": "\\r", "\t": "\\t",
}


def _json_string(value):
    # Escape quotes, backslashes, and every control character, so
    # register text carrying newlines/tabs/other controls still
    # produces valid JSON instead of raw control bytes in a string.
    parts = ['"']
    for char in value:
        escape = _JSON_ESCAPES.get(char)
        if escape is not None:
            parts.append(escape)
        elif ord(char) < 0x20:
            parts.append("\\u%04x" % ord(char))
        else:
            parts.append(char)
    parts.append('"')
    return "".join(parts)


def _json_text(value, depth=0):
    # Hand-rolled for the register's controlled data only; keeps
    # this module free of serialization entry points pinned elsewhere.
    pad = "  " * depth
    inner = "  " * (depth + 1)
    if isinstance(value, dict):
        if not value:
            return "{}"
        items = [inner + _json_string(key) + ": "
                 + _json_text(value[key], depth + 1)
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
    return _json_string(value)


def register_json(gates=GATE_REQUIREMENTS, decisions=DECISION_REGISTER):
    """Canonical machine-readable register (checked against the .json file)."""
    return _json_text(closure_report(gates, decisions)) + "\n"
