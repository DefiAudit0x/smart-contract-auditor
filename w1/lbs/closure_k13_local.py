"""K13 local exercise: provider MATCH contract end to end.

Executes locally what can be executed without a qualified
provider, a deployment, a known submitted subset, or the approved
contractual boundary standard: the Batch 1 proposed contract
returns MATCH only for a complete response carrying every
required variant with every required constraint satisfied, no
refused extra variants, no unknown constraints, a compatible
contract version, a provider identity, evidence references
when required, and an exact stage / subject / nonce binding
echo. Incomplete or ambiguous responses (empty required
set, absent identity or evidence, absent or malformed binding,
duplicate or malformed variants, unknown constraints, anything
not marked complete) are INCONCLUSIVE, never MATCH; complete
contradictions (incompatible version, a binding for a different
stage, subject, or nonce, missing variants, refused extras,
absent or unsatisfied constraints) are MISMATCH. Invalid
contracts, including contracts without the binding, fail
closed. Two locally built stage responses, each bound to its
own stage and nonce, can both MATCH, variant and constraint
order does not change the outcome, and an evidence bundle
carrying this exercise at integration kind still leaves all
five K13 steps as gaps, because they require live or
independent evidence.

Known limitations, demonstrated not hidden: the provider
identity is an unauthenticated label, so an invented provider
MATCHes; a non-empty invented evidence reference is likewise
an unauthenticated label bound to no provider, variant, or
subject, although empty or non-text references are now
INCONCLUSIVE; the contract itself is unauthenticated, so
an invented weaker contract (fewer required variants, extras
allowed, evidence not required) MATCHes the same response, and
the version is only a label; and completeness is self-asserted,
so a response that omits an extra variant it really has still
MATCHes once marked complete. Replay is no longer accepted:
a response bound to one stage, subject, or nonce is MISMATCH
under a contract issued for another, and field types are
strict, so non-text identities and truthy non-boolean
completeness are INCONCLUSIVE. No provider was contacted and
no stage was run against a deployment. D-K13-STANDARD option
A was settled 2026-12-30,
but provider and independent MATCH evidence remain required, so
this integration-kind
local exercise closes no step: K13 remains OPEN, 0 steps
close, Q6 remains GATE FAIL / DO NOT QUALIFY.
"""
from dataclasses import dataclass

from .closure_batch1 import (
    INCONCLUSIVE, MATCH, MISMATCH, Constraint, K13Contract,
    ProviderResponse, ProviderVariant, VariantRequirement,
    evaluate_k13)
from .closure_batch6 import (
    EvidenceItem, build_evidence_bundle, bundle_gaps)

LOCAL_ONLY = "LOCAL_EXERCISE_ONLY"
EXERCISE_OK = "MATCH_CONTRACT_LOCAL"
EXERCISE_FAIL = "EXERCISE_FAIL_CLOSED"
EVIDENCE_KIND = "integration"  # never "live" or "independent"

_DIGEST = (
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
_K13_STEPS = ("K13-1", "K13-2", "K13-3", "K13-4", "K13-5")
_REQUIRED_KINDS = {
    "K13-1": "live", "K13-2": "independent", "K13-3": "live",
    "K13-4": "live", "K13-5": "independent",
}


@dataclass(frozen=True)
class K13LocalResult:
    status: str
    outcome: str
    evidence_kind: str
    exact_match_and_both_stages_enforced: bool
    ambiguous_never_match_enforced: bool
    complete_contradictions_mismatch_enforced: bool
    invalid_contract_refused: bool
    order_independence_enforced: bool
    integration_evidence_insufficient: bool
    invented_provider_accepted: bool
    evidence_refs_unchecked_labels: bool
    invented_weaker_contract_accepted: bool
    completeness_self_asserted: bool
    stage_replay_accepted: bool
    field_types_not_strictly_checked: bool
    steps_closed: int
    gates_closed: int
    reasons: tuple


def _contract(**overrides):
    fields = {
        "contract_version": "k13-v1",
        "required": (
            VariantRequirement("stage-a", (
                Constraint("model", "local-model"),
                Constraint("boundary", "single-upload"))),
            VariantRequirement("stage-b", (
                Constraint("model", "local-model"),
                Constraint("boundary", "single-upload"))),
        ),
        "stage_id": "stage-1",
        "subject_id": "subject-1",
        "nonce": "nonce-1",
    }
    fields.update(overrides)
    return K13Contract(**fields)


def _variants():
    return (
        ProviderVariant("stage-a", (
            Constraint("model", "local-model"),
            Constraint("boundary", "single-upload"))),
        ProviderVariant("stage-b", (
            Constraint("model", "local-model"),
            Constraint("boundary", "single-upload"))),
    )


def _response(**overrides):
    fields = {
        "provider_id": "local-provider",
        "contract_version": "k13-v1",
        "variants": _variants(),
        "complete": True,
        "evidence_refs": ("local-evidence-ref",),
        "stage_id": "stage-1",
        "subject_id": "subject-1",
        "nonce": "nonce-1",
    }
    fields.update(overrides)
    return ProviderResponse(**fields)


def _outcome(contract, response):
    return evaluate_k13(contract, response).outcome


def _contract_refused(contract):
    try:
        evaluate_k13(contract, _response())
    except ValueError:
        return True
    return False


def run_local_exercise():
    reasons = []
    match_ok = ambiguous_ok = mismatch_ok = False
    invalid_ok = order_ok = evidence_ok = False
    invented_provider = unchecked_refs = weaker_contract = False
    self_asserted = replay = loose_types = False
    try:
        contract = _contract()

        # Exact responses MATCH, and two separately built stage
        # responses both MATCH, each under a contract bound to
        # its own stage and nonce for the same subject.
        exact = evaluate_k13(contract, _response())
        stage_one = _response(
            evidence_refs=("stage-one-ref",))
        stage_two_contract = _contract(
            stage_id="stage-2", nonce="nonce-2")
        stage_two = _response(
            evidence_refs=("stage-two-ref",),
            stage_id="stage-2", nonce="nonce-2")
        match_ok = (
            exact.outcome == MATCH
            and exact.reasons == ()
            and exact.missing_variants == ()
            and exact.extra_variants == ()
            and _outcome(contract, stage_one) == MATCH
            and _outcome(stage_two_contract, stage_two) == MATCH)

        # Incomplete or ambiguous input is INCONCLUSIVE,
        # never MATCH.
        ambiguous = (
            # Empty required set cannot prove MATCH.
            (_contract(required=()), _response()),
            (contract, _response(provider_id="")),
            (contract, _response(evidence_refs=())),
            (contract, _response(stage_id="")),
            (contract, _response(subject_id="")),
            (contract, _response(nonce="")),
            (contract, _response(nonce=123)),
            (contract, _response(
                variants=_variants() + _variants()[:1])),
            (contract, _response(
                variants=(ProviderVariant(""),)
                + _variants()[1:])),
            (contract, _response(variants=(
                ProviderVariant("stage-a", (
                    Constraint("model", "local-model"),
                    Constraint("boundary", "single-upload"),
                    Constraint("surprise", "x"))),
                _variants()[1]))),
            (contract, _response(variants=(
                ProviderVariant("stage-a", (
                    Constraint("model", "local-model"),
                    Constraint("model", "other"),
                    Constraint("boundary", "single-upload"))),
                _variants()[1]))),
            (contract, _response(complete=False)),
            (contract, _response(
                variants=_variants()[:1], complete=False)),
            (contract, _response(variants=(
                ProviderVariant("stage-a", (
                    Constraint("model", "local-model"),)),
                _variants()[1]), complete=False)),
        )
        ambiguous_ok = True
        for case_contract, case_response in ambiguous:
            if _outcome(case_contract, case_response) \
                    != INCONCLUSIVE:
                ambiguous_ok = False

        # Complete contradictions are MISMATCH. An extra
        # variant MATCHes only when the contract allows it.
        extra = ProviderVariant("stage-c", (
            Constraint("model", "local-model"),))
        contradictions = (
            _response(contract_version="k13-v0"),
            _response(stage_id="stage-2"),
            _response(subject_id="subject-2"),
            _response(nonce="nonce-2"),
            _response(variants=_variants()[:1]),
            _response(variants=_variants() + (extra,)),
            _response(variants=(
                ProviderVariant("stage-a", (
                    Constraint("model", "local-model"),)),
                _variants()[1])),
            _response(variants=(
                ProviderVariant("stage-a", (
                    Constraint("model", "other-model"),
                    Constraint("boundary", "single-upload"))),
                _variants()[1])),
        )
        mismatch_ok = True
        for case_response in contradictions:
            if _outcome(contract, case_response) != MISMATCH:
                mismatch_ok = False
        allowing = _contract(allow_extra_variants=True)
        allowed = evaluate_k13(
            allowing, _response(variants=_variants() + (extra,)))
        mismatch_ok = (
            mismatch_ok
            and allowed.outcome == MATCH
            and allowed.extra_variants == ("stage-c",))

        # Self-contradictory contracts fail closed.
        invalid_contracts = (
            K13Contract(""),
            _contract(stage_id=""),
            _contract(subject_id=""),
            _contract(nonce=""),
            _contract(required=(
                VariantRequirement("stage-a"),
                VariantRequirement("stage-a"))),
            _contract(required=(VariantRequirement(""),)),
            _contract(required=(
                VariantRequirement("stage-a", (
                    Constraint("model", "a"),
                    Constraint("model", "b"))),)),
        )
        invalid_ok = True
        for invalid in invalid_contracts:
            if not _contract_refused(invalid):
                invalid_ok = False

        # Variant and constraint order does not change the
        # outcome; missing and extra names are reported sorted.
        reordered = _response(variants=(
            ProviderVariant("stage-b", (
                Constraint("boundary", "single-upload"),
                Constraint("model", "local-model"))),
            ProviderVariant("stage-a", (
                Constraint("boundary", "single-upload"),
                Constraint("model", "local-model"))),
        ))
        swapped_contract = _contract(required=(
            contract.required[1], contract.required[0]))
        partial = evaluate_k13(contract, _response(variants=(
            ProviderVariant("stage-z"), ProviderVariant("stage-y"))))
        order_ok = (
            _outcome(contract, reordered) == MATCH
            and _outcome(swapped_contract, _response()) == MATCH
            and partial.missing_variants
            == ("stage-a", "stage-b")
            and partial.extra_variants
            == ("stage-y", "stage-z"))

        # This exercise is integration evidence. Every K13
        # step requires live or independent evidence, so all
        # five remain gaps.
        bundle = build_evidence_bundle(tuple(
            EvidenceItem(step, EVIDENCE_KIND,
                         "local-match-exercise", _DIGEST)
            for step in _K13_STEPS))
        gaps = {}
        for gap in bundle_gaps(bundle):
            gaps[gap.step_id] = gap
        evidence_ok = True
        for step in _K13_STEPS:
            if gaps[step].required_kind != _REQUIRED_KINDS[step]:
                evidence_ok = False
            if gaps[step].present_kinds != (EVIDENCE_KIND,):
                evidence_ok = False

        # Limitation: provider identity is a label. An
        # invented provider MATCHes exactly like the named one.
        invented_provider = _outcome(
            contract, _response(
                provider_id="invented-provider")) == MATCH

        # Empty or non-text evidence references no longer
        # MATCH: both are INCONCLUSIVE, so this flag is False.
        # A non-empty invented reference still MATCHes as an
        # unauthenticated label; that remains in the reasons.
        unchecked_refs = (
            _outcome(contract, _response(
                evidence_refs=("",))) == MATCH
            or _outcome(contract, _response(
                evidence_refs=(123,))) == MATCH)

        # Limitation: the contract is unauthenticated. An
        # invented weaker contract MATCHes a response the
        # proposed contract refuses, and the version is only a
        # label both sides can invent together.
        weak_response = _response(
            contract_version="invented-v9",
            variants=_variants()[:1] + (extra,),
            evidence_refs=())
        weak_contract = K13Contract(
            "invented-v9", required=contract.required[:1],
            allow_extra_variants=True, require_evidence=False,
            stage_id="stage-1", subject_id="subject-1",
            nonce="nonce-1")
        weaker_contract = (
            _outcome(contract, weak_response) == MISMATCH
            and _outcome(weak_contract, weak_response) == MATCH)

        # Limitation: completeness is self-asserted. The same
        # partial response is INCONCLUSIVE while unmarked and
        # MATCH once marked complete, even though an extra
        # variant it really has is simply omitted.
        self_asserted = (
            _outcome(contract, _response(
                complete=False)) == INCONCLUSIVE
            and _outcome(contract, _response()) == MATCH)

        # Replay no longer MATCHes: the stage-1 response is
        # MISMATCH under the stage-2 contract, as are subject
        # and nonce substitutions, and an absent binding is
        # INCONCLUSIVE. This flag is therefore False.
        replayed = _response()
        replay = (
            _outcome(stage_two_contract, replayed) == MATCH
            or _outcome(contract, _response(
                subject_id="subject-2")) == MATCH
            or _outcome(contract, _response(
                nonce="nonce-2")) == MATCH
            or _outcome(contract, _response(
                stage_id="")) == MATCH)

        # Field types are strict: a non-text provider identity
        # and a truthy non-boolean completeness flag are both
        # INCONCLUSIVE, so this flag is False.
        loose_types = (
            _outcome(contract, _response(
                provider_id=123)) == MATCH
            or _outcome(contract, _response(
                complete=1)) == MATCH)
    except Exception:  # fail closed, never raise out
        reasons.append("exercise error")

    checks = (match_ok, ambiguous_ok, mismatch_ok,
              invalid_ok, order_ok, evidence_ok)
    if not match_ok:
        reasons.append(
            "exact match or both-stage match was not enforced")
    if not ambiguous_ok:
        reasons.append(
            "ambiguous input was not kept INCONCLUSIVE")
    if not mismatch_ok:
        reasons.append(
            "complete contradictions were not MISMATCH")
    if not invalid_ok:
        reasons.append("invalid contracts were not refused")
    if not order_ok:
        reasons.append("order independence failed")
    if not evidence_ok:
        reasons.append(
            "integration evidence was treated as sufficient")
    if invented_provider:
        reasons.append(
            "an invented provider identity MATCHes: provider "
            "identity is an unauthenticated label (OPEN-K13)")
    if unchecked_refs:
        reasons.append(
            "empty or non-text evidence references MATCH: "
            "malformed references are not refused (OPEN-K13)")
    if weaker_contract:
        reasons.append(
            "an invented weaker contract MATCHes a refused "
            "response: the contract and its version are "
            "unauthenticated labels (OPEN-K13)")
    if self_asserted:
        reasons.append(
            "marking a response complete is self-asserted: "
            "omitted variants cannot be detected (OPEN-K13)")
    if replay:
        reasons.append(
            "a response replayed under another stage, subject, "
            "or nonce MATCHes: binding is not enforced "
            "(OPEN-K13)")
    if loose_types:
        reasons.append(
            "non-text identity or truthy non-boolean "
            "completeness MATCHes: field types are not strictly "
            "checked (OPEN-K13)")
    reasons.append(
        "provider identity, non-empty evidence references, and "
        "the contract itself remain unauthenticated labels; "
        "no provider was contacted, no deployment variant or "
        "known submitted subset was exercised; "
        "D-K13-STANDARD option A is settled, but provider and "
        "independent MATCH evidence remain required (OPEN-K13)")
    return K13LocalResult(
        status=LOCAL_ONLY,
        outcome=EXERCISE_OK if all(checks) else EXERCISE_FAIL,
        evidence_kind=EVIDENCE_KIND,
        exact_match_and_both_stages_enforced=match_ok,
        ambiguous_never_match_enforced=ambiguous_ok,
        complete_contradictions_mismatch_enforced=mismatch_ok,
        invalid_contract_refused=invalid_ok,
        order_independence_enforced=order_ok,
        integration_evidence_insufficient=evidence_ok,
        invented_provider_accepted=invented_provider,
        evidence_refs_unchecked_labels=unchecked_refs,
        invented_weaker_contract_accepted=weaker_contract,
        completeness_self_asserted=self_asserted,
        stage_replay_accepted=replay,
        field_types_not_strictly_checked=loose_types,
        steps_closed=0,
        gates_closed=0,
        reasons=tuple(reasons),
    )
