import unittest

from w1.lbs.closure_batch1 import (
    INCONCLUSIVE, MATCH, MISMATCH, Constraint, K13Contract,
    ProviderResponse, ProviderVariant, VariantRequirement,
    evaluate_k13)
from w1.lbs.closure_batch6 import (
    EvidenceItem, build_evidence_bundle, bundle_gaps)
from w1.lbs.closure_k13_local import (
    EVIDENCE_KIND, EXERCISE_OK, LOCAL_ONLY, run_local_exercise)

DIGEST = "a" * 64


def contract(**overrides):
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


def variants():
    return (
        ProviderVariant("stage-a", (
            Constraint("model", "local-model"),
            Constraint("boundary", "single-upload"))),
        ProviderVariant("stage-b", (
            Constraint("model", "local-model"),
            Constraint("boundary", "single-upload"))),
    )


def response(**overrides):
    fields = {
        "provider_id": "local-provider",
        "contract_version": "k13-v1",
        "variants": variants(),
        "complete": True,
        "evidence_refs": ("local-evidence-ref",),
        "stage_id": "stage-1",
        "subject_id": "subject-1",
        "nonce": "nonce-1",
    }
    fields.update(overrides)
    return ProviderResponse(**fields)


def outcome(case_contract, case_response):
    return evaluate_k13(case_contract, case_response).outcome


class K13LocalExerciseTests(unittest.TestCase):
    def test_exercise_ok_but_closes_nothing(self):
        result = run_local_exercise()
        self.assertEqual(result.status, LOCAL_ONLY)
        self.assertEqual(result.outcome, EXERCISE_OK)
        self.assertEqual(result.evidence_kind, "integration")
        self.assertEqual(EVIDENCE_KIND, "integration")
        self.assertEqual(result.steps_closed, 0)
        self.assertEqual(result.gates_closed, 0)
        self.assertTrue(
            result.exact_match_and_both_stages_enforced)
        self.assertTrue(result.ambiguous_never_match_enforced)
        self.assertTrue(
            result.complete_contradictions_mismatch_enforced)
        self.assertTrue(result.invalid_contract_refused)
        self.assertTrue(result.order_independence_enforced)
        self.assertTrue(result.integration_evidence_insufficient)
        self.assertTrue(any("OPEN-K13" in r
                            for r in result.reasons))
        self.assertTrue(any("D-K13-STANDARD" in r
                            for r in result.reasons))

    def test_exact_match_and_both_stages(self):
        exact = evaluate_k13(contract(), response())
        self.assertEqual(exact.outcome, MATCH)
        self.assertEqual(exact.reasons, ())
        self.assertEqual(exact.missing_variants, ())
        self.assertEqual(exact.extra_variants, ())
        self.assertEqual(outcome(contract(), response(
            evidence_refs=("stage-one-ref",))), MATCH)
        self.assertEqual(outcome(contract(), response(
            evidence_refs=("stage-two-ref",))), MATCH)

    def test_ambiguous_never_match(self):
        cases = (
            (contract(required=()), response()),
            (contract(), response(provider_id="")),
            (contract(), response(evidence_refs=())),
            (contract(), response(
                variants=variants() + variants()[:1])),
            (contract(), response(
                variants=(ProviderVariant(""),)
                + variants()[1:])),
            (contract(), response(variants=(
                ProviderVariant("stage-a", (
                    Constraint("model", "local-model"),
                    Constraint("boundary", "single-upload"),
                    Constraint("surprise", "x"))),
                variants()[1]))),
            (contract(), response(complete=False)),
            (contract(), response(
                variants=variants()[:1], complete=False)),
        )
        for case_contract, case_response in cases:
            self.assertEqual(
                outcome(case_contract, case_response),
                INCONCLUSIVE)

    def test_complete_contradictions_mismatch(self):
        extra = ProviderVariant("stage-c", (
            Constraint("model", "local-model"),))
        cases = (
            response(contract_version="k13-v0"),
            response(variants=variants()[:1]),
            response(variants=variants() + (extra,)),
            response(variants=(
                ProviderVariant("stage-a", (
                    Constraint("model", "local-model"),)),
                variants()[1])),
            response(variants=(
                ProviderVariant("stage-a", (
                    Constraint("model", "other-model"),
                    Constraint("boundary", "single-upload"))),
                variants()[1])),
        )
        for case_response in cases:
            self.assertEqual(
                outcome(contract(), case_response), MISMATCH)
        allowed = evaluate_k13(
            contract(allow_extra_variants=True),
            response(variants=variants() + (extra,)))
        self.assertEqual(allowed.outcome, MATCH)
        self.assertEqual(allowed.extra_variants, ("stage-c",))

    def test_invalid_contract_refused(self):
        invalid = (
            K13Contract(""),
            contract(required=(
                VariantRequirement("stage-a"),
                VariantRequirement("stage-a"))),
            contract(required=(VariantRequirement(""),)),
            contract(required=(
                VariantRequirement("stage-a", (
                    Constraint("model", "a"),
                    Constraint("model", "b"))),)),
        )
        for case_contract in invalid:
            with self.assertRaises(ValueError):
                evaluate_k13(case_contract, response())

    def test_order_independence_and_sorted_names(self):
        reordered = response(variants=(
            ProviderVariant("stage-b", (
                Constraint("boundary", "single-upload"),
                Constraint("model", "local-model"))),
            ProviderVariant("stage-a", (
                Constraint("boundary", "single-upload"),
                Constraint("model", "local-model"))),
        ))
        self.assertEqual(outcome(contract(), reordered), MATCH)
        partial = evaluate_k13(contract(), response(variants=(
            ProviderVariant("stage-z"),
            ProviderVariant("stage-y"))))
        self.assertEqual(partial.missing_variants,
                         ("stage-a", "stage-b"))
        self.assertEqual(partial.extra_variants,
                         ("stage-y", "stage-z"))

    def test_integration_evidence_insufficient(self):
        steps = ("K13-1", "K13-2", "K13-3", "K13-4", "K13-5")
        bundle = build_evidence_bundle(tuple(
            EvidenceItem(step, "integration",
                         "local-match-exercise", DIGEST)
            for step in steps))
        gaps = {gap.step_id: gap
                for gap in bundle_gaps(bundle)}
        required = {
            "K13-1": "live", "K13-2": "independent",
            "K13-3": "live", "K13-4": "live",
            "K13-5": "independent",
        }
        for step in steps:
            self.assertEqual(gaps[step].required_kind,
                             required[step])
            self.assertEqual(gaps[step].present_kinds,
                             ("integration",))

    def test_limitations_demonstrated_not_hidden(self):
        result = run_local_exercise()
        self.assertTrue(result.invented_provider_accepted)
        self.assertFalse(result.evidence_refs_unchecked_labels)
        self.assertTrue(
            result.invented_weaker_contract_accepted)
        self.assertTrue(result.completeness_self_asserted)
        self.assertFalse(result.stage_replay_accepted)
        self.assertFalse(
            result.field_types_not_strictly_checked)
        # The same facts, checked directly.
        self.assertEqual(outcome(contract(), response(
            provider_id="invented-provider")), MATCH)
        self.assertEqual(outcome(contract(), response(
            evidence_refs=("",))), INCONCLUSIVE)
        self.assertEqual(outcome(contract(), response(
            stage_id="stage-2")), MISMATCH)
        weak = response(
            contract_version="invented-v9",
            variants=variants()[:1],
            evidence_refs=())
        self.assertEqual(outcome(contract(), weak), MISMATCH)
        self.assertEqual(outcome(K13Contract(
            "invented-v9",
            required=contract().required[:1],
            require_evidence=False,
            stage_id="stage-1", subject_id="subject-1",
            nonce="nonce-1"), weak), MATCH)
        self.assertEqual(outcome(contract(), response(
            provider_id=123, complete=1)), INCONCLUSIVE)


if __name__ == "__main__":
    unittest.main()
