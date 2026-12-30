"""Closure Batch 1: K13 contract, G9 migration dry-run, G6 envelopes.

Definition only. G6/G9/K13 remain OPEN and Q6 remains GATE FAIL;
nothing here closes a gate, authorizes a migration, or proves a
producer, signature, or provider.
"""
import unittest

from w1.lbs import closure_batch1 as b1

DIGEST = "a" * 64


def contract(**kw):
    base = dict(
        contract_version="k13-v1",
        required=(b1.VariantRequirement(
            "v1", (b1.Constraint("profile", "strict"),)),),
        stage_id="stage-1", subject_id="subject-1", nonce="nonce-1")
    base.update(kw)
    return b1.K13Contract(**base)


def response(**kw):
    base = dict(
        provider_id="provider-1", contract_version="k13-v1",
        variants=(b1.ProviderVariant(
            "v1", (b1.Constraint("profile", "strict"),)),),
        complete=True, evidence_refs=("lbs:evidence:1",),
        stage_id="stage-1", subject_id="subject-1", nonce="nonce-1")
    base.update(kw)
    return b1.ProviderResponse(**base)


class TestK13Contract(unittest.TestCase):
    def test_exact_match(self):
        self.assertEqual(b1.evaluate_k13(contract(), response()).outcome,
                         b1.MATCH)

    def test_empty_required_set_never_matches(self):
        decision = b1.evaluate_k13(contract(required=()), response())
        self.assertEqual(decision.outcome, b1.INCONCLUSIVE)

    def test_identity_and_version_and_evidence(self):
        self.assertEqual(b1.evaluate_k13(
            contract(), response(provider_id="")).outcome, b1.INCONCLUSIVE)
        self.assertEqual(b1.evaluate_k13(
            contract(), response(contract_version="k13-v2")).outcome,
            b1.MISMATCH)
        self.assertEqual(b1.evaluate_k13(
            contract(), response(evidence_refs=())).outcome,
            b1.INCONCLUSIVE)

    def test_missing_variant_complete_vs_incomplete(self):
        self.assertEqual(b1.evaluate_k13(
            contract(), response(variants=())).outcome, b1.MISMATCH)
        self.assertEqual(b1.evaluate_k13(
            contract(), response(variants=(), complete=False)).outcome,
            b1.INCONCLUSIVE)

    def test_extra_variant_policy(self):
        extra = response(variants=response().variants + (
            b1.ProviderVariant("v2"),))
        self.assertEqual(b1.evaluate_k13(contract(), extra).outcome,
                         b1.MISMATCH)
        self.assertEqual(b1.evaluate_k13(
            contract(allow_extra_variants=True), extra).outcome, b1.MATCH)

    def test_constraint_cases(self):
        absent = response(variants=(b1.ProviderVariant("v1"),))
        self.assertEqual(b1.evaluate_k13(contract(), absent).outcome,
                         b1.MISMATCH)
        absent_open = response(variants=(b1.ProviderVariant("v1"),),
                               complete=False)
        self.assertEqual(b1.evaluate_k13(contract(), absent_open).outcome,
                         b1.INCONCLUSIVE)
        wrong = response(variants=(b1.ProviderVariant(
            "v1", (b1.Constraint("profile", "loose"),)),))
        self.assertEqual(b1.evaluate_k13(contract(), wrong).outcome,
                         b1.MISMATCH)
        unknown = response(variants=(b1.ProviderVariant("v1", (
            b1.Constraint("profile", "strict"),
            b1.Constraint("surprise", "x"))),))
        self.assertEqual(b1.evaluate_k13(contract(), unknown).outcome,
                         b1.INCONCLUSIVE)

    def test_duplicate_and_incomplete_and_malformed(self):
        dup = response(variants=response().variants * 2)
        self.assertEqual(b1.evaluate_k13(contract(), dup).outcome,
                         b1.INCONCLUSIVE)
        self.assertEqual(b1.evaluate_k13(
            contract(), response(complete=False)).outcome, b1.INCONCLUSIVE)
        bad = response(variants=(b1.ProviderVariant(""),))
        self.assertEqual(b1.evaluate_k13(contract(), bad).outcome,
                         b1.INCONCLUSIVE)

    def test_invalid_contract_raises(self):
        dup = contract(required=contract().required * 2)
        with self.assertRaises(ValueError):
            b1.evaluate_k13(dup, response())

    def test_strict_field_types_never_match(self):
        cases = (
            response(provider_id=123),
            response(provider_id="   "),
            response(complete=1),
            response(complete="true"),
            response(evidence_refs=("",)),
            response(evidence_refs=("   ",)),
            response(evidence_refs=(123,)),
            response(evidence_refs="lbs:evidence:1"),
            response(evidence_refs=["lbs:evidence:1"]),
        )
        for case in cases:
            self.assertEqual(
                b1.evaluate_k13(contract(), case).outcome,
                b1.INCONCLUSIVE, case)

    def test_binding_mandatory_and_replay_refused(self):
        # Absent or malformed binding echo: ambiguous, never MATCH.
        for kw in (dict(stage_id=""), dict(subject_id=""),
                   dict(nonce=""), dict(nonce=123)):
            self.assertEqual(
                b1.evaluate_k13(contract(), response(**kw)).outcome,
                b1.INCONCLUSIVE, kw)
        # Well-formed binding for another stage, subject, or nonce
        # is a replay: MISMATCH, even with everything else exact.
        for kw in (dict(stage_id="stage-2"),
                   dict(subject_id="subject-2"),
                   dict(nonce="nonce-2")):
            self.assertEqual(
                b1.evaluate_k13(contract(), response(**kw)).outcome,
                b1.MISMATCH, kw)
        # A contract issued without the binding is invalid outright.
        for kw in (dict(stage_id=""), dict(subject_id=""),
                   dict(nonce="")):
            with self.assertRaises(ValueError):
                b1.evaluate_k13(contract(**kw), response())

    def test_conformance_cases_named(self):
        self.assertEqual(len(b1.K13_CONFORMANCE_CASES), 19)
        self.assertEqual(len(set(b1.K13_CONFORMANCE_CASES)), 19)


def policy(**kw):
    base = dict(from_version="v1", to_version="v2",
                required_fields=("id", "owner"),
                dropped_fields=("legacy",),
                renames=(b1.FieldRename("holder", "owner"),))
    base.update(kw)
    return b1.MigrationPolicy(**base)


def record(rid, version, *pairs):
    return b1.PolicyRecord(rid, version,
                           tuple(b1.Constraint(k, v) for k, v in pairs))


class TestG9MigrationDryRun(unittest.TestCase):
    def test_migratable_with_rename_and_drop(self):
        report = b1.dry_run_migration(policy(), (
            record("r1", "v1", ("id", "1"), ("holder", "o"),
                   ("legacy", "x")),))
        self.assertTrue(report.dry_run)
        self.assertEqual(report.count(b1.MIGRATABLE), 1)
        self.assertEqual(report.entries[0].resulting_fields, ("id", "owner"))

    def test_compatible_at_target(self):
        report = b1.dry_run_migration(policy(), (
            record("r1", "v2", ("id", "1"), ("owner", "o")),))
        self.assertEqual(report.count(b1.COMPATIBLE), 1)

    def test_blocked_cases(self):
        report = b1.dry_run_migration(policy(), (
            record("r1", "v1", ("id", "1")),                     # missing
            record("r2", "v9", ("id", "1"), ("owner", "o")),     # version
            record("r1", "v2", ("id", "1"), ("owner", "o")),     # dup id
            record("r3", "v1", ("id", "1"), ("owner", "o"),
                   ("holder", "p")),                             # collision
            record("r4", "v1", ("id", "1"), ("owner", "o"),
                   ("mystery", "m")),                            # unknown
        ))
        self.assertEqual(report.count(b1.BLOCKED), 5)
        self.assertTrue(all(e.reasons for e in report.entries))

    def test_unknown_allowed_when_policy_says_so(self):
        report = b1.dry_run_migration(
            policy(allow_unknown_fields=True), (
                record("r1", "v1", ("id", "1"), ("owner", "o"),
                       ("mystery", "m")),))
        self.assertEqual(report.count(b1.MIGRATABLE), 1)

    def test_invalid_policy_raises_and_validates(self):
        bad = policy(dropped_fields=("owner",))
        self.assertTrue(b1.validate_migration_policy(bad))
        with self.assertRaises(ValueError):
            b1.dry_run_migration(bad, ())
        self.assertEqual(b1.validate_migration_policy(policy()), [])
        self.assertTrue(b1.validate_migration_policy(
            policy(to_version="v1")))

    def test_empty_required_values_blocked(self):
        report = b1.dry_run_migration(policy(), (
            record("r1", "v1", ("id", ""), ("holder", "o")),
            record("r2", "v1", ("id", "2"), ("holder", "  ")),
            record("r3", "v2", ("id", "3"), ("owner", "")),
            record("r4", "v2", ("id", ""), ("owner", "o")),
        ))
        self.assertEqual(report.count(b1.BLOCKED), 4)
        self.assertTrue(all(e.reasons for e in report.entries))

    def test_all_duplicate_record_id_copies_blocked(self):
        report = b1.dry_run_migration(policy(), (
            record("r1", "v1", ("id", "1"), ("holder", "o")),
            record("r2", "v2", ("id", "2"), ("owner", "o")),
            record("r1", "v2", ("id", "1"), ("owner", "o")),
            record("r2", "v1", ("id", "2"), ("holder", "o")),
            record("r3", "v2", ("id", "3"), ("owner", "o")),
        ))
        self.assertEqual(
            [e.disposition for e in report.entries],
            [b1.BLOCKED, b1.BLOCKED, b1.BLOCKED, b1.BLOCKED,
             b1.COMPATIBLE])

    def test_unknown_fields_block_compatible(self):
        report = b1.dry_run_migration(policy(), (
            record("r1", "v2", ("id", "1"), ("owner", "o"),
                   ("mystery", "m")),
            record("r2", "v2", ("id", "2"), ("owner", "o"),
                   ("legacy", "x")),
            record("r3", "v2", ("id", "3"), ("owner", "o"),
                   ("holder", "p")),
        ))
        self.assertEqual(report.count(b1.BLOCKED), 3)
        allowed = b1.dry_run_migration(
            policy(allow_unknown_fields=True), (
                record("r1", "v2", ("id", "1"), ("owner", "o"),
                       ("mystery", "m")),))
        self.assertEqual(allowed.count(b1.COMPATIBLE), 1)
        self.assertEqual(allowed.entries[0].resulting_fields,
                         ("id", "mystery", "owner"))

    def test_no_apply_function(self):
        self.assertFalse(hasattr(b1, "apply_migration"))


def header(**kw):
    base = dict(record_type="Stage",
                schema_version=b1.ENVELOPE_SCHEMA_VERSION,
                producer_namespace="lbs:producer:1",
                policy_version="v2", source_ref="lbs:source:1",
                payload_digest=DIGEST, issued_at=10,
                signature_ref="lbs:signature:1")
    base.update(kw)
    return b1.EnvelopeHeader(**base)


class TestG6EnvelopeDefinitions(unittest.TestCase):
    def test_definitions_consistent(self):
        self.assertEqual(b1.validate_envelope_definitions(), [])
        self.assertIsNotNone(b1.envelope_definition("Stage"))
        self.assertIsNone(b1.envelope_definition("Nope"))

    def test_valid_header_shape(self):
        self.assertEqual(b1.validate_envelope_header(header()), [])

    def test_header_fail_closed(self):
        cases = (
            header(record_type="Nope"),
            header(schema_version="other"),
            header(producer_namespace=""),
            header(policy_version=""),
            header(source_ref=""),
            header(payload_digest="xyz"),
            header(payload_digest="A" * 64),
            header(issued_at=-1),
            header(issued_at=True),
            header(signature_ref=""),
        )
        for case in cases:
            self.assertTrue(b1.validate_envelope_header(case), case)
        self.assertTrue(b1.validate_envelope_header("not-a-header"))


if __name__ == "__main__":
    unittest.main()
