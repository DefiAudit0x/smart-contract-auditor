"""Isolated Standard slice: fake final inputs and temporary development storage."""
from dataclasses import FrozenInstanceError, replace
from datetime import date
from pathlib import Path
import tempfile
import unittest

from w1.admission import Limits, admit
from w1.consent import (CANCEL, INCOMPLETE, PARTIAL, RELEASE, REVISE, Disclosure,
                        authorized, confirm, permit_intentional_work)
from w1.context import ContextRecord, check_context
from w1.delivery import deliver, disclosure_for_outcome, observe_final
from w1.execution import (DUTIES, STAGES, GateOutcome, append_attempt, declare_standard,
                          observe_attempt, unattempted)
from w1.governance import DeferralRecord, Governance
from w1.models import (CompletionState, Evidence, Exclusion, InventoryEntry, Kind,
                       MatchDecision, MatchRecord, Obligation, ProofReferences, Region,
                       RegionMapping, RunCoverage, RunSnapshotIdentity, Selection,
                       StageCompletion, StageIdentity, Status, SubmissionEvent, Transformation)
from w1.outcomes import StageEvidence, build_outcome
from w1.reconcile import evaluate_match
from w1.registry import draft_registry
from w1.snapshot import artifact, create_snapshot, digest, source_bytes, source_text
from w1.store import AccessPolicy, DependencyCheck, LocalEvidenceStore, Purpose

OWNER = "fixture-owner"
WHEN = "2026-12-05"


class W1StandardTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="w1-standard-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "evidence"
        self.store = LocalEvidenceStore(self.root, AccessPolicy(OWNER, ()))
        self.governance = Governance(self.store, DeferralRecord("fixture-deferral", OWNER,
                                      date(2026, 12, 5), date(2026, 12, 31)))

    def put(self, content):
        return self.store.put_artifact(content, actor=OWNER, when=WHEN, run_id="run", attempt_id="test",
                                       purposes=(Purpose.REVIEW,))

    def check(self, ids):
        return self.store.check_dependencies(ids, identity=OWNER, purpose=Purpose.REVIEW)

    def fixture(self, *, clipped=False, validation=CompletionState.COMPLETE, context_missing=False,
                downstream=True, variant="explicit-test-only-variant"):
        unit = source_bytes("upload", "Fixture.sol", 0, b"\xef\xbb\xbfcontract Fixture {}\r\nTAIL")
        scope = Selection("whole-file", (Region(unit.decoded.artifact_id, 0, len(unit.decoded.text)),), "confirmed")
        snapshot = create_snapshot(SubmissionEvent("submission", "upload", "revision"), (unit,),
                                  (InventoryEntry("entry", unit.path, 0, unit.unit_id, "received", None),), scope, ())
        regions = (replace(scope.regions[0], end=scope.regions[0].end - 4),) if clipped else scope.regions
        admission = admit("run", snapshot, scope, "Standard", variant, admitted_regions=regions)
        audit_stage = StageIdentity("Standard", STAGES[0], "test-v1", "audit-1", "supplied-auditor", DUTIES[0])
        source_duty = Obligation("source-duty", Kind.SOURCE, scope.regions[0], True, "available", True, None, None)
        report_art = artifact("audit-result", "attributable audit report")
        report_duty = Obligation("report-duty", Kind.UPSTREAM, Region(report_art.artifact_id, 0, len(report_art.text)),
                                 True, "available", True, audit_stage, None)
        extra = (Obligation("compiler-settings", Kind.CONTEXT, Region("settings", 0, 1), True,
                            "unavailable", False, None, None),) if context_missing else ()
        declaration = declare_standard(admission, participants=("supplied-auditor", "supplied-validator"),
                          attempt_ids=("audit-1", "validation-1"), obligations=((source_duty,) + extra,
                          (source_duty, report_duty)), declaration_ref="pre-execution-proof", version="test-v1")
        finals = (artifact("audit-input", unit.decoded.text[:-4] if clipped else unit.decoded.text),
                  artifact("validation-input", unit.decoded.text + report_art.text))
        boundaries = tuple(observe_final(observation_id="boundary-" + str(i), run_id="run", snapshot_digest=snapshot.digest,
                           stage=s.stage, serialized_input=finals[i], after_controlled_limits=True,
                           downstream_preserved=downstream, observer="fake-final-observer", evidence_ref="capture-" + str(i))
                           for i, s in enumerate(declaration.stages))
        completions = tuple(StageCompletion("run", s.stage, boundaries[i].observation_id,
                            report_art.artifact_id if i == 0 else "validated-result", validation if i else CompletionState.COMPLETE,
                            "completed-work-" + str(i)) for i, s in enumerate(declaration.stages))
        coverage = RunCoverage(tuple(s.stage for s in declaration.stages),
                               tuple((s.stage, "record-" + str(i)) for i, s in enumerate(declaration.stages)), completions)
        items = []
        for i, slot in enumerate(declaration.stages):
            length = len(finals[0].text) if i == 0 else len(unit.decoded.text)
            maps = (RegionMapping(Region(unit.decoded.artifact_id, 0, length), Region(finals[i].artifact_id, 0, length)),)
            inputs = (unit.decoded.artifact_id,)
            if i:
                inputs += (report_art.artifact_id,)
                maps += (RegionMapping(report_duty.region, Region(finals[i].artifact_id, length, len(finals[i].text))),)
            event = Transformation("assembly-" + str(i), 0, "concatenate", inputs, finals[i].artifact_id,
                                   maps, (), "fake-serializer", "assembly-proof-" + str(i))
            prov = ProofReferences((snapshot.digest, event.event_id, boundaries[i].observation_id))
            preservation = ProofReferences((slot.declaration_id, boundaries[i].observation_id))
            record = MatchRecord(RunSnapshotIdentity("run", snapshot, declaration.specification.contract_sha256), scope,
                                 (event,), (), slot, slot.stage, boundaries[i], prov, preservation,
                                 MatchDecision(Status.MATCH, ("candidate",), (boundaries[i].observation_id,)), coverage)
            evidence = Evidence(snapshot, slot, (unit.decoded, report_art, finals[i]), boundaries[i], (event,),
                                prov, preservation, coverage.record_refs, completions)
            contexts = tuple(ContextRecord("run", snapshot.digest, slot.stage, o, o.kind,
                             None if o.obligation_id == "compiler-settings" else o.region.artifact_id,
                             "resolved", o.availability, o.used, True, ()) for o in slot.obligations)
            # Store the raw bytes, actual inputs/results and complete serialized
            # proof documents. These are caller-managed immutable dependency sets.
            ids = tuple(dict.fromkeys((self.put(unit.original), self.store.put_record(record, actor=OWNER, when=WHEN,
                   run_id="run", attempt_id=slot.stage.attempt, purposes=(Purpose.REVIEW,)),
                   self.put(finals[i].text), self.put(report_art.text), self.put(repr(evidence)), self.put(repr(contexts)))))
            attempt = observe_attempt(declaration, completions[i], executed_by=slot.stage.participant)
            items.append(StageEvidence(attempt, record, evidence, contexts, self.check(ids)))
        gates = tuple(GateOutcome(declaration.identity, name, "passed", ("independent-test-proof-" + name,), ())
                      for name in ("G0", "G1", "G2"))
        return declaration, tuple(items), gates

    def outcome(self, fixture):
        declaration, items, gates = fixture
        return build_outcome(declaration, items, gates=gates, findings=("substantive fixture finding",),
                             diagnostics=("non-substantive progress",), report="returned report string")

    def dependencies(self, outcome):
        return self.check(outcome.evidence_dependencies)

    def grant(self, disclosure, dimension, *, sequence=1, action=None):
        return confirm(disclosure, disclosure_id=disclosure.identity, dimension=dimension,
                       action=action or disclosure.actions(dimension)[0], actor=OWNER,
                       confirmation_ref="explicit-api-confirmation", sequence=sequence)

    def test_end_to_end_original_bytes_both_stages_and_result_bound(self):
        fixture = self.fixture()
        outcome = self.outcome(fixture)
        self.assertTrue(outcome.complete, outcome)
        for item in fixture[1]:
            self.assertEqual(evaluate_match(item.record, item.evidence).decision.status, Status.MATCH)
            self.assertEqual(item.attempt.snapshot_digest, outcome.declaration.admission.snapshot_digest)
            self.assertEqual(item.record.identity.run_id, "run")
        released = deliver(outcome, dependencies=self.dependencies(outcome), actor=OWNER)
        self.assertEqual(released.disposition, "RELEASED")
        self.assertEqual(released.envelope.snapshot_digest, fixture[1][0].evidence.snapshot.digest)
        self.assertEqual(released.envelope.analytical_findings, outcome.findings)
        self.assertIn("Not performed", released.envelope.autopoc_conclusions)
        self.assertEqual(released.envelope.report, "returned report string")
        self.assertIn("No internal model attention proof", released.envelope.non_claims)

    def test_strict_decoding_and_exact_source_field(self):
        with self.assertRaises(UnicodeDecodeError):
            source_bytes("u", "x", 0, b"\xff")
        unit = source_text("u", "x", 0, "\ufeffhello\r\n")
        self.assertEqual(unit.original, unit.decoded.text)
        fixture = self.fixture()
        snapshot = fixture[1][0].evidence.snapshot
        corrupt = replace(snapshot.units[0], decoding=replace(snapshot.units[0].decoding, errors="replace"))
        altered = replace(snapshot, units=(corrupt,))
        self.assertEqual(admit("r", altered, snapshot.selection, "Standard").status, "REJECTED")

    def test_clipping_is_visible_and_never_complete_original_scope(self):
        fixture = self.fixture(clipped=True)
        outcome = self.outcome(fixture)
        admission = fixture[0].admission
        self.assertTrue(admission.exclusions)
        self.assertEqual(admission.exclusions[0].chain_point, "admission")
        self.assertEqual(outcome.source_coverage.status, Status.MISMATCH.value)
        self.assertFalse(outcome.complete)
        self.assertEqual(outcome.declaration.admission.declared_scope, fixture[1][0].record.declared_scope)
        self.assertIsNone(deliver(outcome, dependencies=self.dependencies(outcome), actor=OWNER).envelope)

    def test_validation_failure_visible_despite_report_string(self):
        outcome = self.outcome(self.fixture(validation=CompletionState.FAILED))
        self.assertEqual(outcome.source_coverage.status, Status.MATCH.value)
        self.assertEqual(outcome.validation_state, CompletionState.FAILED)
        self.assertEqual(outcome.stage_failure.status, "Stage Failure")
        self.assertEqual(outcome.profile_completion.status, "Incomplete Profile")
        self.assertIsNotNone(outcome.report)
        self.assertFalse(outcome.complete)

    def test_missing_required_context_lists_obligation_id(self):
        outcome = self.outcome(self.fixture(context_missing=True))
        self.assertFalse(outcome.complete)
        self.assertIn("compiler-settings", tuple(b.obligation_id for b in outcome.context_blockers))

    def test_relationship_and_summary_text_is_not_role_proof(self):
        declaration, items, _ = self.fixture()
        slot = declaration.stages[0]
        for kind in (Kind.RELATIONSHIP, Kind.SUMMARY):
            duty = replace(slot.obligations[0], kind=kind, role="declared-derived-role")
            slot2 = replace(slot, obligations=(duty,))
            row = replace(items[0].context[0], obligation=duty, classification=kind)
            checked = check_context(slot2, (row,))
            self.assertIn("unsupported-role-proof", tuple(b.code for b in checked.blockers))

    def test_present_but_unused_context_blocks(self):
        declaration, items, _ = self.fixture()
        check = check_context(declaration.stages[0], (replace(items[0].context[0], used=False),))
        self.assertFalse(check.complete)
        self.assertEqual(check.blockers[0].obligation_id, "source-duty")

    def test_intentional_limitations_require_prior_separate_consent(self):
        outcome = self.outcome(self.fixture(clipped=True, validation=CompletionState.FAILED))
        subset = Selection("subset", (replace(outcome.declaration.admission.declared_scope.regions[0], end=4),), "known-subset-proof")
        disclosure = disclosure_for_outcome(outcome, subset=subset, service="limited-test-service", unexpected=False)
        self.assertEqual(disclosure.actions("source"), (PARTIAL, REVISE, CANCEL))
        self.assertEqual(disclosure.actions("profile"), (INCOMPLETE, REVISE, CANCEL))
        grants = (self.grant(disclosure, "source"),)
        self.assertFalse(permit_intentional_work(disclosure, grants, actor=OWNER, work_sequence=2))
        grants += (self.grant(disclosure, "profile"),)
        self.assertTrue(permit_intentional_work(disclosure, grants, actor=OWNER, work_sequence=2))
        self.assertFalse(permit_intentional_work(disclosure, grants, actor=OWNER, work_sequence=1))
        self.assertIn("LIMITED ANALYSIS — consent required", disclosure.prompt)

    def test_unexpected_degradation_withholds_then_limited_release(self):
        outcome = self.outcome(self.fixture(validation=CompletionState.FAILED))
        disclosure = disclosure_for_outcome(outcome, subset=outcome.declaration.admission.declared_scope,
                                           service="limited release", unexpected=True)
        self.assertEqual(disclosure.actions("profile"), (RELEASE, REVISE, CANCEL))
        held = deliver(outcome, dependencies=self.dependencies(outcome), disclosure=disclosure,
                       actor=OWNER, progress=("Validation failed; awaiting choice",))
        self.assertEqual(held.disposition, "WITHHELD")
        self.assertIsNone(held.envelope)
        grants = (self.grant(disclosure, "profile"),)
        result = deliver(outcome, dependencies=self.dependencies(outcome), disclosure=disclosure,
                         authorizations=grants, actor=OWNER)
        self.assertEqual(result.disposition, "LIMITED ANALYSIS")
        self.assertEqual(result.envelope.profile_completion, "Incomplete Profile")
        self.assertFalse(outcome.complete)

    def test_exact_retry_reuses_only_identical_bindings(self):
        outcome = self.outcome(self.fixture(validation=CompletionState.FAILED))
        d = disclosure_for_outcome(outcome, subset=outcome.declaration.admission.declared_scope,
                                   service="release findings", unexpected=True)
        grants = (self.grant(d, "profile"),)
        self.assertTrue(authorized(replace(d), grants, actor=OWNER))
        for field, value in (("snapshot_digest", "other"), ("original_scope", replace(d.original_scope, selection_id="other")),
                             ("profile", "other"), ("support_variant", "other"), ("service", "other"),
                             ("subset", replace(d.subset, selection_id="other")), ("participants", ("other",)),
                             ("stages", (replace(d.stages[0], participant="other"),)),
                             ("stage_limitations", ("other",)), ("context_limitations", ("other",)),
                             ("source_limitations", ("other",)), ("unexpected", False),
                             ("omissions", (Exclusion(None, "new omission", "new point", False),))):
            with self.subTest(field=field):
                self.assertFalse(authorized(replace(d, **{field: value}), grants, actor=OWNER))

    def test_cancel_and_revision_do_not_authorize(self):
        outcome = self.outcome(self.fixture(validation=CompletionState.FAILED))
        d = disclosure_for_outcome(outcome, subset=outcome.declaration.admission.declared_scope, service="limited", unexpected=True)
        yes = self.grant(d, "profile")
        for action in (CANCEL, REVISE):
            self.assertFalse(authorized(d, (yes, self.grant(d, "profile", sequence=2, action=action)), actor=OWNER))
        with self.assertRaises(ValueError):
            confirm(d, disclosure_id="wrong", dimension="profile", action=RELEASE, actor=OWNER, confirmation_ref="x", sequence=1)

    def test_missing_and_corrupt_evidence_prevent_complete(self):
        for corruption in (False, True):
            with self.subTest(corruption=corruption):
                fixture = self.fixture()
                victim = fixture[1][0].dependencies.checked[0]
                path = self.root / "artifacts" / (victim + ".json")
                if corruption:
                    path.chmod(0o600)
                    path.write_text("broken evidence")
                else:
                    path.unlink()
                items = tuple(replace(item, dependencies=self.check(item.dependencies.checked)) for item in fixture[1])
                outcome = self.outcome((fixture[0], items, fixture[2]))
                self.assertFalse(outcome.complete)
                self.assertFalse(outcome.storage_valid)
                self.assertEqual(outcome.source_coverage.status, Status.INCONCLUSIVE.value)
                self.assertIsNone(deliver(outcome, dependencies=self.dependencies(outcome), actor=OWNER).envelope)
                # Restore via a separate temporary fixture store on the next subtest.
                if not corruption:
                    self.put(fixture[1][0].evidence.snapshot.units[0].original)

    def test_delivery_rechecks_dependency_loss_after_evaluation(self):
        outcome = self.outcome(self.fixture())
        self.assertTrue(outcome.complete)
        (self.root / "artifacts" / (outcome.evidence_dependencies[0] + ".json")).unlink()
        self.assertEqual(deliver(outcome, dependencies=self.dependencies(outcome), actor=OWNER).disposition, "WITHHELD")

    def test_consent_never_changes_match_or_completeness(self):
        fixture = self.fixture(validation=CompletionState.FAILED)
        before = self.outcome(fixture)
        decisions = tuple(evaluate_match(i.record, i.evidence) for i in fixture[1])
        d = disclosure_for_outcome(before, subset=before.declaration.admission.declared_scope, service="limited", unexpected=True)
        deliver(before, dependencies=self.dependencies(before), disclosure=d, actor=OWNER)
        deliver(before, dependencies=self.dependencies(before), disclosure=d, authorizations=(self.grant(d, "profile"),), actor=OWNER)
        self.assertEqual(before, self.outcome(fixture))
        self.assertEqual(decisions, tuple(evaluate_match(i.record, i.evidence) for i in fixture[1]))
        self.assertFalse(before.complete)

    def test_unattempted_stage_has_no_final_input_evidence(self):
        declaration, items, gates = self.fixture()
        outcome = build_outcome(declaration, items[:1], gates=gates)
        missing = outcome.stages[1].completion
        self.assertEqual(missing.state, CompletionState.UNATTEMPTED)
        self.assertIsNone(missing.boundary_ref)
        self.assertIsNone(missing.result_ref)
        self.assertFalse(outcome.complete)

    def test_no_default_numeric_limits_or_token_estimate(self):
        declaration, items, _ = self.fixture()
        a = declaration.admission
        self.assertIsNone(a.limits)
        self.assertIsNone(a.tokens)
        self.assertEqual(a.bytes, len(items[0].evidence.snapshot.units[0].original))
        self.assertNotEqual(a.bytes, a.characters)
        snapshot = items[0].evidence.snapshot
        rejected = admit("r", snapshot, snapshot.selection, "Standard", oversized=True)
        self.assertEqual(rejected.status, "REJECTED")
        self.assertIsNone(rejected.limits)
        rejected = admit("r", snapshot, snapshot.selection, "Standard", limits=Limits(characters=1))
        self.assertEqual(rejected.status, "REJECTED")
        rejected = admit("r", snapshot, snapshot.selection, "Standard", limits=Limits(tokens=1))
        self.assertEqual(rejected.status, "REJECTED")
        counted = admit("r", snapshot, snapshot.selection, "Standard", token_count=7)
        self.assertEqual(counted.tokens, 7)

    def test_gates_never_merge_into_stage_completion(self):
        declaration, items, gates = self.fixture()
        self.assertEqual(tuple(s.stage.stage for s in declaration.stages), STAGES)
        self.assertEqual(len(items), 2)
        for name in ("G0", "G1", "G2"):
            outcome = build_outcome(declaration, items, gates=tuple(g for g in gates if g.gate != name))
            if name == "G2":
                self.assertTrue(outcome.complete)
                self.assertEqual(deliver(outcome, dependencies=self.dependencies(outcome), actor=OWNER).disposition, "WITHHELD")
            else:
                self.assertFalse(outcome.complete)
            self.assertTrue(all(a.completion.state == CompletionState.COMPLETE for a in outcome.stages))

    def test_downstream_unknown_not_repaired_by_transport_success(self):
        outcome = self.outcome(self.fixture(downstream=None))
        self.assertFalse(outcome.complete)
        self.assertEqual(outcome.source_coverage.status, Status.INCONCLUSIVE.value)

    def test_undeclared_variant_is_not_inferred_from_k13(self):
        outcome = self.outcome(self.fixture(variant=None))
        self.assertEqual(outcome.declaration.admission.variant_state, "undeclared")
        self.assertFalse(outcome.complete)
        self.assertFalse(draft_registry().lookup("K13").operational_approval)

    def test_attempt_changes_append_and_fallback_cannot_shrink_roster(self):
        declaration, items, _ = self.fixture()
        first = items[0].attempt
        with self.assertRaises(ValueError):
            append_attempt((first,), first)
        retry_completion = replace(first.completion, stage=replace(first.completion.stage, attempt="retry-2"))
        retry = observe_attempt(declaration, retry_completion, executed_by=first.executed_by)
        history = append_attempt((first,), retry)
        self.assertEqual(len(history), 2)
        self.assertEqual(declaration.stages[0].stage.attempt, "audit-1")
        with self.assertRaises(ValueError):
            observe_attempt(declaration, retry_completion, executed_by="undeclared-fallback")
        with self.assertRaises(ValueError):
            observe_attempt(declaration, replace(first.completion, state=CompletionState.UNATTEMPTED), executed_by=first.executed_by)
        with self.assertRaises(FrozenInstanceError):
            declaration.stages = ()

    def test_cross_run_context_and_evidence_are_blocked(self):
        declaration, items, gates = self.fixture()
        changed = replace(items[0], context=(replace(items[0].context[0], run_id="another-run"),))
        self.assertFalse(self.outcome((declaration, (changed, items[1]), gates)).complete)
        changed = replace(items[0], attempt=replace(items[0].attempt, snapshot_digest="different"))
        self.assertFalse(self.outcome((declaration, (changed, items[1]), gates)).complete)

    def test_unknown_subset_and_underdisclosure_cannot_release(self):
        outcome = self.outcome(self.fixture(validation=CompletionState.FAILED))
        d = disclosure_for_outcome(outcome, subset=None, service="unknown", unexpected=True)
        self.assertFalse(authorized(d, (self.grant(d, "profile"), self.grant(d, "source")), actor=OWNER))
        d = disclosure_for_outcome(outcome, subset=outcome.declaration.admission.declared_scope, service="limited", unexpected=True)
        understated = replace(d, stage_limitations=())
        result = deliver(outcome, dependencies=self.dependencies(outcome), disclosure=understated,
                         authorizations=(self.grant(understated, "profile"),), actor=OWNER)
        self.assertEqual(result.disposition, "WITHHELD")

    def test_source_duties_cannot_silently_narrow_original_scope(self):
        declaration, _, _ = self.fixture()
        first = declaration.stages[0]
        duty = first.obligations[0]
        narrowed = replace(duty, region=replace(duty.region, end=1))
        with self.assertRaises(ValueError):
            replace(declaration, stages=(replace(first, obligations=(narrowed,)), declaration.stages[1]))

    def test_later_stage_exclusions_survive_disclosure_and_envelope(self):
        declaration, items, gates = self.fixture(clipped=True)
        loss = replace(declaration.admission.exclusions[0], reason="later stage clip", chain_point="assembly-0")
        changed = replace(items[0], record=replace(items[0].record, exclusions_truncation=(loss,)))
        # Persist the changed record as another immutable artifact/version.
        ref = self.store.put_record(changed.record, actor=OWNER, when=WHEN, run_id="run",
                                   attempt_id="audit-1", purposes=(Purpose.REVIEW,))
        changed = replace(changed, dependencies=self.check(changed.dependencies.checked + (ref,)))
        outcome = self.outcome((declaration, (changed, items[1]), gates))
        self.assertIn(loss, outcome.exclusion_records)
        subset = Selection("known-subset", (replace(declaration.admission.declared_scope.regions[0], end=4),), "subset-proof")
        d = disclosure_for_outcome(outcome, subset=subset, service="limited release", unexpected=True)
        self.assertIn(loss, d.omissions)
        grants = tuple(self.grant(d, dimension) for dimension in ("source", "profile"))
        result = deliver(outcome, dependencies=self.dependencies(outcome), disclosure=d, authorizations=grants, actor=OWNER)
        self.assertEqual(result.disposition, "LIMITED ANALYSIS")
        self.assertIn(loss, result.envelope.exclusion_records)

    def test_intentional_delivery_requires_consent_before_work(self):
        outcome = self.outcome(self.fixture(validation=CompletionState.FAILED))
        d = disclosure_for_outcome(outcome, subset=outcome.declaration.admission.declared_scope,
                                   service="intentionally limited validation", unexpected=False)
        grants = (self.grant(d, "profile", sequence=3),)
        for sequence in (None, 2, 3):
            result = deliver(outcome, dependencies=self.dependencies(outcome), disclosure=d,
                             authorizations=grants, actor=OWNER, work_sequence=sequence)
            self.assertEqual(result.disposition, "WITHHELD")
        self.assertEqual(deliver(outcome, dependencies=self.dependencies(outcome), disclosure=d,
                         authorizations=grants, actor=OWNER, work_sequence=4).disposition, "LIMITED ANALYSIS")

    def test_predeclared_fallback_needs_rule_evidence_preserves_duty(self):
        declaration, items, _ = self.fixture()
        original_stages = declaration.stages
        declaration = replace(declaration, fallback_rules=((STAGES[0], "supplied-fallback", "same-duty-proof-rule"),))
        with self.assertRaises(ValueError):
            observe_attempt(declaration, items[0].attempt.completion, executed_by="supplied-fallback",
                            fallback_rule="same-duty-proof-rule")
        attempt = observe_attempt(declaration, items[0].attempt.completion, executed_by="supplied-fallback",
                                  fallback_rule="same-duty-proof-rule", fallback_evidence="independent-same-duty-proof")
        self.assertEqual(attempt.completion.stage, original_stages[0].stage)
        self.assertEqual(declaration.stages, original_stages)

    def test_consent_cannot_label_omitted_or_undeclared_source_as_covered(self):
        outcome = self.outcome(self.fixture(clipped=True))
        full = outcome.declaration.admission.declared_scope
        for subset in (full, replace(full, regions=(replace(full.regions[0], end=999),))):
            d = disclosure_for_outcome(outcome, subset=subset, service="limited", unexpected=True)
            grants = tuple(self.grant(d, dimension) for dimension in ("source", "profile"))
            self.assertFalse(authorized(d, grants, actor=OWNER))
            self.assertEqual(deliver(outcome, dependencies=self.dependencies(outcome), disclosure=d,
                             authorizations=grants, actor=OWNER).disposition, "WITHHELD")


if __name__ == "__main__":
    unittest.main()
