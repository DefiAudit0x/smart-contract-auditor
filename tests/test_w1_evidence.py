"""Phase 1 evidence fixtures only: no production routes, storage, or providers."""
from dataclasses import FrozenInstanceError, replace

import unittest

from w1.models import (
    BoundaryObservation, CompletionState, Decoding, Evidence, Exclusion, InventoryEntry,
    Kind, Literal, MatchDecision, MatchRecord, Obligation, ProofReferences,
    Region, RegionMapping, RunCoverage, RunSnapshotIdentity, Selection,
    StageCompletion, StageDeclaration, StageIdentity, Status, SubmissionEvent,
    Transformation,
)
from w1.reconcile import evaluate_match, validate_record_structure
from w1.snapshot import artifact, create_snapshot, digest, source_bytes, source_text


def fixture(*contents, final=None, spans=None, extra_obligations=(), extra_artifacts=(), operation="concatenate"):
    """Independently supply original units, explicit assembly, and final observation."""
    units = tuple(source_text(f"u{i}", "Same.sol", i, text) for i, text in enumerate(contents))
    regions = tuple(Region(u.decoded.artifact_id, 0, len(u.decoded.text)) for u in units)
    selection = Selection("selection", regions, "confirmed-before-transform")
    inventory = tuple(InventoryEntry(u.unit_id + ":entry", u.path, u.order, u.unit_id, "received", None) for u in units)
    snapshot = create_snapshot(SubmissionEvent("submission-1", "exact-source-fields", "revision-1"),
                               units, inventory, selection, ())
    stage = StageIdentity("Standard", "audit", "1", "attempt-1", "analyst-1", "read declared source")
    obligations = tuple(Obligation(f"read-{i}", Kind.SOURCE, r, True, "available", True, None, None)
                        for i, r in enumerate(regions)) + extra_obligations
    declaration = StageDeclaration("declaration-1", "run-1", snapshot.digest, stage, obligations, True, "admission-proof", (stage,))
    if final is None:
        final = "".join(contents)
    output = artifact("final-input", final)
    if spans is None:
        offset, mappings = 0, []
        for r in regions:
            mappings.append(RegionMapping(r, Region(output.artifact_id, offset, offset + r.end)))
            offset += r.end
    else:
        mappings = [RegionMapping(Region(units[i].decoded.artifact_id, start, end),
                                  Region(output.artifact_id, target, target + end - start))
                    for i, start, end, target in spans]
    event = Transformation("assembly", 0, operation, tuple(u.decoded.artifact_id for u in units),
                           output.artifact_id, tuple(mappings), (), "assembler", "assembly-observation")
    boundary = BoundaryObservation("boundary-1", "run-1", snapshot.digest, stage, output.artifact_id,
                                   "final", True, True, "controlled-test-observer", "actual-final-capture")
    provenance = ProofReferences((snapshot.digest, event.event_id, boundary.observation_id))
    coverage = ProofReferences((declaration.declaration_id, boundary.observation_id))
    completion = StageCompletion("run-1", stage, boundary.observation_id, "result-1", CompletionState.COMPLETE,
                                 "attributable-analysis-completion")
    run = RunCoverage((stage,), ((stage, "record-1"),), (completion,))
    record = MatchRecord(RunSnapshotIdentity("run-1", snapshot, "approved-recorded:37066ca5794413d9f677e4855996be1c83a974c608fb4fa99871b513264c0205"),
                         selection, (event,), (), declaration, stage, boundary, provenance, coverage,
                         MatchDecision(Status.MATCH, ("candidate to be checked",), (boundary.observation_id,)), run)
    evidence = Evidence(snapshot, declaration, tuple(u.decoded for u in units) + extra_artifacts + (output,),
                        boundary, (event,), provenance, coverage, run.record_refs, run.completions)
    return record, evidence


def codes(result):
    return {b.code for b in result.decision.blockers}


class W1EvidenceTests(unittest.TestCase):
    def test_tail_omission_despite_valid_prefix_digest(self):
        record, evidence = fixture("prefixTAIL", final="prefix", spans=((0, 0, 6, 0),))
        assert evidence.artifacts[-1].digest == digest("prefix")
        result = evaluate_match(record, evidence)
        assert result.provenance.status == Status.MATCH
        assert result.coverage.status == result.decision.status == Status.MISMATCH
        loss = next(b for b in result.coverage.blockers if b.proven_loss)
        assert loss.region == Region("u0:text", 6, 10)


    def test_duplicate_filenames_different_content_are_distinct(self):
        record, evidence = fixture("first", "SECOND")
        assert evidence.snapshot.units[0].path == evidence.snapshot.units[1].path
        assert evidence.snapshot.units[0].original_digest != evidence.snapshot.units[1].original_digest
        assert evaluate_match(record, evidence).decision.status == Status.MATCH
        # Reusing the first file in the second file's mapping cannot pass by filename.
        event = evidence.transformations[0]
        changed = replace(event.mappings[1], source=Region("u0:text", 0, 5))
        event = replace(event, mappings=(event.mappings[0], changed))
        result = evaluate_match(replace(record, ordered_transformations=(event,)), replace(evidence, transformations=(event,)))
        assert result.decision.status == Status.INCONCLUSIVE


    def test_missing_context_despite_preserved_source(self):
        context = artifact("compiler-settings", "optimizer=true")
        obligation = Obligation("settings", Kind.CONTEXT, Region(context.artifact_id, 0, len(context.text)),
                                True, "available", True, None, None)
        record, evidence = fixture("source", extra_obligations=(obligation,), extra_artifacts=(context,))
        result = evaluate_match(record, evidence)
        assert result.provenance.status == Status.MATCH
        assert result.decision.status == Status.MISMATCH
        assert any(b.obligation_id == "settings" and b.proven_loss for b in result.coverage.blockers)


    def test_unsupported_populated_fields_are_not_proof(self):
        record, evidence = fixture("source")
        record = replace(record, provenance=ProofReferences(("looks-valid-but-unsupported",)))
        assert evaluate_match(record, evidence).decision.status == Status.INCONCLUSIVE
        record, evidence = fixture("source")
        record = replace(record, match_status=MatchDecision(Status.MATCH, ("asserted",), ("fabricated-evidence",)))
        assert "unsupported-decision-evidence" in codes(evaluate_match(record, evidence))


    def test_prepared_prompt_cannot_substitute_for_final_input(self):
        record, evidence = fixture("source")
        earlier = replace(evidence.boundary, point="prepared-prompt", after_controlled_limits=False)
        result = evaluate_match(replace(record, final_analyzer_input=earlier), replace(evidence, boundary=earlier))
        assert result.decision.status == Status.INCONCLUSIVE
        assert "unproven-final-boundary" in codes(result)


    def test_summary_cannot_replace_required_source_reading(self):
        record, evidence = fixture("contract Source { function required() external {} }", final="summary: contract",
                                   spans=(), operation="summarize")
        result = evaluate_match(record, evidence)
        assert result.decision.status == Status.INCONCLUSIVE
        assert "unsupported-transformation" in codes(result)
        assert "unknown-preservation" in codes(result)


    def test_missing_downstream_record_does_not_inherit_upstream_match(self):
        record, evidence = fixture("source")
        downstream = replace(record.stage_identity, stage="report-validation", duty="validate report")
        record = replace(record, required_stage_coverage=replace(record.required_stage_coverage,
                                                               required_stages=(record.stage_identity, downstream)))
        declaration = replace(evidence.declaration, required_stages=(record.stage_identity, downstream))
        record = replace(record, required_context=declaration)
        evidence = replace(evidence, declaration=declaration)
        result = evaluate_match(record, evidence)
        assert result.provenance.status == result.coverage.status == Status.MATCH
        assert result.decision.status == Status.INCONCLUSIVE
        assert "missing-stage-record" in codes(result)
        assert any(b.code == "missing-completion" for b in result.run_blockers)


    def test_modified_source_after_snapshot_creation(self):
        record, evidence = fixture("source")
        unit = evidence.snapshot.units[0]
        changed = replace(unit, original="edited")
        altered_snapshot = replace(evidence.snapshot, units=(changed,))
        result = evaluate_match(record, replace(evidence, snapshot=altered_snapshot))
        assert result.decision.status == Status.INCONCLUSIVE
        assert "snapshot-integrity" in codes(result)
        altered_artifact = replace(evidence.artifacts[0], text="edited")
        assert evaluate_match(record, replace(evidence, artifacts=(altered_artifact,) + evidence.artifacts[1:])).decision.status != Status.MATCH


    def test_correct_multifile_concatenation_has_independent_mapping_reconciliation(self):
        record, evidence = fixture("one\r\n", "\ufefftwo\n")
        result = evaluate_match(record, evidence)
        assert result.provenance.status == result.coverage.status == result.decision.status == Status.MATCH
        assert not result.run_blockers
        assert len(evidence.transformations[0].mappings) == 2


    def test_match_accompanied_by_failed_stage_completion(self):
        record, evidence = fixture("source")
        failed = replace(evidence.completions[0], state=CompletionState.FAILED, result_ref=None)
        record = replace(record, required_stage_coverage=replace(record.required_stage_coverage, completions=(failed,)))
        result = evaluate_match(record, replace(evidence, completions=(failed,)))
        assert result.decision.status == Status.MATCH
        assert result.stage_completion.state == CompletionState.FAILED
        assert any(b.code == "incomplete-stage" for b in result.run_blockers)


    def test_loss_and_unknown_obligations_keep_both_blockers(self):
        unknown = Obligation("unknown-context", Kind.CONTEXT, None, True, None, None, None, None)
        record, evidence = fixture("prefixTAIL", final="prefix", spans=((0, 0, 6, 0),), extra_obligations=(unknown,))
        result = evaluate_match(record, evidence)
        assert result.decision.status == Status.MISMATCH
        assert "required-loss" in codes(result) and "unknown-required-material" in codes(result)


    def test_snapshot_identity_distinguishes_events_order_and_text_details(self):
        record, _ = fixture("a\r\n", "\ufeff b ")
        snap = record.identity.snapshot
        other_event = create_snapshot(replace(snap.event, event_id="submission-2"), snap.units,
                                      snap.inventory, snap.selection, snap.exclusions)
        assert other_event.digest != snap.digest
        assert digest("a\n") != digest("a\r\n")
        assert digest("x") != digest(" x") != digest("x ")
        assert digest("\ufeffx") != digest("x")
        assert digest(b"x") != digest("x")
        with self.assertRaises(ValueError):
            create_snapshot(snap.event, tuple(reversed(snap.units)), snap.inventory, snap.selection, ())


    def test_strict_decoding_and_original_identity_are_separate(self):
        unit = source_bytes("u", "X.sol", 0, b"\xef\xbb\xbfline\r\n")
        assert unit.decoded.text == "\ufeffline\r\n"
        assert unit.original_digest != unit.decoded.digest
        assert unit.decoding == Decoding("utf-8", "strict", "decode", True)
        with self.assertRaises(UnicodeDecodeError):
            source_bytes("u", "X.sol", 0, b"\xff")
        with self.assertRaises(ValueError):
            source_bytes("u", "X.sol", 0, b"\xef\xbb\xbfx", "utf-8-sig")


    def test_forged_replacement_decoding_is_unproven(self):
        record, evidence = fixture("source")
        unit = evidence.snapshot.units[0]
        changed = replace(unit, decoding=replace(unit.decoding, errors="replace"))
        altered = replace(evidence.snapshot, units=(changed,))
        assert "snapshot-integrity" in codes(evaluate_match(record, replace(evidence, snapshot=altered)))


    def test_unknown_and_empty_fields_cannot_default_to_success(self):
        record, evidence = fixture("source")
        unknown = replace(record, ordered_transformations=None, exclusions_truncation=None,
                          final_analyzer_input=None, provenance=ProofReferences(None))
        assert validate_record_structure(unknown).status == Status.INCONCLUSIVE
        assert evaluate_match(unknown, evidence).decision.status == Status.INCONCLUSIVE
        with self.assertRaises(ValueError):
            SubmissionEvent("", None, None)
        with self.assertRaises(TypeError):
            Selection("selection", [], "confirmation")
        with self.assertRaises(FrozenInstanceError):
            record.stage_identity.stage = "different"


    def test_uncertain_downstream_handling_and_attempt_reuse_block_match(self):
        record, evidence = fixture("source")
        boundary = replace(evidence.boundary, downstream_preserved=None)
        assert evaluate_match(replace(record, final_analyzer_input=boundary), replace(evidence, boundary=boundary)).decision.status == Status.INCONCLUSIVE
        boundary = replace(evidence.boundary, stage=replace(record.stage_identity, attempt="another-attempt"))
        assert evaluate_match(replace(record, final_analyzer_input=boundary), replace(evidence, boundary=boundary)).decision.status == Status.INCONCLUSIVE


    def test_text_segments_do_not_prove_relationship_analysis(self):
        relation = artifact("relationship", "A imports B")
        obligation = Obligation("relationship-duty", Kind.RELATIONSHIP, Region("relationship", 0, 11),
                                True, "available", True, None, "analyze relationship")
        record, evidence = fixture("A", "B", extra_artifacts=(relation,), extra_obligations=(obligation,))
        result = evaluate_match(record, evidence)
        assert result.decision.status == Status.INCONCLUSIVE
        assert "unsupported-role-proof" in codes(result)


    def test_exact_copy_is_verified_from_content(self):
        record, evidence = fixture("source", operation="exact-copy")
        assert evaluate_match(record, evidence).decision.status == Status.MATCH
        output = artifact("final-input", "sourcE")
        bad = replace(evidence, artifacts=evidence.artifacts[:-1] + (output,))
        assert evaluate_match(record, bad).decision.status == Status.INCONCLUSIVE


    def test_final_literals_are_checked_and_source_maps_survive_wrappers(self):
        record, evidence = fixture("source", final="[source]", spans=((0, 0, 6, 1),))
        event = replace(evidence.transformations[0], literals=(Literal(Region("final-input", 0, 1), "["),
                                                              Literal(Region("final-input", 7, 8), "]")))
        result = evaluate_match(replace(record, ordered_transformations=(event,)), replace(evidence, transformations=(event,)))
        assert result.decision.status == Status.MATCH


    def test_missing_transformation_input_is_inconclusive_without_crash(self):
        record, evidence = fixture("source", operation="exact-copy")
        event = replace(evidence.transformations[0], inputs=("not-supplied",))
        result = evaluate_match(replace(record, ordered_transformations=(event,)), replace(evidence, transformations=(event,)))
        assert result.decision.status == Status.INCONCLUSIVE

    def test_roster_cannot_be_reduced_after_failure(self):
        record, evidence = fixture("source")
        downstream = replace(record.stage_identity, stage="validation")
        declaration = replace(evidence.declaration, required_stages=(record.stage_identity, downstream))
        result = evaluate_match(replace(record, required_context=declaration),
                                replace(evidence, declaration=declaration))
        assert result.decision.status == Status.INCONCLUSIVE
        assert "roster-binding" in codes(result)

    def test_unmapped_identical_literal_is_unknown_rather_than_proven_loss(self):
        record, evidence = fixture("source", spans=())
        event = replace(evidence.transformations[0], literals=(Literal(Region("final-input", 0, 6), "source"),))
        result = evaluate_match(replace(record, ordered_transformations=(event,)),
                                replace(evidence, transformations=(event,)))
        assert result.decision.status == Status.INCONCLUSIVE
        assert "unmapped-required-region" in codes(result)
        assert not any(b.proven_loss for b in result.coverage.blockers)

    def test_reordering_requires_unsupported_semantic_justification(self):
        record, evidence = fixture("first", "SECOND", final="SECONDfirst",
                                   spans=((1, 0, 6, 0), (0, 0, 5, 6)))
        result = evaluate_match(record, evidence)
        assert result.decision.status == Status.INCONCLUSIVE
        assert "unsupported-reordering" in codes(result)

    def test_multiple_transformations_reconcile_to_original_regions(self):
        record, evidence = fixture("first", "SECOND")
        first = evidence.transformations[0]
        original_output = evidence.artifacts[-1]
        final = artifact("after-adapter", original_output.text)
        event = Transformation("adapter-copy", 1, "exact-copy", (original_output.artifact_id,), final.artifact_id,
                               (RegionMapping(Region(original_output.artifact_id, 0, len(original_output.text)),
                                              Region(final.artifact_id, 0, len(final.text))),), (), "adapter", "adapter-proof")
        boundary = replace(evidence.boundary, artifact_id=final.artifact_id)
        provenance = ProofReferences(evidence.provenance.references + (event.event_id,))
        record = replace(record, ordered_transformations=(first, event), final_analyzer_input=boundary,
                         provenance=provenance)
        evidence = replace(evidence, artifacts=evidence.artifacts + (final,), boundary=boundary,
                           transformations=(first, event), provenance=provenance)
        result = evaluate_match(record, evidence)
        assert result.provenance.status == result.coverage.status == result.decision.status == Status.MATCH

    def test_blank_source_content_is_preserved_as_content_not_unknown_identity(self):
        blank = source_text("blank", "Blank.sol", 0, " \r\n\t")
        empty = source_text("empty", "Empty.sol", 0, "")
        assert blank.original == blank.decoded.text == " \r\n\t"
        assert empty.original == empty.decoded.text == ""
        assert blank.original_digest != empty.original_digest
        with self.assertRaises(TypeError):
            SubmissionEvent(None, None, None)
        with self.assertRaises(TypeError):
            ProofReferences((["mutable-nested-list"],))

    def test_populated_exclusion_requires_supporting_loss_evidence(self):
        record, evidence = fixture("source")
        exclusion = Exclusion(Region("u0:text", 0, 6), "claimed clipping", "assembly", False)
        result = evaluate_match(replace(record, exclusions_truncation=(exclusion,)), evidence)
        assert result.decision.status == Status.INCONCLUSIVE
        assert "unsupported-exclusion" in codes(result)
