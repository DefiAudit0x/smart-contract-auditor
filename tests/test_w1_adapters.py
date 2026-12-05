"""Isolated source observations and per-file Standard construction; no network."""
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
import tempfile
import unittest

from w1.adapters.archive import ZipEntryState, ZipInventory
from w1.adapters.collection import (AnalyticalSelection, CollectionExclusion, CollectionInventory,
    CollectionItem, CollectionShortfall, SelectedItem, UNMAPPED, select)
from w1.adapters.explorer import ExplorerPackage, ProxyBoundary
from w1.adapters.folder import BatchChild, BatchParent, FolderInventory, FolderSelection
from w1.adapters.github import GitHubInventory, GitHubRevision, GitHubSelection
from w1.adapters.standard import StandardRefusal, StandardRun, build_standard
from w1.context import ContextRecord
from w1.delivery import observe_final
from w1.execution import GateOutcome, observe_attempt
from w1.models import (CompletionState, Evidence, Kind, MatchDecision, MatchRecord, ProofReferences,
    Region, RegionMapping, RunCoverage, RunSnapshotIdentity, StageCompletion, Status, SubmissionEvent,
    Transformation)
from w1.outcomes import StageEvidence
from w1.snapshot import artifact, digest, source_bytes
from w1.store import AccessPolicy, DependencyCheck, LocalEvidenceStore, Purpose


class AdapterTests(unittest.TestCase):
    def unit(self, name="A.sol"):
        return source_bytes(name, name, 0, b"\xef\xbb\xbfcontract A {}\r\n")

    def inventory(self, row="K10", names=("A.sol", "B.sol"), source="folder", identity="fixture-root", shortfalls=()):
        return CollectionInventory(row, tuple(CollectionItem(n, n, n, self.unit(n).original_digest) for n in names),
                                   source, identity, "complete", None, shortfalls)

    def selection(self, inventory):
        return select(inventory, tuple(SelectedItem(i.entry_id, "explicitly included") for i in inventory.items),
                      confirmation_ref="fixture-confirmation")

    def make_run(self, row="K10", name="A.sol", selection=None, suffix="", **kwargs):
        return build_standard(row, selection=selection or self.selection(self.inventory(row)), entry_id=name,
            run_id=row + name + suffix, event=SubmissionEvent(row + name + suffix, "fixture-source", "revision"),
            unit=kwargs.pop("unit", self.unit(name)), participants=("fixture-auditor", "fixture-validator"),
            attempt_ids=("audit" + suffix, "validation" + suffix), context_obligations=((), ()),
            declaration_ref="fixture-fixed-before-work", version="fixture-v1", **kwargs)

    def test_collection_fields_stay_distinct(self):
        failure = CollectionShortfall("missing.sol", "missing file", "download failed")
        inventory = self.inventory(shortfalls=(failure,))
        choice = select(inventory, (SelectedItem("A.sol", "chosen"),),
            exclusions=(CollectionExclusion("B.sol", "user excluded before declaration"),), confirmation_ref="confirmed")
        self.assertEqual(choice.inventory.items, inventory.items)
        self.assertEqual(choice.selected, (SelectedItem("A.sol", "chosen"),))
        self.assertEqual(choice.shortfalls, (failure,))
        self.assertEqual(choice.exclusions, (CollectionExclusion("B.sol", "user excluded before declaration"),
                                            CollectionExclusion("missing.sol", "download failed", failure)))
        self.assertTrue(choice.complete_blockers)

    def test_no_silent_inventory_drop(self):
        with self.assertRaisesRegex(ValueError, "every enumerated"):
            select(self.inventory(), (SelectedItem("A.sol", "chosen"),), confirmation_ref="confirmed")

    def test_shortfall_cannot_be_removed_or_hidden(self):
        failure = CollectionShortfall("A.sol", "unreadable entry", "read failed")
        inventory = self.inventory(shortfalls=(failure,))
        with self.assertRaises(ValueError):
            AnalyticalSelection(inventory, (), (), (), "confirmation")
        choice = self.selection(inventory)
        with self.assertRaisesRegex(ValueError, "separate exclusion"):
            replace(choice, exclusions=())

    def test_immutable_and_mutable_input_refused(self):
        inv = self.inventory()
        with self.assertRaises(FrozenInstanceError):
            inv.completeness = "unknown"
        with self.assertRaises(TypeError):
            replace(inv, items=list(inv.items))
        with self.assertRaises(FrozenInstanceError):
            self.selection(inv).confirmation_ref = None

    def test_unknown_content_and_partial_enumeration_record_exclusions(self):
        inv = CollectionInventory("K11", (CollectionItem("entry", None, None, None),), "ZIP", None,
                                  "partial", "listing interrupted")
        choice = self.selection(inv)
        self.assertTrue(choice.complete_blockers)
        self.assertTrue(any(s.kind == "ambiguous identity" for s in choice.shortfalls))
        self.assertTrue(any(s.reason == "listing interrupted" for s in choice.shortfalls))
        self.assertEqual({e.shortfall for e in choice.exclusions}, set(choice.shortfalls))
        with self.assertRaises(ValueError):
            replace(inv, completeness_reason=None)

    def test_selection_membership_and_confirmation(self):
        inv = self.inventory()
        with self.assertRaises(ValueError):
            select(inv, (SelectedItem("foreign", "chosen"),), confirmation_ref="confirmed")
        with self.assertRaises(ValueError):
            select(inv, (SelectedItem("A.sol", "chosen"),) * 2, confirmation_ref="confirmed")
        self.assertTrue(replace(self.selection(inv), confirmation_ref=None).complete_blockers)

    def github(self, sha="supplied-immutable-commit"):
        rev = GitHubRevision("fixture-owner", "fixture-repo", "main", sha)
        inv = GitHubInventory(rev, self.inventory("K04", source="GitHub", identity=rev.identity))
        return GitHubSelection(inv, self.selection(inv.inventory))

    def test_github_unpinned_blocks_complete(self):
        choice = self.github(None)
        self.assertFalse(choice.inventory.revision.pinned)
        self.assertIn("GitHub revision unpinned", choice.complete_blockers)
        self.assertIsNone(choice.selection.profile)

    def test_github_revision_change_is_sticky_invalidation(self):
        original = self.github()
        changed = original.observe_revision(replace(original.inventory.revision, commit_sha="another-supplied-commit"))
        self.assertIsNone(original.invalidation_reason)
        self.assertEqual(changed.inventory, original.inventory)
        self.assertEqual(changed.selection, original.selection)
        self.assertIn("invalidated", changed.invalidation_reason)
        self.assertTrue(changed.complete_blockers)
        self.assertIs(changed.observe_revision(original.inventory.revision), changed)

    def test_github_never_mixes_revision_inventories(self):
        first, second = self.github(), self.github("second-supplied-commit")
        with self.assertRaises(ValueError):
            GitHubSelection(first.inventory, second.selection)
        with self.assertRaises(ValueError):
            replace(first.inventory, revision=second.inventory.revision)
        with self.assertRaises(ValueError):
            replace(first, observed_revision=second.inventory.revision)

    def zip(self, entries, **kwargs):
        return ZipInventory("K11", "fixture-archive-digest", entries, "complete", None,
                            kwargs.get("state", "opened"), kwargs.get("reason"))

    def test_zip_duplicates_preserve_both_occurrences_and_ambiguity(self):
        entries = (ZipEntryState("first", "A.sol", "one", "digest-one", "extracted"),
                   ZipEntryState("second", "./A.sol", "two", "digest-two", "extracted"))
        inv = self.zip(entries)
        self.assertEqual(len(inv.inventory.items), 2)
        self.assertEqual(inv.ambiguities[0].entry_ids, ("first", "second"))
        choice = self.selection(inv.inventory)
        self.assertEqual({s.entry_id for s in choice.shortfalls}, {"first", "second"})
        self.assertTrue(inv.complete_blockers)

    def test_zip_duplicate_artifact_ids_different_names(self):
        inv = self.zip((ZipEntryState("a", "A.sol", "same", "d", "extracted"),
                        ZipEntryState("b", "B.sol", "same", "d", "extracted")))
        self.assertTrue(any(a.claimed_identity == "same" for a in inv.ambiguities))
        self.assertTrue(inv.complete_blockers)

    def test_zip_unsupported_unreadable_and_present_are_explicit(self):
        entries = tuple(ZipEntryState(str(i), str(i), str(i), "digest", state, reason)
                        for i, (state, reason) in enumerate((("unsupported entry", "symlink unsupported"),
                        ("unreadable", "CRC failed"), ("present", None), ("rejected container", "nested container rejected"))))
        choice = self.selection(self.zip(entries).inventory)
        self.assertEqual({s.entry_id for s in choice.shortfalls}, {"0", "1", "2", "3"})
        self.assertEqual(len(choice.exclusions), 4)
        self.assertTrue(choice.complete_blockers)

    def test_zip_rejected_empty_container_cannot_look_complete(self):
        inv = self.zip((), state="rejected container", reason="container rejected by caller")
        choice = self.selection(inv.inventory)
        self.assertTrue(choice.complete_blockers)
        self.assertEqual(choice.exclusions[0].shortfall.kind, "rejected container")

    def test_zip_unknown_or_unsafe_identity_is_ambiguous(self):
        for path in (None, "../A.sol", "/A.sol", "dir\\A.sol"):
            with self.subTest(path=path):
                inv = self.zip((ZipEntryState("entry", path, None, None, "unreadable", "identity unavailable"),))
                self.assertTrue(inv.ambiguities)
                self.assertTrue(inv.complete_blockers)

    def test_folder_root_and_selection_are_bound(self):
        inv = FolderInventory("fixture-root", self.inventory())
        selection = FolderSelection(inv, self.selection(inv.inventory))
        self.assertEqual(selection.inventory.root, "fixture-root")
        with self.assertRaises(ValueError):
            replace(inv, root="another-root")
        with self.assertRaises(ValueError):
            replace(selection, selection=self.selection(self.inventory(identity="another-root")))

    def test_batch_references_independent_child_runs_without_relationship_claim(self):
        for row in ("K10", "K11", "K15"):
            with self.subTest(row=row):
                choice = self.selection(self.inventory(row))
                children = tuple(self.make_run(row, name, choice).child_reference for name in ("A.sol", "B.sol"))
                parent = BatchParent("parent", choice, children)
                self.assertEqual(tuple(c.run_id for c in parent.children), (row + "A.sol", row + "B.sol"))
                self.assertFalse(parent.relationship_analysis)
                self.assertEqual(parent.cross_file_findings, ())
                with self.assertRaises(ValueError):
                    replace(parent, children=children[:1])
                with self.assertRaises(ValueError):
                    replace(parent, children=(children[0], replace(children[1], run_id=children[0].run_id)))

    def test_batch_selected_failed_file_requires_shortfall(self):
        failure = CollectionShortfall("B.sol", "unreadable entry", "file disappeared after discovery")
        inv = self.inventory()
        choice = select(inv, (SelectedItem("A.sol", "chosen"), SelectedItem("B.sol", "chosen")),
                        confirmation_ref="confirmed", shortfalls=(failure,))
        parent = BatchParent("parent", choice, (BatchChild("A.sol", "run-a", "snapshot-a"),))
        self.assertEqual(parent.selection.shortfalls, (failure,))
        self.assertTrue(parent.selection.complete_blockers)

    def explorer(self, row="K14", **changes):
        inv = self.inventory(row, source="Explorer", identity="supplied-package")
        package = ExplorerPackage("supplied-chain", "proxy-address", "supplied-provider", "supplied-package",
            "supplied-compiler", "supplied-version", self.selection(inv), ("A.sol", "B.sol"), "complete", None,
            ProxyBoundary("proxy-address", "implementation-address", "supplied-observation", ("implementation not retrieved",)),
            ("deployed bytecode not verified",))
        return replace(package, **changes)

    def test_explorer_records_proxy_boundary_without_bytecode_claim(self):
        package = self.explorer()
        self.assertEqual(package.proxy_boundary.proxy_address, "proxy-address")
        self.assertEqual(package.proxy_boundary.implementation_address, "implementation-address")
        self.assertFalse(package.bytecode_correspondence_verified)
        self.assertFalse(package.proxy_boundary.bytecode_correspondence_verified)
        self.assertIn("deployed bytecode not verified", package.not_verified)
        with self.assertRaises(ValueError):
            replace(package, bytecode_correspondence_verified=True)

    def test_explorer_missing_units_partial_and_unknown_identity_block(self):
        for changes in (dict(retrieved_units=("A.sol",)), dict(retrieval_completeness="partial", retrieval_reason="provider failed"),
                        dict(provider=None), dict(chain=None)):
            with self.subTest(changes=changes):
                self.assertTrue(self.explorer(**changes).complete_blockers)
        missing = self.explorer(retrieved_units=("A.sol",)).unit_selection
        self.assertTrue(any(s.entry_id == "B.sol" for s in missing.shortfalls))
        self.assertTrue(any(e.entry_id == "B.sol" and e.shortfall is not None for e in missing.exclusions))
        with self.assertRaises(ValueError):
            self.explorer(package_identity="different-package")
        with self.assertRaises(ValueError):
            self.explorer(retrieved_units=("foreign-unit",))

    def test_all_unmapped_rows_keep_none_profile_and_refuse_standard(self):
        for row in tuple("K%02d" % i for i in range(1, 10)) + ("K12",):
            with self.subTest(row=row):
                inv = self.inventory(row)
                self.assertIsNone(inv.profile)
                self.assertEqual(inv.profile_state, UNMAPPED)
                choice = self.selection(inv)
                self.assertIsNone(choice.profile)
                refusal = self.make_run(row, selection=choice)
                self.assertIsInstance(refusal, StandardRefusal)
                self.assertIsNone(refusal.profile)
                self.assertIsNone(refusal.support_variant)
                self.assertEqual(refusal.reason, UNMAPPED)
        self.assertIsNone(self.explorer("K08").unit_selection.profile)

    def test_k13_reuses_existing_service_without_construction(self):
        result = self.make_run("K13")
        self.assertIsInstance(result, StandardRefusal)
        self.assertIn("K13 reuse only", result.reason)
        self.assertIn("w1.api.W1Service", result.reason)

    def test_standard_each_file_owns_snapshot_and_declaration(self):
        runs = tuple(self.make_run(row, name) for row in ("K10", "K11", "K14", "K15") for name in ("A.sol", "B.sol"))
        self.assertTrue(all(isinstance(r, StandardRun) for r in runs))
        self.assertEqual(len({r.declaration.admission.run_id for r in runs}), 8)
        self.assertEqual(len({r.snapshot.digest for r in runs}), 8)
        self.assertEqual(len({r.declaration.identity for r in runs}), 8)
        for run in runs:
            self.assertEqual(len(run.snapshot.units), 1)
            self.assertEqual(len(run.declaration.stages), 2)
            self.assertIsNone(run.declaration.admission.support_variant)
            self.assertEqual(run.snapshot.units[0].original, self.unit().original)

    def test_standard_rejects_content_path_row_and_selection_mismatch(self):
        with self.assertRaises(ValueError):
            self.make_run(unit=source_bytes("A.sol", "A.sol", 0, b"changed source"))
        with self.assertRaises(ValueError):
            self.make_run(unit=source_bytes("A.sol", "wrong.sol", 0, self.unit().original))
        with self.assertRaises(ValueError):
            self.make_run(selection=self.selection(self.inventory("K15")))
        choice = select(self.inventory(), (SelectedItem("B.sol", "chosen"),),
                        exclusions=(CollectionExclusion("A.sol", "not selected"),), confirmation_ref="confirmed")
        with self.assertRaises(ValueError):
            self.make_run(selection=choice)

    def test_collection_shortfall_refuses_standard_before_work(self):
        failure = CollectionShortfall("A.sol", "unreadable entry", "read failed")
        result = self.make_run(selection=self.selection(self.inventory(shortfalls=(failure,))))
        self.assertIsInstance(result, StandardRefusal)
        self.assertIn("read failed", result.reason)

    def test_standard_missing_evidence_stays_inconclusive_and_withheld(self):
        run = self.make_run()
        outcome = run.build_outcome(())
        self.assertFalse(outcome.complete)
        self.assertEqual(outcome.source_coverage.status, "INCONCLUSIVE")
        result = run.deliver(outcome, dependencies=DependencyCheck((), (), ()), actor="fixture-owner")
        self.assertEqual(result.disposition, "WITHHELD")
        with self.assertRaises(ValueError):
            self.make_run(name="B.sol").deliver(outcome, dependencies=DependencyCheck((), (), ()), actor="fixture-owner")

    def test_standard_phase3_evidence_and_delivery_reused(self):
        # Independent supplied boundary observations; only temporary evidence storage.
        run = self.make_run(support_variant="caller-declared-fixture-only")
        with tempfile.TemporaryDirectory(prefix="w1-adapters-") as directory:
            store = LocalEvidenceStore(Path(directory), AccessPolicy("fixture-owner", ()))
            declaration, snapshot = run.declaration, run.snapshot
            source = snapshot.units[0].decoded
            report = artifact("audit-report", "fixture audit result")
            finals = (artifact("final-audit", source.text), artifact("final-validation", source.text + report.text))
            boundaries = tuple(observe_final(observation_id="boundary-" + str(i),
                run_id=declaration.admission.run_id, snapshot_digest=snapshot.digest, stage=slot.stage,
                serialized_input=finals[i], after_controlled_limits=True, downstream_preserved=True,
                observer="fixture-observer", evidence_ref="fixture-capture-" + str(i))
                for i, slot in enumerate(declaration.stages))
            completions = tuple(StageCompletion(declaration.admission.run_id, slot.stage,
                boundaries[i].observation_id, report.artifact_id if i == 0 else "validated-report",
                CompletionState.COMPLETE, "fixture-completion-" + str(i)) for i, slot in enumerate(declaration.stages))
            coverage = RunCoverage(tuple(s.stage for s in declaration.stages),
                tuple((s.stage, "d6-" + str(i)) for i, s in enumerate(declaration.stages)), completions)
            items = []
            for i, slot in enumerate(declaration.stages):
                mappings = (RegionMapping(Region(source.artifact_id, 0, len(source.text)),
                                          Region(finals[i].artifact_id, 0, len(source.text))),)
                if i:
                    mappings += (RegionMapping(Region(report.artifact_id, 0, len(report.text)),
                                               Region(finals[i].artifact_id, len(source.text), len(finals[i].text))),)
                transform = Transformation("assembly-" + str(i), 0, "concatenate",
                    (source.artifact_id,) + ((report.artifact_id,) if i else ()), finals[i].artifact_id,
                    mappings, (), "fixture-assembler", "fixture-assembly-proof-" + str(i))
                prov = ProofReferences((snapshot.digest, transform.event_id, boundaries[i].observation_id))
                preserved = ProofReferences((slot.declaration_id, boundaries[i].observation_id))
                record = MatchRecord(RunSnapshotIdentity(declaration.admission.run_id, snapshot,
                    declaration.specification.contract_sha256), snapshot.selection, (transform,), (), slot,
                    slot.stage, boundaries[i], prov, preserved,
                    MatchDecision(Status.INCONCLUSIVE, ("pending independent reconciliation",),
                                  (boundaries[i].observation_id,)), coverage)
                evidence = Evidence(snapshot, slot, (source, report, finals[i]), boundaries[i], (transform,),
                                    prov, preserved, coverage.record_refs, completions)
                contexts = tuple(ContextRecord(declaration.admission.run_id, snapshot.digest, slot.stage, o,
                    o.kind, source.artifact_id if o.kind == Kind.SOURCE else report.artifact_id,
                    "resolved", "available", True, True, ()) for o in slot.obligations)
                attempt = observe_attempt(declaration, completions[i], executed_by=slot.stage.participant)
                dependency = store.put_record(record, actor="fixture-owner", when="fixture-time",
                    run_id=declaration.admission.run_id, attempt_id=slot.stage.attempt, purposes=(Purpose.REVIEW,))
                checked = store.check_dependencies((dependency,), identity="fixture-owner", purpose=Purpose.REVIEW)
                item = StageEvidence(attempt, record, evidence, contexts, checked)
                supporting = store.put_record(item, actor="fixture-owner", when="fixture-time",
                    run_id=declaration.admission.run_id, attempt_id=slot.stage.attempt, purposes=(Purpose.REVIEW,))
                checked = store.check_dependencies((dependency, supporting), identity="fixture-owner", purpose=Purpose.REVIEW)
                items.append(replace(item, dependencies=checked))
            gates = tuple(GateOutcome(declaration.identity, name, "passed", ("fixture-proof-" + name,), ())
                          for name in ("G0", "G1", "G2"))
            outcome = run.build_outcome(tuple(items), gates=gates, findings=("fixture finding",), report="fixture report")
            self.assertTrue(outcome.complete, outcome)
            deps = store.check_dependencies(outcome.evidence_dependencies, identity="fixture-owner", purpose=Purpose.REVIEW)
            released = run.deliver(outcome, dependencies=deps, actor="fixture-owner")
            self.assertEqual(released.disposition, "RELEASED")
            self.assertEqual(released.envelope.run_id, run.child_reference.run_id)
            self.assertIn("No W1 route acceptance, support qualification, operational approval or compliance claim",
                          released.envelope.non_claims)


if __name__ == "__main__":
    unittest.main()
