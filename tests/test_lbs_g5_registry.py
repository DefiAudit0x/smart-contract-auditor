"""G5 schema-registry tests: artifact drift, canonical round-trips, domain negatives.

Synthetic fixtures only: SealRef/IDRef digests and the signature port are
deterministic test doubles (NOT Ed25519, no keys, no authority appointed),
following the pattern of tests/test_lbs_stage3a.py. These tests establish
only that the included types encode/decode canonically and that the listed
out-of-domain values are rejected by w1/lbs/canonical.py at this commit.
"""
import copy
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from w1.lbs import canonical as c

ROOT = Path(__file__).resolve().parent.parent
ARTIFACT = ROOT / "w1/lbs/schema_registry.json"
GENERATOR = ROOT / "scripts/generate_lbs_schema_registry.py"

NS = "lbs:" + "a" * 64 + ":registration:test"
PARTY_NS = "lbs:" + "a" * 64 + ":sealing:test"
U_MAX = 2**63 - 1
FINGERPRINT_DOMAIN = "LBS-CONSOLIDATED-DRAFT/v1/source-bytes\x00"


def seal(kind, ns=NS):
    return c.SealRef(record_type=kind, issuer_namespace=ns,
                     digest=hashlib.sha256((kind + ns).encode()).hexdigest())


def idref(kind, n=1, ns=NS):
    return c.IDRef(record_type=kind, issuer_namespace=ns, value=f"{kind.lower()}:{n}")


def blob(kind="FixtureBlob", ns=NS):
    return c.BlobRef(record_type=kind, issuer_namespace=ns, digest="b" * 64, size_bytes=8)


class FixtureSignatures:
    """Deterministic synthetic signature port for tests. NOT Ed25519."""

    def sign(self, ctx, message):
        return hashlib.sha512(ctx.issuer_namespace.encode() + message).digest()

    def verify(self, ctx, message, signature):
        if signature != self.sign(ctx, message):
            raise ValueError("fixture authentication failure")


def context(ns=NS):
    return c.SigningContext(issuer_namespace=ns, role_key_id="synthetic-fixture-no-key",
                            authority_ref=seal("AuthorityGrant", ns), policy_digest="c" * 64)


FIXTURE_ARTIFACT = c.DeclaredArtifact(artifact_id="Fixture.sol", size_bytes=10,
                              encoding=c.ENCODING, source_fingerprint="d" * 64)
REG_FULL = c.Region(artifact_id="Fixture.sol", start=0, end=10)
REG_A = c.Region(artifact_id="Fixture.sol", start=0, end=4)
REG_B = c.Region(artifact_id="Fixture.sol", start=4, end=10)
DUTY_REF = seal("DutyTerms")
IDENTITY = c.RunIdentity(registration_authority=NS, run_id=idref("RunID", 1))


def _plans(admitted, stage_ids=("audit", "validation"), upstream=True):
    def src(regions):
        return tuple(c.Obligation(obligation_ref=DUTY_REF, kind="source",
                                  region=r, producing_stage=None) for r in regions)
    plan1 = c.StagePlan(stage_id=stage_ids[0], duty_ref=DUTY_REF, obligations=src(admitted))
    plan2_obs = src(admitted)
    if upstream:
        plan2_obs += (c.Obligation(obligation_ref=DUTY_REF, kind="upstream",
                                   region=None, producing_stage=stage_ids[0]),)
    plan2 = c.StagePlan(stage_id=stage_ids[1], duty_ref=DUTY_REF, obligations=plan2_obs)
    return (plan1, plan2)


def _scope(admitted=(REG_A,), exclusions=(REG_B,), original=(REG_FULL,)):
    reasons = tuple(seal("Reason") for _ in exclusions)
    return c.Scope(inventory=(FIXTURE_ARTIFACT,), original_scope=original,
                   admitted_scope=admitted, exclusions=exclusions,
                   exclusion_reason_refs=reasons, plans=_plans(admitted),
                   declared_at=3, prework_ref=seal("PreworkTerms"))


def valid_instances():
    """One (or more) valid payload instance per included registry type."""
    scope = _scope()
    scope_full = _scope(admitted=(REG_FULL,), exclusions=(), original=(REG_FULL,))
    return {
        "IDRef": [idref("RunID", 1), idref("RegistrationID", 7)],
        "SealRef": [seal("Scope")],
        "BlobRef": [blob()],
        "RunIdentity": [IDENTITY],
        "DeclaredArtifact": [
            FIXTURE_ARTIFACT,
            c.DeclaredArtifact(artifact_id="Max.sol", size_bytes=U_MAX,
                               encoding=c.ENCODING, source_fingerprint="d" * 64),
        ],
        "Region": [REG_FULL, c.Region(artifact_id="Fixture.sol", start=0, end=1)],
        "Obligation": [
            c.Obligation(obligation_ref=DUTY_REF, kind="source", region=REG_A, producing_stage=None),
            c.Obligation(obligation_ref=DUTY_REF, kind="upstream", region=None, producing_stage="audit"),
            c.Obligation(obligation_ref=DUTY_REF, kind="context", region=None, producing_stage=None),
        ],
        "StagePlan": [_plans((REG_A,))[1]],
        "Allocation": [c.Allocation(allocated_id=idref("RunID", 1),
                                    purpose="fixture run id", subject_namespace=NS)],
        "Reason": [c.Reason(reason_code="fixture-reason", explanation="fixture explanation")],
        "DutyTerms": [c.DutyTerms(duty_id="fixture-duty", instructions="owner-declared duty",
                                  completion_criteria=("fixture completion",),
                                  context_policy="fixture context required")],
        "PreworkTerms": [c.PreworkTerms(
            terms_id="fixture-terms", service="fixture", variant="fixture-single-sol",
            limitations="fixture limitations", requested_scope=(REG_FULL,),
            requested_plans=_plans((REG_A,)), scope_election_text="elect scope",
            profile_election_text="elect profile")],
        "Scope": [scope, scope_full],
        "IDAllocation": [c.IDAllocation(allocations=(
            c.Allocation(allocated_id=idref("RunID", 1), purpose="fixture run id", subject_namespace=NS),
            c.Allocation(allocated_id=idref("RegistrationID", 1), purpose="fixture registration id", subject_namespace=NS),
        ))],
        "NonceReservation": [c.NonceReservation(identity=IDENTITY,
                                                registration_id_ref=idref("RegistrationID", 1),
                                                seal_nonce="e" * 64)],
        "SourceCommitment": [c.SourceCommitment(
            identity=IDENTITY, registration_id_ref=idref("RegistrationID", 1),
            snapshot_id="fixture-snapshot", scope_ref=seal("Scope"), artifacts=(FIXTURE_ARTIFACT,),
            total_size_bytes=10, encoding=c.ENCODING, fingerprint_algorithm="sha256",
            fingerprint_domain=FINGERPRINT_DOMAIN, seal_nonce="e" * 64)],
        "Run": [c.Run(run_id=idref("RunID", 1), registration_authority=NS,
                     registration_id_ref=idref("RegistrationID", 1),
                     source_commitment=seal("SourceCommitment"), scope_ref=seal("Scope"),
                     stage_roster=("audit", "validation"), seal_nonce="e" * 64)],
        "SealingComponentAuthorization": [c.SealingComponentAuthorization(
            party_id="fixture-party", component_id="fixture-component", component_version="1.0",
            code_hash="a" * 64, config_hash="b" * 64, allowed_operations=c.OPERATIONS,
            effective_from=0, expires_at=1000, review_refs=(blob(),))],
        "IdentityAttestation": [c.IdentityAttestation(
            identity=IDENTITY, registration_id_ref=idref("RegistrationID", 1),
            run_ref=seal("Run"), commitment_ref=seal("SourceCommitment"),
            snapshot_id="fixture-snapshot", scope_ref=seal("Scope"),
            party_id="fixture-party", component_id="fixture-component", component_version="1.0",
            code_hash="a" * 64, config_hash="b" * 64,
            component_authority_ref=seal("SealingComponentAuthorization"),
            operations=c.OPERATIONS, acquired_at=3, sealed_at=3,
            local_snapshot_evidence_ref=blob(),
            isolation_evidence_refs=(blob("FixtureIsolation"),))],
        "Registration": [c.Registration(
            registration_id=idref("RegistrationID", 1), identity=IDENTITY,
            allocation_ref=seal("IDAllocation"), nonce_reservation_ref=seal("NonceReservation"),
            run_ref=seal("Run"), commitment_ref=seal("SourceCommitment"), scope_ref=seal("Scope"),
            source_holder_id="fixture-holder", sealing_party_id="fixture-party",
            component_id="fixture-component", component_version="1.0",
            code_hash="a" * 64, config_hash="b" * 64,
            component_authority_ref=seal("SealingComponentAuthorization"),
            attestation_ref=seal("IdentityAttestation"), registered_at=6)],
        "RecomputeCheck": [c.RecomputeCheck(
            attestation_ref=seal("IdentityAttestation"), commitment_ref=seal("SourceCommitment"),
            run_ref=seal("Run"), component_authority_ref=seal("SealingComponentAuthorization"),
            checked_at=7, matched=True, evidence_refs=(blob(),))],
    }


def _load_generator():
    spec = importlib.util.spec_from_file_location("g5_registry_generator", GENERATOR)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RegistryArtifactTests(unittest.TestCase):
    def test_artifact_matches_generated_bytes(self):
        gen = _load_generator()
        self.assertEqual(gen.registry_bytes(), ARTIFACT.read_bytes())

    def test_artifact_content_is_generated_registry(self):
        gen = _load_generator()
        committed = json.loads(ARTIFACT.read_text(encoding="utf-8"))
        self.assertEqual(committed, gen.build_registry())

    def test_check_cli_passes_on_committed_artifact(self):
        proc = subprocess.run([sys.executable, str(GENERATOR), "--check"],
                              cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_check_cli_fails_nonzero_on_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            tampered = Path(tmp) / "schema_registry.json"
            tampered.write_bytes(ARTIFACT.read_bytes().replace(b'"Reason"', b'"Reasom"', 1))
            proc = subprocess.run([sys.executable, str(GENERATOR), "--check",
                                   "--artifact", str(tampered)],
                                  cwd=ROOT, capture_output=True, text=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("drift", proc.stderr)

    def test_check_cli_fails_nonzero_on_missing_artifact(self):
        proc = subprocess.run([sys.executable, str(GENERATOR), "--check",
                               "--artifact", str(ROOT / "w1/lbs/no-such-registry.json")],
                              cwd=ROOT, capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)

    def test_registry_type_inventory_and_prefixes(self):
        committed = json.loads(ARTIFACT.read_text(encoding="utf-8"))
        by_name = {t["name"]: t for t in committed["types"]}
        pure = {"IDRef", "SealRef", "BlobRef", "RunIdentity", "DeclaredArtifact",
                "Region", "Obligation", "StagePlan", "Allocation"}
        signed = {t.__name__ for t in c.SIGNED_TYPES}
        events = {t.__name__ for t in c.EVENT_TYPES}
        self.assertEqual(set(by_name), pure | signed)
        for name in pure:
            self.assertEqual(by_name[name]["kind"], "pure-value")
            self.assertIsNone(by_name[name]["prefixes"])
        for name in signed:
            self.assertEqual(by_name[name]["kind"], "signed-E" if name in events else "signed-B")
            self.assertEqual(by_name[name]["prefixes"]["seal"], c.PREFIX.decode() + "seal/" + name)
            self.assertEqual(by_name[name]["prefixes"]["signature"],
                             c.PREFIX.decode() + "signature/" + name)
        for entry in committed["types"]:
            self.assertTrue(entry["fields"], entry["name"])
            self.assertEqual(entry["spec_section"], _load_generator().SPEC_SECTION[entry["name"]])

    def test_registry_constants_and_envelope(self):
        committed = json.loads(ARTIFACT.read_text(encoding="utf-8"))
        self.assertEqual(committed["constants"]["schema_version"], c.SCHEMA_VERSION)
        self.assertEqual(committed["constants"]["codec"], c.CODEC)
        self.assertEqual(committed["constants"]["prefix"], c.PREFIX.decode())
        self.assertEqual(committed["constants"]["operations"], list(c.OPERATIONS))
        self.assertEqual(committed["constants"]["limitation_sha256"],
                         hashlib.sha256(c.A3_LIMITATION.encode()).hexdigest())
        env = committed["envelope"]
        self.assertEqual(set(env["storage_fields"]), {"codec", "core", "signature", "seal"})
        self.assertEqual(env["fixed_core_markers"]["schema_version"], c.SCHEMA_VERSION)
        self.assertEqual(env["fixed_core_markers"]["limitation"], c.A3_LIMITATION)
        self.assertEqual(set(env["b_core_fields"]) | set(env["e_core_extra_fields"]),
                         set(env["b_core_fields"]) | {"event_id", "occurred_at",
                                                      "sequence", "previous_head_ref"})

    def test_excluded_types_are_explicit_and_disjoint(self):
        committed = json.loads(ARTIFACT.read_text(encoding="utf-8"))
        included = {t["name"] for t in committed["types"]}
        excluded = {e["name"]: e for e in committed["excluded"]}
        self.assertFalse(included & set(excluded))
        for name in ("RoleKeyEvent", "Deployment", "ObserverAuthority", "Admission",
                     "ConsentDecision", "BindingObservation", "SourceReceipt",
                     "ReconciliationEvent", "AuthorityGrant", "LedgerEvent",
                     "SigningContext"):
            self.assertIn(name, excluded)
            self.assertTrue(excluded[name]["reason"])


class RoundTripTests(unittest.TestCase):
    def test_payload_round_trip_all_types(self):
        valid = valid_instances()
        self.assertEqual(set(valid), {t["name"] for t in json.loads(ARTIFACT.read_text())["types"]})
        for type_name, instances in valid.items():
            cls = type(instances[0])
            for obj in instances:
                with self.subTest(type=type_name):
                    raw = c.canonical_json(obj)
                    decoded = c.decode_value(cls, json.loads(raw))
                    self.assertEqual(decoded, obj)
                    self.assertEqual(c.canonical_json(decoded), raw)
                    self.assertEqual(c.primitive(decoded), c.primitive(obj))

    def test_envelope_round_trip_directly_issuable_types(self):
        valid = valid_instances()
        ctx, sig = context(), FixtureSignatures()
        cases = [
            valid["Reason"][0], valid["DutyTerms"][0], valid["PreworkTerms"][0],
            valid["Scope"][0], valid["RecomputeCheck"][0],
        ]
        for obj in cases:
            with self.subTest(type=type(obj).__name__):
                record = ctx.issue(obj, sig)
                read_back, payload = c.read_record(record.encoded, ctx, sig)
                self.assertEqual(payload, obj)
                self.assertEqual(read_back.encoded, record.encoded)
        # SealingComponentAuthorization is signed-E and directly issuable.
        auth = valid["SealingComponentAuthorization"][0]
        record = ctx.issue(auth, sig, event=dict(
            event_id=idref("SealingComponentAuthorizationID", 1), occurred_at=1,
            sequence=1, previous_head_ref=seal("IDAllocation")))
        read_back, payload = c.read_record(record.encoded, ctx, sig)
        self.assertEqual(payload, auth)
        self.assertEqual(read_back.encoded, record.encoded)

    def test_envelope_tampering_rejected(self):
        ctx, sig = context(), FixtureSignatures()
        obj = valid_instances()["Reason"][0]
        record = ctx.issue(obj, sig)
        env = json.loads(record.encoded)

        def mutated(mutate):
            clone = copy.deepcopy(env)
            mutate(clone)
            return c.canonical_json(clone)

        cases = {
            "seal digest flipped": lambda e: e["seal"].update(
                digest=("0" if e["seal"]["digest"][0] != "0" else "1") + e["seal"]["digest"][1:]),
            "unknown payload field": lambda e: e["core"]["payload"].update(extra="x"),
            "missing payload field": lambda e: e["core"]["payload"].pop("reason_code"),
            "unknown codec": lambda e: e.update(codec="other-codec"),
            "wrong signature algorithm": lambda e: e["signature"].update(algorithm="HS256"),
            "short signature value": lambda e: e["signature"].update(value="00"),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(ValueError):
                    c.read_record(mutated(mutate), ctx, sig)
        with self.subTest(case="noncanonical whitespace"):
            spaced = json.dumps(env, sort_keys=True).encode()
            with self.assertRaises(ValueError):
                c.read_record(spaced, ctx, sig)
        with self.subTest(case="duplicate keys"):
            with self.assertRaises(ValueError):
                c.read_record(b'{"codec":"x","codec":"y"}', ctx, sig)
        with self.subTest(case="unknown record type"):
            def rename(e):
                e["core"]["record_type"] = "NotAType"
                e["seal"]["digest"] = c.seal_digest(e["core"], e["signature"])
            with self.assertRaises(ValueError):
                c.read_record(mutated(rename), ctx, sig)

    def test_decode_exactness(self):
        valid = valid_instances()
        scope = valid["Scope"][0]
        scope_data = c.primitive(scope)

        def mutated_scope(mutate):
            data = copy.deepcopy(scope_data)
            mutate(data)
            return data

        cases = [
            lambda d: d.pop("declared_at"),
            lambda d: d.update(extra_field=1),
            lambda d: d.update(declared_at=1.5),
            lambda d: d.update(declared_at=True),
            lambda d: d.update(inventory={"not": "a list"}),
            lambda d: d["inventory"][0].update(size_bytes="10"),
            lambda d: d["prework_ref"].update(digest="Z" * 64),
            lambda d: d["prework_ref"].update(record_type="Run"),
        ]
        for mutate in cases:
            with self.subTest(case=mutate):
                with self.assertRaises(ValueError):
                    c.decode_value(c.Scope, mutated_scope(mutate))
        # JSON booleans are never 0/1 (spec 10.1).
        data = c.primitive(valid["RecomputeCheck"][0])
        data["matched"] = 1
        with self.assertRaises(ValueError):
            c.decode_value(c.RecomputeCheck, data)
        data = c.primitive(valid["RecomputeCheck"][0])
        data["matched"] = "true"
        with self.assertRaises(ValueError):
            c.decode_value(c.RecomputeCheck, data)

    def test_canonical_json_rejects_noncanonical_values(self):
        for value in ({"x": 1.5}, {"x": float("nan")}, {"x": b"raw"}, {"x": 2**63}, {"x": -1}):
            with self.subTest(value=repr(value)):
                with self.assertRaises(ValueError):
                    c.canonical_json(value)


def _negative_cases():
    v = valid_instances()
    artifact, scope, run = v["DeclaredArtifact"][0], v["Scope"][0], v["Run"][0]
    alloc = v["IDAllocation"][0]
    cases = []

    def add(name, fn):
        cases.append((name, fn))

    # U / Text / primitive domains (spec 2.1; canonical.uint).
    add("u_above_max", lambda: replace(artifact, size_bytes=2**63))
    add("u_negative", lambda: replace(artifact, size_bytes=-1))
    add("u_bool", lambda: replace(artifact, size_bytes=True))
    add("u_float", lambda: replace(artifact, size_bytes=1.5))
    add("text_empty_reason_code", lambda: replace(v["Reason"][0], reason_code=""))
    add("text_empty_explanation", lambda: replace(v["Reason"][0], explanation=""))
    add("text_surrogate", lambda: replace(v["Reason"][0], explanation="\ud800"))
    add("text_empty_duty_instructions", lambda: replace(v["DutyTerms"][0], instructions=""))
    add("text_empty_limitations", lambda: replace(v["PreworkTerms"][0], limitations=""))
    add("duty_criteria_non_text", lambda: replace(v["DutyTerms"][0], completion_criteria=(1,)))
    # Hex32.
    add("hex32_uppercase", lambda: replace(artifact, source_fingerprint="D" * 64))
    add("hex32_short", lambda: replace(artifact, source_fingerprint="d" * 63))
    add("hex32_non_hex", lambda: replace(artifact, source_fingerprint="g" * 64))
    add("hex32_seal_digest", lambda: c.SealRef(record_type="Scope", issuer_namespace=NS, digest="Z" * 64))
    add("hex32_code_hash", lambda: replace(v["Registration"][0], code_hash="Z" * 64))
    # Namespaces.
    for label, bad_ns in (
            ("missing_segments", "registration:test"),
            ("uppercase_root", "lbs:" + "A" * 64 + ":registration:test"),
            ("uppercase_role", "lbs:" + "a" * 64 + ":Registration:test"),
            ("short_root", "lbs:" + "a" * 63 + ":registration:test"),
            ("empty_principal", "lbs:" + "a" * 64 + ":registration:")):
        add(f"namespace_{label}", lambda bad_ns=bad_ns: c.IDRef(
            record_type="RunID", issuer_namespace=bad_ns, value="runid:1"))
    # Stable IDs (spec 2.1).
    add("id_counter_zero", lambda: c.IDRef(record_type="RunID", issuer_namespace=NS, value="runid:0"))
    add("id_counter_leading_zero", lambda: c.IDRef(record_type="RunID", issuer_namespace=NS, value="runid:01"))
    add("id_uppercase_value", lambda: c.IDRef(record_type="RunID", issuer_namespace=NS, value="RunID:1"))
    add("id_missing_counter", lambda: c.IDRef(record_type="RunID", issuer_namespace=NS, value="runid1"))
    add("id_extra_segment", lambda: c.IDRef(record_type="RunID", issuer_namespace=NS, value="runid:1:2"))
    add("id_wrong_kind", lambda: replace(idref("RunID", 1), kind="seal"))
    add("id_wrong_schema_version", lambda: replace(idref("RunID", 1), schema_version="other"))
    add("seal_wrong_kind", lambda: replace(seal("Scope"), kind="id"))
    add("seal_wrong_algorithm", lambda: replace(seal("Scope"), algorithm="sha512"))
    add("blob_wrong_kind", lambda: replace(blob(), kind="seal"))
    add("blob_negative_size", lambda: replace(blob(), size_bytes=-1))
    # Region / Obligation / StagePlan.
    add("region_empty", lambda: c.Region(artifact_id="Fixture.sol", start=4, end=4))
    add("region_reversed", lambda: c.Region(artifact_id="Fixture.sol", start=5, end=4))
    add("region_end_above_u", lambda: c.Region(artifact_id="Fixture.sol", start=0, end=2**63))
    add("obligation_bad_kind", lambda: replace(v["Obligation"][0], kind="bogus"))
    add("obligation_source_without_region", lambda: replace(v["Obligation"][0], region=None))
    add("obligation_source_with_producer", lambda: replace(v["Obligation"][0], producing_stage="audit"))
    add("obligation_upstream_without_producer",
        lambda: replace(v["Obligation"][1], producing_stage=None))
    add("obligation_context_with_region", lambda: replace(v["Obligation"][2], region=REG_A))
    add("obligation_wrong_duty_target", lambda: replace(v["Obligation"][0], obligation_ref=seal("Run")))
    add("stageplan_wrong_duty_target", lambda: replace(_plans((REG_A,))[0], duty_ref=seal("Run")))
    add("declared_wrong_encoding", lambda: replace(artifact, encoding="utf-8"))
    # RunIdentity.
    add("runidentity_namespace_mismatch",
        lambda: c.RunIdentity(registration_authority=PARTY_NS, run_id=idref("RunID", 1)))
    add("runidentity_wrong_id_token",
        lambda: c.RunIdentity(registration_authority=NS, run_id=idref("RegistrationID", 1)))
    # Scope domain rules (spec 2.2).
    add("scope_two_artifacts", lambda: replace(scope, inventory=(artifact, artifact)))
    add("scope_empty_inventory", lambda: replace(scope, inventory=()))
    add("scope_one_plan", lambda: replace(scope, plans=_plans((REG_A,))[:1]))
    add("scope_duplicate_stage_ids", lambda: replace(scope, plans=_plans((REG_A,), ("audit", "audit"))))
    add("scope_exclusion_reason_len_mismatch",
        lambda: replace(scope, exclusion_reason_refs=()))
    add("scope_reason_reuse", lambda: c.Scope(
        inventory=(FIXTURE_ARTIFACT,), original_scope=(REG_FULL,), admitted_scope=(),
        exclusions=(REG_A, REG_B), exclusion_reason_refs=(seal("Reason"), seal("Reason")),
        plans=_plans(()), declared_at=3, prework_ref=seal("PreworkTerms")))
    add("scope_overlapping_original", lambda: replace(scope, original_scope=(REG_FULL, REG_A)))
    add("scope_region_outside_artifact", lambda: replace(
        scope, original_scope=(c.Region(artifact_id="Fixture.sol", start=0, end=11), REG_B),
        admitted_scope=(REG_A,), exclusions=(REG_B,)))
    add("scope_region_wrong_artifact", lambda: replace(
        scope, original_scope=(c.Region(artifact_id="Other.sol", start=0, end=10),)))
    add("scope_partition_mismatch", lambda: replace(scope, exclusions=(), exclusion_reason_refs=()))
    add("scope_stage1_upstream_present", lambda: replace(scope, plans=(
        c.StagePlan(stage_id="audit", duty_ref=DUTY_REF, obligations=(
            c.Obligation(obligation_ref=DUTY_REF, kind="source", region=REG_A, producing_stage=None),
            c.Obligation(obligation_ref=DUTY_REF, kind="upstream", region=None, producing_stage="audit"))),
        _plans((REG_A,))[1])))
    add("scope_stage2_upstream_missing", lambda: replace(scope, plans=_plans((REG_A,), upstream=False)))
    add("scope_stage2_upstream_wrong_producer", lambda: replace(scope, plans=(
        _plans((REG_A,))[0],
        c.StagePlan(stage_id="validation", duty_ref=DUTY_REF, obligations=(
            c.Obligation(obligation_ref=DUTY_REF, kind="source", region=REG_A, producing_stage=None),
            c.Obligation(obligation_ref=DUTY_REF, kind="upstream", region=None, producing_stage="validation"))))))
    add("scope_stage_source_not_covering", lambda: replace(scope, plans=_plans((REG_B,))))
    add("scope_wrong_prework_target", lambda: replace(scope, prework_ref=seal("Run")))
    add("scope_wrong_reason_target", lambda: replace(scope, exclusion_reason_refs=(seal("DutyTerms"),)))
    # IDAllocation (spec 2.1: nonempty and unique).
    add("idalloc_empty", lambda: c.IDAllocation(allocations=()))
    add("idalloc_duplicate", lambda: c.IDAllocation(allocations=(
        alloc.allocations[0], alloc.allocations[0])))
    # NonceReservation / SourceCommitment / Run.
    add("nonce_bad_hex", lambda: replace(v["NonceReservation"][0], seal_nonce="zz"))
    add("nonce_wrong_registration_ref",
        lambda: replace(v["NonceReservation"][0], registration_id_ref=idref("RunID", 1)))
    add("commitment_total_mismatch", lambda: replace(v["SourceCommitment"][0], total_size_bytes=11))
    add("commitment_no_artifact", lambda: replace(
        v["SourceCommitment"][0], artifacts=(), total_size_bytes=0))
    add("commitment_wrong_encoding", lambda: replace(v["SourceCommitment"][0], encoding="utf-8"))
    add("commitment_wrong_fingerprint_algorithm",
        lambda: replace(v["SourceCommitment"][0], fingerprint_algorithm="sha512"))
    add("commitment_wrong_fingerprint_domain",
        lambda: replace(v["SourceCommitment"][0], fingerprint_domain="wrong-domain\x00"))
    add("commitment_wrong_scope_target", lambda: replace(v["SourceCommitment"][0], scope_ref=seal("Run")))
    add("run_roster_one", lambda: replace(run, stage_roster=("audit",)))
    add("run_roster_three", lambda: replace(run, stage_roster=("audit", "validation", "extra")))
    add("run_roster_duplicate", lambda: replace(run, stage_roster=("audit", "audit")))
    add("run_namespace_mismatch", lambda: replace(run, registration_authority=PARTY_NS))
    add("run_bad_nonce", lambda: replace(run, seal_nonce="E" * 64))
    add("run_wrong_commitment_target", lambda: replace(run, source_commitment=seal("Scope")))
    # SealingComponentAuthorization.
    sca = v["SealingComponentAuthorization"][0]
    add("sca_equal_interval", lambda: replace(sca, effective_from=1000))
    add("sca_reversed_interval", lambda: replace(sca, effective_from=1001))
    add("sca_operations_subset", lambda: replace(sca, allowed_operations=c.OPERATIONS[:-1]))
    add("sca_operations_reordered",
        lambda: replace(sca, allowed_operations=tuple(reversed(c.OPERATIONS))))
    add("sca_empty_review_refs", lambda: replace(sca, review_refs=()))
    add("sca_bad_code_hash", lambda: replace(sca, code_hash="Z" * 64))
    # IdentityAttestation.
    att = v["IdentityAttestation"][0]
    add("attestation_operations_wrong", lambda: replace(att, operations=c.OPERATIONS[:-1]))
    add("attestation_acquired_after_sealed", lambda: replace(att, acquired_at=4, sealed_at=3))
    add("attestation_empty_isolation", lambda: replace(att, isolation_evidence_refs=()))
    add("attestation_wrong_run_target", lambda: replace(att, run_ref=seal("Scope")))
    add("attestation_wrong_authority_target",
        lambda: replace(att, component_authority_ref=seal("Run")))
    # Registration.
    reg = v["Registration"][0]
    add("registration_wrong_allocation_target", lambda: replace(reg, allocation_ref=seal("Run")))
    add("registration_wrong_nonce_target", lambda: replace(reg, nonce_reservation_ref=seal("Run")))
    add("registration_wrong_attestation_target", lambda: replace(reg, attestation_ref=seal("Run")))
    add("registration_wrong_id_token", lambda: replace(reg, registration_id=idref("RunID", 1)))
    # RecomputeCheck (spec 4.1 pinned targets; JSON boolean strictness).
    rc = v["RecomputeCheck"][0]
    add("recompute_wrong_attestation_target", lambda: replace(rc, attestation_ref=seal("Run")))
    add("recompute_wrong_commitment_target", lambda: replace(rc, commitment_ref=seal("Run")))
    add("recompute_wrong_run_target", lambda: replace(rc, run_ref=seal("Scope")))
    add("recompute_wrong_authority_target", lambda: replace(rc, component_authority_ref=seal("Run")))
    add("recompute_matched_int", lambda: replace(rc, matched=1))
    add("recompute_matched_text", lambda: replace(rc, matched="true"))
    return cases


class NegativeDomainTests(unittest.TestCase):
    pass


for _name, _fn in _negative_cases():
    def _test(self, fn=_fn):
        with self.assertRaises(ValueError):
            fn()
    _test.__name__ = f"test_rejected_{_name}"
    setattr(NegativeDomainTests, f"test_rejected_{_name}", _test)


if __name__ == "__main__":
    unittest.main()
