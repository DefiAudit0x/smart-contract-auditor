"""Closure leaf schemas: DEFINED_DRAFT, not adopted; 0/35, Q6 FAIL."""
import copy
import dataclasses
import unittest

from w1.lbs import canonical as c
from w1.lbs import closure_leaf_schemas as leaf
from w1.lbs.closure_schema_registry import load_registry, registry_problems

NS = "lbs:" + "a" * 64 + ":registration:test"


def seal(kind, ch):
    return c.SealRef(record_type=kind, issuer_namespace=NS, digest=ch * 64)


def idref(kind, n):
    return c.IDRef(record_type=kind, issuer_namespace=NS,
                   value=kind.lower() + ":" + str(n))


def samples():
    return {
        "AuthorityGrant": leaf.AuthorityGrant(
            grantor_namespace=NS, grantee_namespace=NS, role="admission",
            action="issue", scope_digest="b" * 64, prior_grant_ref=None,
            valid_from=10, valid_until=20, revocation_status="effective"),
        "ConsentAuthority": leaf.ConsentAuthority(
            subject_namespace=NS, dimension="work",
            scope_ref=seal("Scope", "1"), valid_from=10, valid_until=20,
            revocation_status="effective"),
        "EmergencyAuthority": leaf.EmergencyAuthority(
            subject_namespace=NS, run_ref=seal("Run", "2"),
            reason_ref=seal("Reason", "3"), valid_from=10, valid_until=20,
            revocation_status="effective"),
        "MigrationAuthority": leaf.MigrationAuthority(
            subject_namespace=NS,
            compatibility_policy_ref=seal("CompatibilityPolicy", "4"),
            valid_from=10, valid_until=20, revocation_status="effective"),
        "CompatibilityPolicy": leaf.CompatibilityPolicy(
            from_version="v1", to_version="v2", policy_digest="c" * 64,
            authority_ref=seal("MigrationAuthority", "5"),
            effective_from=10, effective_until=20),
        "LedgerEvent": leaf.LedgerEvent(
            concrete_type="NonceReservation",
            event_ref=seal("NonceReservation", "6"), sequence=2,
            occurred_at=15,
            previous_head_ref=seal("IDAllocation", "7")),
        "WorkerLease": leaf.WorkerLease(
            run_ref=seal("Run", "2"), attempt_id=idref("AttemptID", 1),
            worker_namespace=NS, authority_ref=seal("AuthorityGrant", "8"),
            fence_generation=3, issued_at=10, expires_at=20),
        "ModelAccessBlockEvent": leaf.ModelAccessBlockEvent(
            run_ref=seal("Run", "2"), attempt_id=idref("AttemptID", 1),
            authority_ref=seal("EmergencyAuthority", "9"),
            reason_ref=seal("Reason", "3"), occurred_at=15),
        "ProviderStopRequestEvent": leaf.ProviderStopRequestEvent(
            run_ref=seal("Run", "2"), attempt_id=idref("AttemptID", 1),
            provider_id="provider-1",
            authority_ref=seal("EmergencyAuthority", "9"),
            reason_ref=seal("Reason", "3"), occurred_at=15),
        "QualificationEvidence": leaf.QualificationEvidence(
            qualification_id=idref("QualificationID", 1),
            deployment_ref=seal("Deployment", "d"),
            evidence_refs=(seal("CaptureEvidence", "e"),),
            method_ref=seal("CaptureMethod", "f"), observed_at=15),
        "TrustRules": leaf.TrustRules(
            version="v1", rules_digest="1" * 64,
            authority_ref=seal("AuthorityGrant", "8"),
            effective_from=10, effective_until=20),
        "ValidityRules": leaf.ValidityRules(
            version="v1", rules_digest="2" * 64,
            authority_ref=seal("AuthorityGrant", "8"),
            effective_from=10, effective_until=20),
        "RevocationRules": leaf.RevocationRules(
            version="v1", rules_digest="3" * 64,
            authority_ref=seal("AuthorityGrant", "8"),
            effective_from=10, effective_until=20),
    }


class TestLeafSchemas(unittest.TestCase):
    def test_thirteen_defined_draft_not_adopted(self):
        self.assertEqual(len(leaf.LEAF_TYPES), 13)
        self.assertEqual(
            leaf.LEAF_SCHEMA_NAMES,
            ("AuthorityGrant", "ConsentAuthority", "EmergencyAuthority",
             "MigrationAuthority", "CompatibilityPolicy", "LedgerEvent",
             "WorkerLease", "ModelAccessBlockEvent",
             "ProviderStopRequestEvent", "QualificationEvidence",
             "TrustRules", "ValidityRules", "RevocationRules"))
        self.assertEqual(leaf.STATUS, "DEFINED_DRAFT")
        self.assertFalse(leaf.ADOPTED)
        self.assertEqual(leaf.STEPS_CLOSED, 0)
        self.assertIn("GATE FAIL", leaf.Q6)
        for cls in leaf.LEAF_TYPES:
            self.assertEqual(cls.status, "DEFINED_DRAFT")
            self.assertFalse(cls.adopted)
            self.assertTrue(dataclasses.is_dataclass(cls))

    def test_registry_defined_draft_and_valid(self):
        self.assertEqual(registry_problems(), [])
        reg = load_registry()
        self.assertEqual(reg["status"], "DESIGN_ONLY_NOT_ADOPTED")
        self.assertEqual(reg["steps_closed"], 0)
        self.assertEqual(reg["q6"], "GATE FAIL / DO NOT QUALIFY")
        self.assertEqual([x["name"] for x in reg["open_leaf_schemas"]],
                         list(leaf.LEAF_SCHEMA_NAMES))
        self.assertTrue(all(x["status"] == "DEFINED_DRAFT"
                            for x in reg["open_leaf_schemas"]))
        listed = {(t["module"], t["name"]) for t in reg["types"]}
        for cls in leaf.LEAF_TYPES:
            self.assertIn(("w1.lbs.closure_leaf_schemas", cls.__name__),
                          listed)

    def test_registry_validator_rejects_open_or_adopted_leaf(self):
        reg = copy.deepcopy(load_registry())
        reg["open_leaf_schemas"][0]["status"] = "OPEN"
        self.assertTrue(registry_problems(reg))
        reg = copy.deepcopy(load_registry())
        reg["open_leaf_schemas"] = reg["open_leaf_schemas"][:-1]
        self.assertTrue(registry_problems(reg))

    def test_round_trip_all_thirteen_exact_keys(self):
        for name, value in samples().items():
            with self.subTest(name=name):
                data = leaf.encode_leaf(value)
                self.assertEqual(data["record_type"], name)
                self.assertEqual(data["status"], "DEFINED_DRAFT")
                self.assertEqual(
                    set(data),
                    {"record_type", "status"}
                    | {f.name for f in dataclasses.fields(value)})
                self.assertEqual(leaf.decode_leaf(name, data), value)
                encode = getattr(leaf, "encode_" + name)
                decode = getattr(leaf, "decode_" + name)
                self.assertEqual(decode(encode(value)), value)

    def test_decode_fails_closed(self):
        for name, value in samples().items():
            data = leaf.encode_leaf(value)
            field = next(f.name for f in dataclasses.fields(value))
            bad = []
            extra = dict(data, surprise=1)
            bad.append(extra)
            missing = dict(data)
            del missing[field]
            bad.append(missing)
            bad.append(dict(data, record_type="Other"))
            bad.append(dict(data, status="ADOPTED"))
            bad.append(dict(data, status="OPEN"))
            for payload in bad:
                with self.subTest(name=name, payload=sorted(payload)):
                    with self.assertRaises(ValueError):
                        leaf.decode_leaf(name, payload)
        with self.assertRaises(ValueError):
            leaf.decode_leaf("Nope", {})
        with self.assertRaises(ValueError):
            leaf.decode_leaf("TrustRules", [("version", "v1")])
        with self.assertRaises(ValueError):
            leaf.encode_leaf({"record_type": "TrustRules"})

    def test_type_checks_no_coercion(self):
        data = leaf.encode_leaf(samples()["WorkerLease"])
        for mutate in (
                lambda d: d.update(fence_generation=True),
                lambda d: d.update(fence_generation="3"),
                lambda d: d.update(fence_generation=3.0),
                lambda d: d.update(fence_generation=-1),
                lambda d: d.update(worker_namespace="not-a-namespace"),
                lambda d: d["run_ref"].update(record_type="Scope"),
                lambda d: d["run_ref"].update(extra="x"),
                lambda d: d["run_ref"].update(digest="zz"),
                lambda d: d.update(attempt_id=dict(
                    d["attempt_id"], record_type="RunID")),
        ):
            payload = copy.deepcopy(data)
            mutate(payload)
            with self.assertRaises(ValueError):
                leaf.decode_leaf("WorkerLease", payload)
        # Encode side: wrong exact type / subclass-free check.
        with self.assertRaises(ValueError):
            leaf.encode_WorkerLease(samples()["TrustRules"])
        # Tuple field encodes as list; a tuple on decode is rejected.
        qe = leaf.encode_leaf(samples()["QualificationEvidence"])
        self.assertIsInstance(qe["evidence_refs"], list)
        qe["evidence_refs"] = tuple(qe["evidence_refs"])
        with self.assertRaises(ValueError):
            leaf.decode_leaf("QualificationEvidence", qe)

    def test_semantic_constraints_fail_closed(self):
        grant = leaf.encode_leaf(samples()["AuthorityGrant"])
        for mutate in (
                lambda d: d.update(role="root"),
                lambda d: d.update(revocation_status="unknown"),
                lambda d: d.update(valid_until=10),
                lambda d: d.update(scope_digest="B" * 64),
                lambda d: d.update(prior_grant_ref=dict(
                    seal("Scope", "1").__dict__)),
        ):
            payload = copy.deepcopy(grant)
            mutate(payload)
            with self.assertRaises(ValueError):
                leaf.decode_leaf("AuthorityGrant", payload)
        policy = leaf.encode_leaf(samples()["CompatibilityPolicy"])
        policy["to_version"] = policy["from_version"]
        with self.assertRaises(ValueError):
            leaf.decode_leaf("CompatibilityPolicy", policy)

    def test_ledger_event_concrete_type_tagging(self):
        value = samples()["LedgerEvent"]
        data = leaf.encode_leaf(value)
        self.assertEqual(data["concrete_type"], "NonceReservation")
        self.assertEqual(data["event_ref"]["record_type"],
                         "NonceReservation")
        self.assertNotIn("LedgerEvent", leaf.LEDGER_EVENT_MEMBERS)
        # Union name as concrete type, as event tag, or as previous
        # head tag: all rejected (amendment A3).
        for mutate in (
                lambda d: d.update(concrete_type="LedgerEvent"),
                lambda d: d.update(concrete_type="Scope"),
                lambda d: d["event_ref"].update(record_type="LedgerEvent"),
                lambda d: d["event_ref"].update(record_type="Registration"),
                lambda d: d["previous_head_ref"].update(
                    record_type="LedgerEvent"),
                lambda d: d.update(sequence=1),  # prev head must be null
                lambda d: d.update(previous_head_ref=None),  # seq 2
                lambda d: d.update(sequence=0),
        ):
            payload = copy.deepcopy(data)
            mutate(payload)
            with self.assertRaises(ValueError):
                leaf.decode_leaf("LedgerEvent", payload)
        genesis = leaf.LedgerEvent(
            concrete_type="IDAllocation",
            event_ref=seal("IDAllocation", "7"), sequence=1,
            occurred_at=10, previous_head_ref=None)
        self.assertEqual(
            leaf.decode_LedgerEvent(leaf.encode_LedgerEvent(genesis)),
            genesis)
        with self.assertRaises(ValueError):
            leaf.LedgerEvent(
                concrete_type="LedgerEvent",
                event_ref=seal("LedgerEvent", "6"), sequence=1,
                occurred_at=10, previous_head_ref=None)


if __name__ == "__main__":
    unittest.main()
