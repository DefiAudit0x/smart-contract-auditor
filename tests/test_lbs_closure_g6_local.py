import unittest

from w1.lbs.closure_batch1 import ENVELOPE_DEFINITIONS
from w1.lbs.closure_batch2 import (
    ALLOWED, DENIED, AuthorityRegistry, ProducerRegistration,
    ProducerRegistry, enforce_producer, register_producer,
    revoke_producer)
from w1.lbs.closure_g6_local import (
    EVIDENCE_KIND, EXERCISE_OK, LOCAL_ONLY, build_header,
    payload_digest, run_local_exercise)

PAYLOAD = b"envelope-payload"
TYPES = tuple(d.record_type for d in ENVELOPE_DEFINITIONS)


def registry(record_types=TYPES, registered_at=100, expires_at=1000):
    base = ProducerRegistry(current_policy_version="policy-v1")
    return register_producer(base, ProducerRegistration(
        producer_namespace="local-producer",
        record_types=record_types, key_version=1,
        registered_at=registered_at, expires_at=expires_at))


def enforce(reg, header, payload=PAYLOAD, now=300):
    return enforce_producer(
        reg, header, now=now,
        recomputed_digest=payload_digest(payload))


class G6LocalExerciseTests(unittest.TestCase):
    def test_exercise_ok_but_closes_nothing(self):
        result = run_local_exercise()
        self.assertEqual(result.status, LOCAL_ONLY)
        self.assertEqual(result.outcome, EXERCISE_OK)
        self.assertEqual(result.evidence_kind, "integration")
        self.assertEqual(EVIDENCE_KIND, "integration")
        self.assertEqual(result.steps_closed, 0)
        self.assertEqual(result.gates_closed, 0)
        self.assertTrue(result.all_record_types_enforced)
        self.assertTrue(result.payload_tamper_denied)
        self.assertTrue(result.producer_state_denied)
        self.assertTrue(result.header_defects_denied)
        self.assertTrue(result.authority_coupling_enforced)
        self.assertTrue(result.registration_refusals_enforced)
        self.assertTrue(any("OPEN-G6" in r for r in result.reasons))

    def test_limitations_demonstrated_not_hidden(self):
        result = run_local_exercise()
        self.assertTrue(result.forged_signature_ref_accepted)
        self.assertTrue(result.source_ref_swap_accepted)
        self.assertTrue(result.forged_producer_registry_accepted)
        self.assertTrue(result.stale_snapshot_revives_revoked)

    def test_all_eight_record_types_enforced(self):
        self.assertEqual(len(TYPES), 8)
        for record_type in TYPES:
            decision = enforce(
                registry(), build_header(record_type, PAYLOAD))
            self.assertEqual(decision.outcome, ALLOWED, record_type)

    def test_digest_shape_and_tamper(self):
        digest = payload_digest(PAYLOAD)
        self.assertEqual(len(digest), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in digest))
        self.assertEqual(digest, payload_digest(PAYLOAD))
        self.assertNotEqual(digest, payload_digest(b"other"))
        header = build_header("Stage", PAYLOAD)
        self.assertEqual(
            enforce(registry(), header, b"tampered").outcome, DENIED)
        with self.assertRaises(ValueError):
            payload_digest("not-bytes")

    def test_producer_state_denied(self):
        header = build_header("Stage", PAYLOAD)
        empty = ProducerRegistry(current_policy_version="policy-v1")
        self.assertEqual(enforce(empty, header).outcome, DENIED)
        revoked = revoke_producer(registry(), "local-producer")
        self.assertEqual(enforce(revoked, header).outcome, DENIED)
        self.assertEqual(
            enforce(registry(expires_at=250), header).outcome, DENIED)
        self.assertEqual(
            enforce(registry(registered_at=400), header).outcome,
            DENIED)
        self.assertEqual(
            enforce(registry(record_types=("Binding",)),
                    header).outcome, DENIED)
        early = build_header("Stage", PAYLOAD, issued_at=50)
        self.assertEqual(enforce(registry(), early).outcome, DENIED)

    def test_header_defects_denied(self):
        reg = registry()
        for header in (
                build_header("Stage", PAYLOAD, policy="policy-v0"),
                build_header("Stage", PAYLOAD, issued_at=400),
                build_header("Stage", PAYLOAD, signature_ref=""),
                build_header("NoSuchType", PAYLOAD),
                build_header("Stage", PAYLOAD, source_ref="")):
            self.assertEqual(enforce(reg, header).outcome, DENIED)
        header = build_header("Stage", PAYLOAD)
        self.assertEqual(
            enforce(reg, header, now=-1).outcome, DENIED)

    def test_authority_coupling(self):
        header = build_header("Stage", PAYLOAD)
        decision = enforce_producer(
            registry(), header, now=300,
            recomputed_digest=payload_digest(PAYLOAD),
            authority=AuthorityRegistry(), required_scope="produce")
        self.assertEqual(decision.outcome, DENIED)
        decision = enforce_producer(
            registry(), header, now=300,
            recomputed_digest=payload_digest(PAYLOAD),
            authority=None, required_scope="produce")
        self.assertEqual(decision.outcome, DENIED)

    def test_registration_refusals(self):
        reg = registry()
        again = ProducerRegistration(
            producer_namespace="local-producer",
            record_types=("Stage",), key_version=2,
            registered_at=100, expires_at=1000)
        with self.assertRaises(ValueError):
            register_producer(reg, again)
        with self.assertRaises(ValueError):
            register_producer(
                revoke_producer(reg, "local-producer"), again)


if __name__ == "__main__":
    unittest.main()
