import unittest

from w1.lbs.closure_batch1 import ENVELOPE_SCHEMA_VERSION, EnvelopeHeader
from w1.lbs.closure_batch2 import (
    AuthorityRegistry, DurableConsentFence, Grant, ProducerRegistration,
    ProducerRegistry, authorize, enforce_producer, issue_grant,
    register_producer, revoke_grant, revoke_producer, rotate_root,
)

DIGEST = "a" * 64


def grant(**over):
    base = dict(grant_id="g1", subject="producer-a", scopes=("produce",),
                issued_at=10, expires_at=100, key_version=1, issuer="owner")
    base.update(over)
    return Grant(**base)


def header(**over):
    base = dict(record_type="Result", schema_version=ENVELOPE_SCHEMA_VERSION,
                producer_namespace="producer-a", policy_version="policy-v2",
                source_ref="src-1", payload_digest=DIGEST, issued_at=50,
                signature_ref="sig-1")
    base.update(over)
    return EnvelopeHeader(**base)


def producers(key_version=1):
    registry = ProducerRegistry(current_policy_version="policy-v2")
    return register_producer(registry, ProducerRegistration(
        producer_namespace="producer-a", record_types=("Result",),
        key_version=key_version, registered_at=10, expires_at=100))


class GrantTests(unittest.TestCase):
    def test_scoped_grant_allows_only_its_scope_and_window(self):
        registry = issue_grant(AuthorityRegistry(), grant())
        self.assertTrue(authorize(registry, "producer-a", "produce", 50).allowed)
        self.assertFalse(authorize(registry, "producer-a", "release", 50).allowed)
        self.assertFalse(authorize(registry, "other", "produce", 50).allowed)
        self.assertFalse(authorize(registry, "producer-a", "produce", 9).allowed)
        self.assertFalse(authorize(registry, "producer-a", "produce", 100).allowed)

    def test_revocation_denies_and_blocks_reissue(self):
        registry = revoke_grant(issue_grant(AuthorityRegistry(), grant()), "g1")
        self.assertFalse(authorize(registry, "producer-a", "produce", 50).allowed)
        with self.assertRaises(ValueError):
            issue_grant(registry, grant())

    def test_rotation_overlap_then_retirement(self):
        registry = issue_grant(AuthorityRegistry(), grant())
        rotated = rotate_root(registry, 2, now=60, overlap_until=80)
        self.assertTrue(authorize(rotated, "producer-a", "produce", 79).allowed)
        self.assertFalse(authorize(rotated, "producer-a", "produce", 80).allowed)
        with self.assertRaises(ValueError):
            issue_grant(rotated, grant(grant_id="g2"))
        renewed = issue_grant(rotated, grant(grant_id="g2", key_version=2,
                                             issued_at=80, expires_at=200))
        self.assertTrue(authorize(renewed, "producer-a", "produce", 90).allowed)

    def test_rotation_without_overlap_retires_immediately(self):
        registry = rotate_root(issue_grant(AuthorityRegistry(), grant()), 2, now=60)
        self.assertFalse(authorize(registry, "producer-a", "produce", 61).allowed)
        with self.assertRaises(ValueError):
            rotate_root(registry, 2, now=61)

    def test_invalid_grants_refused(self):
        for bad in (grant(scopes=()), grant(scopes=("a", "a")),
                    grant(expires_at=10), grant(key_version=0),
                    grant(issued_at=True)):
            with self.assertRaises(ValueError):
                issue_grant(AuthorityRegistry(), bad)


class FenceTests(unittest.TestCase):
    def test_rollback_rejected_and_equality_allowed(self):
        fence = DurableConsentFence()
        fence.sample(50)
        fence.sample(50)
        with self.assertRaises(ValueError):
            fence.sample(49)

    def test_state_survives_restart_via_encoded_bytes(self):
        fence = DurableConsentFence()
        state = fence.sample(50)
        restored = DurableConsentFence.decode_state(state)
        self.assertEqual(restored.high_water, 50)
        with self.assertRaises(ValueError):
            restored.sample(49)
        restored.sample(51)
        self.assertEqual(restored.sequence, 2)

    def test_producer_semantics_advance_only_on_commit(self):
        fence = DurableConsentFence()
        fence.check(50)
        self.assertIsNone(fence.high_water)
        fence.commit(50)
        self.assertEqual(fence.high_water, 50)

    def test_tampered_or_unknown_state_refused(self):
        state = DurableConsentFence().sample(50)
        tampered = state[:-1] + (b"0" if state[-1:] != b"0" else b"1")
        with self.assertRaises(ValueError):
            DurableConsentFence.decode_state(tampered)
        with self.assertRaises(ValueError):
            DurableConsentFence.decode_state(b"nonsense")
        with self.assertRaises(ValueError):
            DurableConsentFence.decode_state("not-bytes")


class ProducerTests(unittest.TestCase):
    def test_registered_scoped_producer_allowed(self):
        decision = enforce_producer(producers(), header(), now=60,
                                    recomputed_digest=DIGEST)
        self.assertTrue(decision.allowed, decision.reasons)

    def test_unregistered_revoked_expired_and_unscoped_denied(self):
        registry = producers()
        cases = [
            (registry, header(producer_namespace="ghost"), 60),
            (revoke_producer(registry, "producer-a"), header(), 60),
            (registry, header(), 100),
            (registry, header(record_type="Stage"), 60),
            (registry, header(issued_at=5), 60),
            (registry, header(issued_at=70), 60),
        ]
        for reg, hdr, now in cases:
            self.assertFalse(enforce_producer(
                reg, hdr, now=now, recomputed_digest=DIGEST).allowed)

    def test_digest_and_policy_mismatch_denied(self):
        registry = producers()
        self.assertFalse(enforce_producer(
            registry, header(), now=60, recomputed_digest="b" * 64).allowed)
        self.assertFalse(enforce_producer(
            registry, header(policy_version="policy-v1"), now=60,
            recomputed_digest=DIGEST).allowed)
        self.assertFalse(enforce_producer(
            ProducerRegistry(), header(), now=60,
            recomputed_digest=DIGEST).allowed)

    def test_authority_grant_also_required_when_configured(self):
        authority = issue_grant(AuthorityRegistry(), grant())
        self.assertTrue(enforce_producer(
            producers(), header(), now=60, recomputed_digest=DIGEST,
            authority=authority, required_scope="produce").allowed)
        revoked = revoke_grant(authority, "g1")
        self.assertFalse(enforce_producer(
            producers(), header(), now=60, recomputed_digest=DIGEST,
            authority=revoked, required_scope="produce").allowed)
        self.assertFalse(enforce_producer(
            producers(), header(), now=60, recomputed_digest=DIGEST,
            authority=authority).allowed)

    def test_producer_key_version_must_match_authority_root(self):
        authority = issue_grant(AuthorityRegistry(), grant())
        # A live grant under root version 1 does not authorize a
        # producer registered under a different key version.
        decision = enforce_producer(
            producers(key_version=2), header(), now=60,
            recomputed_digest=DIGEST, authority=authority,
            required_scope="produce")
        self.assertFalse(decision.allowed)
        self.assertIn("producer key_version is not the current "
                      "authority root version", decision.reasons)
        self.assertFalse(enforce_producer(
            producers(), header(), now=60, recomputed_digest=DIGEST,
            authority="not-a-registry",
            required_scope="produce").allowed)

    def test_producer_key_version_retires_with_root_overlap(self):
        authority = issue_grant(AuthorityRegistry(), grant())
        rotated = rotate_root(authority, 2, now=60, overlap_until=80)
        # Inside the bounded overlap the previous-version producer
        # (and its previous-version grant) still enforce.
        self.assertTrue(enforce_producer(
            producers(), header(), now=79, recomputed_digest=DIGEST,
            authority=rotated, required_scope="produce").allowed)
        # After the overlap, even a renewed grant under the new root
        # cannot carry a producer still registered under the retired
        # root version.
        renewed = issue_grant(rotated, grant(
            grant_id="g2", key_version=2, issued_at=60,
            expires_at=200))
        decision = enforce_producer(
            producers(), header(issued_at=85), now=90,
            recomputed_digest=DIGEST, authority=renewed,
            required_scope="produce")
        self.assertFalse(decision.allowed)
        self.assertIn("producer key_version is not the current "
                      "authority root version", decision.reasons)
        # Re-registering under the new root version enforces again.
        self.assertTrue(enforce_producer(
            producers(key_version=2), header(issued_at=85), now=90,
            recomputed_digest=DIGEST, authority=renewed,
            required_scope="produce").allowed)

    def test_bad_header_shape_denied(self):
        self.assertFalse(enforce_producer(
            producers(), header(signature_ref=""), now=60,
            recomputed_digest=DIGEST).allowed)
        self.assertFalse(enforce_producer(
            producers(), "not-a-header", now=60,
            recomputed_digest=DIGEST).allowed)


if __name__ == "__main__":
    unittest.main()
