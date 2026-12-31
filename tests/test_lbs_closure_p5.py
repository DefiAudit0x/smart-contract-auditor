import unittest

from w1.lbs import ed25519
from w1.lbs.closure_batch2 import AuthorityRegistry, Grant, grant_signed_parts, issue_grant
from w1.lbs.closure_crypto import frame, public_key_fingerprint, verify_signed_pinned
from w1.lbs.closure_g2_consent_api import REJECTED, AuthenticatedIdentity, ConsentApi
from w1.lbs.closure_schema_registry import load_registry, registry_problems


class P5Tests(unittest.TestCase):
    def setUp(self):
        self.seed = bytes(range(32)); self.pub = ed25519.public_key(self.seed)
        self.grant = Grant("g1", "alice", ("seal",), 0, 100, 1, "root")
        self.sig = ed25519.sign(self.seed, frame("grant", grant_signed_parts(self.grant)))

    def test_caller_key_alone_insufficient(self):
        with self.assertRaises(ValueError):
            issue_grant(AuthorityRegistry(), self.grant, issuer_public_key=self.pub,
                        issuer_signature=self.sig, require_signed=True)
        self.assertFalse(verify_signed_pinned("grant", grant_signed_parts(self.grant), self.pub, self.sig))

    def test_pinned_key_and_fingerprint(self):
        r = issue_grant(AuthorityRegistry(), self.grant, issuer_public_key=self.pub,
                        issuer_signature=self.sig, require_signed=True,
                        issuer_pinned_public_key=self.pub)
        self.assertEqual(len(r.grants), 1)
        r = issue_grant(AuthorityRegistry(), self.grant, issuer_public_key=self.pub.hex(),
                        issuer_signature=self.sig.hex(), require_signed=True,
                        issuer_pinned_fingerprint=public_key_fingerprint(self.pub))
        self.assertEqual(len(r.grants), 1)
        other = ed25519.public_key(bytes(range(32, 64)))
        with self.assertRaises(ValueError):
            issue_grant(AuthorityRegistry(), self.grant, issuer_public_key=self.pub,
                        issuer_signature=self.sig, require_signed=True,
                        issuer_pinned_public_key=other)

    def test_g2_status_clock_rollback_fail_closed(self):
        now = [100]
        api = ConsentApi(lambda c: AuthenticatedIdentity("alice", "s", expires_at=100000),
                         clock=lambda: now[0], persist=lambda b: None)
        self.assertEqual(api.grant("tok", "stage-1", 500).status_code, 200)
        now[0] = 50  # rollback: current() raises, must not propagate
        result = api.status("tok", "stage-1")
        self.assertIn(result.outcome, (REJECTED, "DENIED"))
        self.assertNotEqual(result.outcome, "ALLOWED")

    def test_registry_v3_and_domains(self):
        self.assertEqual(registry_problems(), [])
        reg = load_registry()
        self.assertIn("v3", reg["digest"]["framing"])
        self.assertIn("consent-api-state", reg["digest"]["domains"])

    def test_leaf_uint_post_init(self):
        from w1.lbs import canonical as c
        from w1.lbs.closure_leaf_schemas import AuthorityGrant
        with self.assertRaises(ValueError):
            AuthorityGrant(grantor_namespace="lbs:" + "a" * 64 + ":root:owner",
                           grantee_namespace="lbs:" + "a" * 64 + ":seal:svc",
                           role="issuer", action="seal", scope_digest="a" * 64,
                           prior_grant_ref=None, valid_from=-5, valid_until=10,
                           revocation_status="effective")


if __name__ == "__main__":
    unittest.main()
