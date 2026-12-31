import unittest

from w1.lbs.closure_batch2 import ALLOWED, DENIED
from w1.lbs.closure_batch3 import DurableConsentLedger
from w1.lbs.closure_g2_consent_api import (
    EVIDENCE_KIND,
    LOCAL_ONLY,
    RECORDED,
    REJECTED,
    AuthenticatedIdentity,
    ConsentApi,
)

TOKENS = {
    "tok-alice": AuthenticatedIdentity("alice", "session",
                                       expires_at=100_000),
    "tok-bob": AuthenticatedIdentity("bob", "session",
                                     expires_at=100_000),
    "tok-expired": AuthenticatedIdentity("carol", "session",
                                         expires_at=50),
}


def verifier(credential):
    return TOKENS.get(credential)


class ConsentApiTests(unittest.TestCase):
    def setUp(self):
        self.now = [100]
        self.persisted = []
        self.api = ConsentApi(
            verifier, clock=lambda: self.now[0],
            persist=self.persisted.append)

    # -- identity interface is mandatory and fail-closed ----------

    def test_verifier_callable_required(self):
        for bad in (None, "alice", True, 42, object()):
            with self.assertRaises(ValueError):
                ConsentApi(bad)

    def test_unauthenticated_rejected_and_records_nothing(self):
        for credential in (None, "", b"", "tok-unknown"):
            result = self.api.grant(credential, "stage-1", 200)
            self.assertEqual(result.outcome, REJECTED)
            self.assertEqual(result.status_code, 401)
            self.assertIsNone(result.subject)
        self.assertEqual(self.persisted, [])
        status = self.api.status("tok-alice", "stage-1")
        self.assertEqual(status.outcome, DENIED)
        self.assertIsNone(status.latest_event_kind)

    def test_forged_label_rejected(self):
        # Caller presenting an identity object / subject label as its
        # own credential never authenticates, even a well-formed one.
        forged = AuthenticatedIdentity("alice", "session")
        result = self.api.grant(forged, "stage-1", 200)
        self.assertEqual(result.outcome, REJECTED)
        self.assertEqual(result.status_code, 401)
        # A verifier returning a bare label / True / dict is not an
        # authenticated identity either.
        for bad_verifier in (lambda c: "alice", lambda c: True,
                             lambda c: {"subject": "alice"}):
            api = ConsentApi(bad_verifier, clock=lambda: 100)
            result = api.grant("alice", "stage-1", 200)
            self.assertEqual(result.outcome, REJECTED)
            self.assertEqual(result.status_code, 401)

    def test_claimed_subject_mismatch_rejected(self):
        # Bob's credential cannot record consent as Alice, however
        # the request labels itself.
        result = self.api.grant("tok-bob", "stage-1", 200,
                                claimed_subject="alice")
        self.assertEqual(result.outcome, REJECTED)
        self.assertEqual(result.status_code, 401)
        self.assertEqual(
            self.api.status("tok-alice", "stage-1").outcome, DENIED)
        # A matching claim is harmless; subject still comes from the
        # verifier.
        ok = self.api.grant("tok-bob", "stage-1", 200,
                            claimed_subject="bob")
        self.assertEqual(ok.outcome, RECORDED)
        self.assertEqual(ok.subject, "bob")

    def test_verifier_exception_and_expired_identity_fail_closed(self):
        def raising(credential):
            raise RuntimeError("idp down")
        api = ConsentApi(raising, clock=lambda: 100)
        self.assertEqual(api.grant("tok-alice", "s", 200).status_code,
                         401)
        result = self.api.grant("tok-expired", "stage-1", 200)
        self.assertEqual(result.outcome, REJECTED)
        self.assertEqual(result.status_code, 401)

    # -- grant / deny / withdraw / status binding ------------------

    def test_grant_status_binds_subject_scope_expiry(self):
        result = self.api.grant("tok-alice", "stage-1", 200)
        self.assertEqual(result.outcome, RECORDED)
        self.assertEqual(result.subject, "alice")
        self.assertEqual(result.scope, "stage-1")
        self.assertEqual(result.expires_at, 200)
        self.assertTrue(result.state_digest)

        status = self.api.status("tok-alice", "stage-1")
        self.assertEqual(status.outcome, ALLOWED)
        self.assertEqual(status.expires_at, 200)
        self.assertEqual(status.latest_event_kind, "grant")
        # Exact binding: other scope and other subject are denied.
        self.assertEqual(
            self.api.status("tok-alice", "stage-2").outcome, DENIED)
        self.assertEqual(
            self.api.status("tok-bob", "stage-1").outcome, DENIED)
        # Expiry boundary: at expires_at the grant is dead, and
        # rolling the clock back does not revive it (ledger fence).
        self.now[0] = 200
        self.assertEqual(
            self.api.status("tok-alice", "stage-1").outcome, DENIED)
        self.now[0] = 150
        self.assertEqual(
            self.api.status("tok-alice", "stage-1").outcome, DENIED)

    def test_grant_requires_finite_future_expiry(self):
        for expires_at in (None, 100, 99, "200", True, 200.5):
            result = self.api.grant("tok-alice", "stage-1", expires_at)
            self.assertEqual(result.outcome, REJECTED, expires_at)
            self.assertEqual(result.status_code, 400)
        capped = ConsentApi(verifier, clock=lambda: 100,
                            max_grant_seconds=50)
        self.assertEqual(
            capped.grant("tok-alice", "s", 151).outcome, REJECTED)
        self.assertEqual(
            capped.grant("tok-alice", "s", 150).outcome, RECORDED)

    def test_deny_and_withdraw_override_grant(self):
        self.api.grant("tok-alice", "stage-1", 500)
        self.now[0] = 110
        self.assertEqual(
            self.api.withdraw("tok-alice", "stage-1").outcome,
            RECORDED)
        status = self.api.status("tok-alice", "stage-1")
        self.assertEqual(status.outcome, DENIED)
        self.assertEqual(status.latest_event_kind, "withdraw")
        # Fresh grant after withdrawal, then deny overrides it.
        self.now[0] = 120
        self.api.grant("tok-alice", "stage-1", 500)
        self.assertEqual(
            self.api.status("tok-alice", "stage-1").outcome, ALLOWED)
        self.now[0] = 130
        self.api.deny("tok-alice", "stage-1")
        status = self.api.status("tok-alice", "stage-1")
        self.assertEqual(status.outcome, DENIED)
        self.assertEqual(status.latest_event_kind, "deny")

    def test_invalid_scope_and_expiry_on_deny_rejected(self):
        for scope in ("", " stage-1", "stage|1", "stage\n1", None):
            result = self.api.grant("tok-alice", scope, 200)
            self.assertEqual(result.outcome, REJECTED, scope)
            self.assertEqual(result.status_code, 400)
        result = self.api.handle("deny", "tok-alice", "stage-1",
                                 expires_at=200)
        self.assertEqual(result.outcome, REJECTED)
        self.assertEqual(result.status_code, 400)

    def test_clock_rollback_event_refused(self):
        self.api.grant("tok-alice", "stage-1", 500)
        self.now[0] = 90  # server clock moved backwards
        result = self.api.withdraw("tok-alice", "stage-1")
        self.assertEqual(result.outcome, REJECTED)
        self.assertEqual(result.status_code, 409)
        # The refused withdraw was not recorded.
        self.now[0] = 110
        self.assertEqual(
            self.api.status("tok-alice", "stage-1").outcome, ALLOWED)

    # -- persistence / restart -------------------------------------

    def test_persist_and_restore_from_state(self):
        self.api.grant("tok-alice", "stage-1", 500)
        self.assertEqual(len(self.persisted), 1)
        restored = ConsentApi.from_state(
            self.persisted[-1], verifier, clock=lambda: 150)
        self.assertEqual(
            restored.status("tok-alice", "stage-1").outcome, ALLOWED)
        # Restored state still requires authentication.
        self.assertEqual(
            restored.status("alice", "stage-1").status_code, 401)
        with self.assertRaises(ValueError):
            ConsentApi.from_state(b"tampered", verifier)

    def test_persistence_failure_rolls_back(self):
        def failing_persist(state):
            raise OSError("disk full")
        api = ConsentApi(verifier, clock=lambda: 100,
                         persist=failing_persist)
        result = api.grant("tok-alice", "stage-1", 500)
        self.assertEqual(result.outcome, REJECTED)
        self.assertEqual(result.status_code, 500)
        # Rolled back: no grant survives in memory either. (Status
        # itself also fails persistence, so it denies fail-closed.)
        status = api.status("tok-alice", "stage-1")
        self.assertEqual(status.outcome, DENIED)
        ledger = DurableConsentLedger.decode_state(api.state_bytes())
        self.assertEqual(ledger.events, ())

    # -- dict adapter / honesty labels ------------------------------

    def test_handle_request_dict_adapter(self):
        ok = self.api.handle_request({
            "action": "grant", "credential": "tok-alice",
            "scope": "stage-1", "expires_at": 500})
        self.assertEqual(ok["outcome"], RECORDED)
        self.assertEqual(ok["subject"], "alice")
        self.assertNotIn("credential", ok)
        status = self.api.handle_request({
            "action": "status", "credential": "tok-alice",
            "scope": "stage-1", "claimed_subject": "bob"})
        self.assertEqual(status["outcome"], REJECTED)
        self.assertEqual(status["status_code"], 401)
        unknown = self.api.handle_request({"action": "erase"})
        self.assertEqual(unknown["outcome"], REJECTED)
        self.assertEqual(unknown["status_code"], 400)
        self.assertEqual(
            self.api.handle_request("grant")["status_code"], 400)

    def test_closes_nothing(self):
        result = self.api.grant("tok-alice", "stage-1", 500)
        self.assertEqual(LOCAL_ONLY, "LOCAL_INTEGRATION_ONLY")
        self.assertEqual(result.evidence_kind, "integration")
        self.assertEqual(EVIDENCE_KIND, "integration")
        self.assertEqual(result.steps_closed, 0)
        self.assertEqual(result.gates_closed, 0)
        self.assertEqual(result.as_dict()["steps_closed"], 0)


if __name__ == "__main__":
    unittest.main()
