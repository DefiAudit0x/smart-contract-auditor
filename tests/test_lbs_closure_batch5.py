"""Closure Batch 5 tests: release and delivery enforcement.

Local mechanisms only. G7 remains OPEN; Q6 remains FAIL.
"""
import unittest
from dataclasses import replace

from w1.lbs.closure_batch2 import AuthorityRegistry, Grant, issue_grant
from w1.lbs.closure_batch4 import PackageFile, build_manifest, seal_package
from w1.lbs.closure_batch5 import (
    DENIED,
    DELIVERED,
    DUPLICATE,
    FAILED_EXHAUSTED,
    FAILED_RETRYABLE,
    TRANSPORT_DELIVERED,
    TRANSPORT_FAILED,
    DeliveryAttempt,
    DeliveryLedger,
    add_approval,
    approval_problems,
    approve_release,
    attempt_delivery,
    receipt_problems,
    reconcile_ledger,
    revoke_channel,
    revoke_release,
)

FILES = (
    PackageFile("src/main.py", b"print('hi')\n"),
    PackageFile("README.md", b"# pkg\n"),
)
CHANNELS = ("stable", "beta")


def registry_with_roles(expires_at=10000):
    registry = issue_grant(
        AuthorityRegistry(),
        Grant("g-seal", "sealer", ("seal",), 0, expires_at, 1, "owner"))
    return issue_grant(
        registry,
        Grant("g-release", "releaser", ("release",), 0, expires_at, 1,
              "owner"))


def approval(**overrides):
    registry = registry_with_roles()
    manifest = build_manifest("pkg-1", "policy-v1", FILES)
    sealed = seal_package(manifest, registry, authority="sealer",
                          sealed_at=100)
    terms = {
        "release_id": "rel-1",
        "channel": "stable",
        "channels": CHANNELS,
        "approver": "releaser",
        "approved_at": 200,
        "expires_at": 5000,
        "max_attempts": 3,
        "retry_delay": 60,
    }
    terms.update(overrides)
    return approve_release(sealed, FILES, registry, **terms)


def ledger_with_approval(**overrides):
    return add_approval(DeliveryLedger(), approval(**overrides))


def attempt(ledger, key="key-1", now=300,
            outcome=TRANSPORT_DELIVERED, output=None, release_id="rel-1"):
    if output is None:
        output = ledger.approvals[0].package_digest
    return attempt_delivery(
        ledger, release_id=release_id, idempotency_key=key,
        output_digest=output, now=now, transport_outcome=outcome)


class ApprovalTests(unittest.TestCase):
    def test_approval_binds_package_and_channel(self):
        approved = approval()
        self.assertEqual(approval_problems(approved), [])
        self.assertEqual(approved.channel, "stable")
        self.assertEqual(len(approved.package_digest), 64)

    def test_undeclared_channel_refused(self):
        with self.assertRaises(ValueError):
            approval(channel="nightly")

    def test_approver_without_release_grant_refused(self):
        with self.assertRaises(ValueError):
            approval(approver="sealer")

    def test_changed_files_cannot_be_approved(self):
        registry = registry_with_roles()
        manifest = build_manifest("pkg-1", "policy-v1", FILES)
        sealed = seal_package(manifest, registry, authority="sealer",
                              sealed_at=100)
        changed = (PackageFile("src/main.py", b"changed"), FILES[1])
        with self.assertRaises(ValueError):
            approve_release(
                sealed, changed, registry, release_id="rel-1",
                channel="stable", channels=CHANNELS,
                approver="releaser", approved_at=200, expires_at=5000)

    def test_approval_before_seal_refused(self):
        with self.assertRaises(ValueError):
            approval(approved_at=50)

    def test_tampered_approval_detected(self):
        approved = approval()
        for tampered in (replace(approved, channel="beta"),
                         replace(approved, expires_at=9999),
                         replace(approved, max_attempts=99)):
            self.assertTrue(approval_problems(tampered))

    def test_approval_cannot_be_swapped_in_ledger(self):
        ledger = ledger_with_approval()
        self.assertIs(add_approval(ledger, approval()), ledger)
        with self.assertRaises(ValueError):
            add_approval(ledger, approval(channel="beta"))


class DeliveryTests(unittest.TestCase):
    def test_delivery_issues_bound_receipt(self):
        result = attempt(ledger_with_approval())
        self.assertEqual(result.outcome, DELIVERED)
        self.assertEqual(
            receipt_problems(result.receipt,
                             result.ledger.approvals[0]), [])
        self.assertEqual(reconcile_ledger(result.ledger), [])

    def test_wrong_output_denied_and_records_nothing(self):
        ledger = ledger_with_approval()
        result = attempt(ledger, output="0" * 64)
        self.assertEqual(result.outcome, DENIED)
        self.assertEqual(result.ledger.attempts, ())
        self.assertEqual(result.ledger.receipts, ())

    def test_unknown_release_denied(self):
        result = attempt(ledger_with_approval(), release_id="rel-x")
        self.assertEqual(result.outcome, DENIED)

    def test_expired_approval_denied(self):
        result = attempt(ledger_with_approval(), now=5000)
        self.assertEqual(result.outcome, DENIED)
        self.assertIn("approval expired", result.reasons)

    def test_second_delivery_under_new_key_denied(self):
        first = attempt(ledger_with_approval())
        second = attempt(first.ledger, key="key-2", now=400)
        self.assertEqual(second.outcome, DENIED)
        self.assertEqual(len(second.ledger.receipts), 1)

    def test_tampered_receipt_detected(self):
        result = attempt(ledger_with_approval())
        tampered = replace(result.receipt, delivered_at=301)
        self.assertTrue(receipt_problems(tampered))


class IdempotencyRetryTests(unittest.TestCase):
    def test_replayed_key_returns_original_receipt(self):
        first = attempt(ledger_with_approval())
        replay = attempt(first.ledger, now=400)
        self.assertEqual(replay.outcome, DUPLICATE)
        self.assertEqual(replay.receipt, first.receipt)
        self.assertEqual(len(replay.ledger.attempts), 1)
        self.assertEqual(len(replay.ledger.receipts), 1)

    def test_key_reused_for_other_output_is_conflict(self):
        first = attempt(ledger_with_approval(),
                        outcome=TRANSPORT_FAILED)
        conflict = attempt(first.ledger, now=400, output="0" * 64)
        self.assertEqual(conflict.outcome, DENIED)
        self.assertIn("idempotency key bound to a different "
                      "release or output", conflict.reasons)

    def test_failed_attempt_retries_after_backoff(self):
        first = attempt(ledger_with_approval(),
                        outcome=TRANSPORT_FAILED)
        self.assertEqual(first.outcome, FAILED_RETRYABLE)
        early = attempt(first.ledger, now=359)
        self.assertEqual(early.outcome, DENIED)
        self.assertIn("retry not yet due", early.reasons)
        retry = attempt(first.ledger, now=360)
        self.assertEqual(retry.outcome, DELIVERED)
        self.assertEqual(retry.receipt.attempt_number, 2)
        self.assertEqual(reconcile_ledger(retry.ledger), [])

    def test_attempt_budget_exhaustion_is_terminal(self):
        ledger = ledger_with_approval(max_attempts=2)
        first = attempt(ledger, outcome=TRANSPORT_FAILED)
        second = attempt(first.ledger, now=360,
                         outcome=TRANSPORT_FAILED)
        self.assertEqual(second.outcome, FAILED_EXHAUSTED)
        third = attempt(second.ledger, now=1000)
        self.assertEqual(third.outcome, DENIED)
        self.assertIn("attempt budget exhausted", third.reasons)

    def test_attempt_clock_rollback_denied(self):
        first = attempt(ledger_with_approval(),
                        outcome=TRANSPORT_FAILED)
        rolled = attempt(first.ledger, now=299)
        self.assertEqual(rolled.outcome, DENIED)


class RevocationTests(unittest.TestCase):
    def test_revoked_release_blocks_delivery_and_retry(self):
        ledger = revoke_release(ledger_with_approval(), "rel-1",
                                revoked_at=250, reason="withdrawn")
        self.assertEqual(attempt(ledger).outcome, DENIED)
        failed = attempt(ledger_with_approval(),
                         outcome=TRANSPORT_FAILED)
        revoked = revoke_release(failed.ledger, "rel-1",
                                 revoked_at=350, reason="withdrawn")
        self.assertEqual(attempt(revoked, now=400).outcome, DENIED)

    def test_revoked_channel_blocks_delivery(self):
        ledger = revoke_channel(ledger_with_approval(), "stable",
                                revoked_at=250, reason="channel closed")
        result = attempt(ledger)
        self.assertEqual(result.outcome, DENIED)
        self.assertIn("channel revoked: stable", result.reasons)

    def test_revocation_after_delivery_keeps_receipt(self):
        delivered = attempt(ledger_with_approval())
        revoked = revoke_release(delivered.ledger, "rel-1",
                                 revoked_at=400, reason="recall")
        self.assertEqual(len(revoked.receipts), 1)
        self.assertEqual(reconcile_ledger(revoked), [])
        replay = attempt(revoked, now=450)
        self.assertEqual(replay.outcome, DUPLICATE)
        fresh = attempt(revoked, key="key-2", now=450)
        self.assertEqual(fresh.outcome, DENIED)

    def test_revocation_is_idempotent(self):
        ledger = revoke_release(ledger_with_approval(), "rel-1",
                                revoked_at=250, reason="withdrawn")
        again = revoke_release(ledger, "rel-1", revoked_at=260,
                               reason="withdrawn again")
        self.assertIs(again, ledger)

    def test_reconcile_flags_attempt_after_revocation(self):
        delivered = attempt(ledger_with_approval())
        forged = replace(
            delivered.ledger,
            revoked_releases=(),
            attempts=delivered.ledger.attempts)
        revoked = revoke_release(forged, "rel-1", revoked_at=250,
                                 reason="backdated")
        problems = reconcile_ledger(revoked)
        self.assertIn("attempt after release revocation: rel-1",
                      problems)


class DelimiterTests(unittest.TestCase):
    def test_newline_and_pipe_rejected_in_approval_identifiers(self):
        for bad in ("rel\n1", "rel\r1", "rel|1"):
            with self.assertRaises(ValueError):
                approval(release_id=bad)
            with self.assertRaises(ValueError):
                approval(approver=bad)
        with self.assertRaises(ValueError):
            approval(channel="stable|evil",
                     channels=("stable|evil",))
        approved = approval()
        for forged in (replace(approved, package_id="pkg|evil"),
                       replace(approved, channel="stable\nevil")):
            self.assertTrue(approval_problems(forged))

    def test_newline_and_pipe_rejected_in_attempt_and_revocation(self):
        ledger = ledger_with_approval()
        for bad in ("key\n1", "key|1"):
            result = attempt(ledger, key=bad)
            self.assertEqual(result.outcome, DENIED)
            self.assertEqual(result.ledger.attempts, ())
        result = attempt(ledger, release_id="rel|1")
        self.assertEqual(result.outcome, DENIED)
        with self.assertRaises(ValueError):
            revoke_release(ledger, "rel|1", revoked_at=250,
                           reason="withdrawn")
        with self.assertRaises(ValueError):
            revoke_channel(ledger, "stable\nevil", revoked_at=250,
                           reason="closed")


class ReconcileTests(unittest.TestCase):
    def test_orphan_attempt_flagged(self):
        ledger = ledger_with_approval()
        orphan = DeliveryAttempt(
            "rel-x", "key-x", 1, ledger.approvals[0].package_digest,
            300, TRANSPORT_FAILED)
        forged = replace(ledger, attempts=(orphan,))
        self.assertIn("orphan attempt without approval: rel-x",
                      reconcile_ledger(forged))

    def test_duplicate_approval_flagged(self):
        ledger = ledger_with_approval()
        forged = replace(
            ledger, approvals=ledger.approvals + ledger.approvals)
        self.assertIn("duplicate approval for release: rel-1",
                      reconcile_ledger(forged))

    def test_non_monotonic_attempt_time_flagged(self):
        first = attempt(ledger_with_approval(),
                        outcome=TRANSPORT_FAILED)
        rolled = DeliveryAttempt(
            "rel-1", "key-1", 2,
            first.ledger.approvals[0].package_digest, 299,
            TRANSPORT_FAILED)
        forged = replace(first.ledger,
                         attempts=first.ledger.attempts + (rolled,))
        self.assertIn("non-monotonic attempt time for release: "
                      "rel-1", reconcile_ledger(forged))

    def test_attempt_before_backoff_due_flagged(self):
        first = attempt(ledger_with_approval(),
                        outcome=TRANSPORT_FAILED)
        early = DeliveryAttempt(
            "rel-1", "key-1", 2,
            first.ledger.approvals[0].package_digest, 330,
            TRANSPORT_FAILED)
        forged = replace(first.ledger,
                         attempts=first.ledger.attempts + (early,))
        problems = reconcile_ledger(forged)
        self.assertIn("attempt before retry backoff due for "
                      "release: rel-1", problems)
        self.assertNotIn("non-monotonic attempt time for release: "
                         "rel-1", problems)
        # The same retry at the due instant reconciles cleanly.
        due = replace(early, attempted_at=360)
        clean = replace(first.ledger,
                        attempts=first.ledger.attempts + (due,))
        self.assertEqual(reconcile_ledger(clean), [])

    def test_attempt_number_gap_flagged(self):
        ledger = ledger_with_approval()
        gap = DeliveryAttempt(
            "rel-1", "key-1", 2, ledger.approvals[0].package_digest,
            300, TRANSPORT_FAILED)
        forged = replace(ledger, attempts=(gap,))
        self.assertIn("attempt numbers not sequential for release: "
                      "rel-1", reconcile_ledger(forged))

    def test_receipt_and_delivered_attempt_must_match(self):
        delivered = attempt(ledger_with_approval())
        no_attempt = replace(delivered.ledger, attempts=())
        self.assertIn("receipt without matching delivered attempt: "
                      "key-1", reconcile_ledger(no_attempt))
        no_receipt = replace(delivered.ledger, receipts=())
        self.assertIn("delivered attempt without receipt: key-1",
                      reconcile_ledger(no_receipt))
        second = replace(delivered.receipt, idempotency_key="key-2")
        twice = replace(
            delivered.ledger,
            receipts=delivered.ledger.receipts + (second,))
        self.assertIn("release delivered more than once: rel-1",
                      reconcile_ledger(twice))


if __name__ == "__main__":
    unittest.main()
