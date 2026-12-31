"""Closure Batch 5: release and delivery enforcement.

Local enforcement mechanisms only; no live delivery is performed:

- G7 release authorization: a release approval binds one sealed
  package (Batch 4 manifest and seal digests plus the digest of the
  canonical package bytes) to one named delivery channel, one
  approver holding a live scoped grant (scope ``release``) from the
  Batch 2 authority registry, and a bounded validity window. The
  sealed package must verify against the presented files at approval
  time, so changed inputs cannot ride on an earlier seal. Approval
  creates no consent and no release event in any real channel;
  release consent/events remain OPEN-G7.
- G7 delivery enforcement with receipts: delivery attempts are
  recorded in an append-only ledger. An attempt is denied
  fail-closed when the release or its channel is revoked, the
  approval window has closed, the attempt budget is exhausted, a
  retry is not yet due, or the presented output digest differs from
  the approved package digest, so a different output cannot be
  delivered under an approval. A successful attempt issues a receipt
  bound to the release, channel, package digest, attempt number, and
  delivery instant. A release that already delivered cannot deliver
  again under a new key.
- Retry and idempotency: each attempt carries a caller idempotency
  key. Replaying a key that already delivered returns the original
  receipt and records nothing new; replaying a key bound to a
  different release or output is denied as a conflict. Failed
  attempts may retry under the same key only after a deterministic
  backoff and only within the approved attempt budget.
- Revocation: revoking a release or a channel blocks every later
  attempt, including retries of earlier failures. Revocation after
  delivery does not erase the receipt; it is recorded so the
  delivered output stays reconcilable while further delivery stops.
  ``reconcile_ledger`` re-checks the whole ledger for receipts or
  attempts that violate these rules, including orphan attempts,
  duplicate approvals, non-monotonic attempt times, and retries
  that ran before their backoff was due. Identifiers carrying a
  newline or pipe are rejected throughout, so they cannot forge
  extra fields in the pipe-delimited approval/receipt digests.

Digests are SHA-256 over domain-separated canonical framing
(closure_crypto); a digest is not a signature and proves no custody. No transport is contacted and no
output leaves the process: the caller reports each transport outcome,
and this module only enforces whether the attempt may proceed and
records what happened. Live delivery evidence and output propagation
proof remain OPEN-G7.

G7 remains OPEN. Q6 remains GATE FAIL / DO NOT QUALIFY.
Passing these local tests closes no gate and no closing step.
"""
from dataclasses import dataclass

from .closure_crypto import sha256_bytes, verify_signed_pinned
from .closure_batch2 import authorize
from .closure_batch4 import VERIFIED, package_canonical_bytes, verify_package

RELEASE_SCOPE = "release"

DELIVERED = "DELIVERED"
FAILED_RETRYABLE = "FAILED_RETRYABLE"
FAILED_EXHAUSTED = "FAILED_EXHAUSTED"
DUPLICATE = "DUPLICATE"
DENIED = "DENIED"

TRANSPORT_DELIVERED = "transport-delivered"
TRANSPORT_FAILED = "transport-failed"

_RELEASE_MAGIC = "lbs-release-v1"
_RECEIPT_MAGIC = "lbs-receipt-v1"


def _is_uint(value):
    return type(value) is int and value >= 0


def _has_delimiter(value):
    # Approval/receipt digests are pipe-delimited and identifiers are
    # recorded line-wise; an identifier carrying a newline, carriage
    # return, or pipe could forge extra digest fields or records.
    return "\n" in value or "\r" in value or "|" in value


def _is_name(value):
    """Identifier: non-empty, stripped, delimiter-free."""
    return (type(value) is str and len(value) > 0
            and value == value.strip() and not _has_delimiter(value))


def _is_reason(value):
    # Free text, not an identifier: pipes are allowed, newlines are
    # not, so a reason cannot forge extra ledger lines.
    return (type(value) is str and len(value) > 0
            and value == value.strip()
            and "\n" not in value and "\r" not in value)


def _digest_bytes(data):
    """SHA-256 domain-separated digest, 64 lowercase hex."""
    return sha256_bytes("release", data)


def _is_hex_digest(value):
    if type(value) is not str or len(value) != 64:
        return False
    for char in value:
        if char not in "0123456789abcdef":
            return False
    return True


# ------------------------------------------------------- G7 approval

@dataclass(frozen=True)
class ReleaseApproval:
    release_id: str
    package_id: str
    manifest_digest: str
    seal_digest: str
    package_digest: str
    channel: str
    approver: str
    approved_at: int
    expires_at: int
    max_attempts: int
    retry_delay: int
    approval_digest: str


def _approval_digest(release_id, package_id, manifest_digest,
                     seal_digest, package_digest, channel, approver,
                     approved_at, expires_at, max_attempts,
                     retry_delay):
    material = "|".join((
        _RELEASE_MAGIC, release_id, package_id, manifest_digest,
        seal_digest, package_digest, channel, approver,
        f"{approved_at}", f"{expires_at}", f"{max_attempts}",
        f"{retry_delay}"))
    return _digest_bytes(material.encode())


def approval_problems(approval):
    """Structural and digest consistency of a presented approval."""
    if type(approval) is not ReleaseApproval:
        return ["ReleaseApproval required"]
    problems = []
    if not _is_name(approval.release_id):
        problems.append("release_id required without newline or pipe")
    if not _is_name(approval.package_id):
        problems.append("package_id required without newline or pipe")
    if not _is_hex_digest(approval.manifest_digest):
        problems.append("manifest digest must be 64 lowercase hex chars")
    if not _is_hex_digest(approval.seal_digest):
        problems.append("seal digest must be 64 lowercase hex chars")
    if not _is_hex_digest(approval.package_digest):
        problems.append("package digest must be 64 lowercase hex chars")
    if not _is_name(approval.channel):
        problems.append("channel required without newline or pipe")
    if not _is_name(approval.approver):
        problems.append("approver required without newline or pipe")
    if (not _is_uint(approval.approved_at)
            or not _is_uint(approval.expires_at)
            or not approval.approved_at < approval.expires_at):
        problems.append("approval must expire after approval instant")
    if type(approval.max_attempts) is not int or approval.max_attempts < 1:
        problems.append("max_attempts must be a positive integer")
    if not _is_uint(approval.retry_delay):
        problems.append("retry_delay must be a non-negative integer")
    if not _is_hex_digest(approval.approval_digest):
        problems.append("approval digest must be 64 lowercase hex chars")
    elif not problems:
        expected = _approval_digest(
            approval.release_id, approval.package_id,
            approval.manifest_digest, approval.seal_digest,
            approval.package_digest, approval.channel,
            approval.approver, approval.approved_at,
            approval.expires_at, approval.max_attempts,
            approval.retry_delay)
        if approval.approval_digest != expected:
            problems.append("approval digest does not match fields")
    return problems


def approve_release(sealed, files, registry, *, release_id, channel,
                    channels, approver, approved_at, expires_at,
                    max_attempts=3, retry_delay=60, approver_public_key=None, approver_signature=None, require_signed=False, approver_pinned_public_key=None, approver_pinned_fingerprint=None):
    """Approve one sealed package for one channel, or raise ValueError.

    The package must verify against ``files`` now, the channel must
    be one of the caller-declared ``channels``, and the approver must
    hold a live ``release`` grant at the approval instant. The
    approval binds the digest of the canonical package bytes, so the
    exact approved output is fixed here.
    """
    if not _is_name(release_id):
        raise ValueError("release_id required without newline or pipe")
    if not _is_name(channel):
        raise ValueError("channel required without newline or pipe")
    if type(channels) is not tuple or len(channels) == 0:
        raise ValueError("declared channels required")
    for declared in channels:
        if not _is_name(declared):
            raise ValueError("declared channels must be names")
    if channel not in channels:
        raise ValueError("channel is not declared: " + channel)
    if not _is_name(approver):
        raise ValueError("approver required without newline or pipe")
    if (not _is_uint(approved_at) or not _is_uint(expires_at)
            or not approved_at < expires_at):
        raise ValueError("approval must expire after approval instant")
    if type(max_attempts) is not int or max_attempts < 1:
        raise ValueError("max_attempts must be a positive integer")
    if not _is_uint(retry_delay):
        raise ValueError("retry_delay must be a non-negative integer")
    report = verify_package(sealed, files, registry=registry)
    if report.outcome != VERIFIED:
        raise ValueError("sealed package does not verify: "
                         + "; ".join(report.problems))
    if approved_at < sealed.sealed_at:
        raise ValueError("approval predates the seal")
    decision = authorize(registry, approver, RELEASE_SCOPE, approved_at)
    if not decision.allowed:
        raise ValueError("release not authorized: "
                         + "; ".join(decision.reasons))
    package_digest = _digest_bytes(package_canonical_bytes(sealed, files))
    if require_signed or approver_public_key is not None or approver_signature is not None or approver_pinned_public_key is not None or approver_pinned_fingerprint is not None:
        signed = (release_id, sealed.manifest.package_id, sealed.manifest.manifest_digest, sealed.seal_digest, package_digest, channel, approver, approved_at, expires_at, max_attempts, retry_delay)
        if not verify_signed_pinned("release-approval", signed, approver_public_key, approver_signature, approver_pinned_public_key, approver_pinned_fingerprint):
            raise ValueError("approver signature invalid or key not pinned; label/caller key alone insufficient")
    digest = _approval_digest(
        release_id, sealed.manifest.package_id,
        sealed.manifest.manifest_digest, sealed.seal_digest,
        package_digest, channel, approver, approved_at, expires_at,
        max_attempts, retry_delay)
    return ReleaseApproval(
        release_id, sealed.manifest.package_id,
        sealed.manifest.manifest_digest, sealed.seal_digest,
        package_digest, channel, approver, approved_at, expires_at,
        max_attempts, retry_delay, digest)


# --------------------------------------------------------- G7 ledger

@dataclass(frozen=True)
class DeliveryAttempt:
    release_id: str
    idempotency_key: str
    attempt_number: int
    output_digest: str
    attempted_at: int
    transport_outcome: str


@dataclass(frozen=True)
class DeliveryReceipt:
    release_id: str
    idempotency_key: str
    channel: str
    package_digest: str
    attempt_number: int
    delivered_at: int
    receipt_digest: str


@dataclass(frozen=True)
class Revocation:
    subject: str
    revoked_at: int
    reason: str


@dataclass(frozen=True)
class DeliveryLedger:
    approvals: tuple = ()
    attempts: tuple = ()
    receipts: tuple = ()
    revoked_releases: tuple = ()
    revoked_channels: tuple = ()


@dataclass(frozen=True)
class DeliveryResult:
    outcome: str
    ledger: DeliveryLedger
    receipt: object = None
    reasons: tuple = ()


def _receipt_digest(release_id, idempotency_key, channel,
                    package_digest, attempt_number, delivered_at):
    material = "|".join((
        _RECEIPT_MAGIC, release_id, idempotency_key, channel,
        package_digest, f"{attempt_number}", f"{delivered_at}"))
    return _digest_bytes(material.encode())


def receipt_problems(receipt, approval=None):
    """Structural and binding consistency of a presented receipt."""
    if type(receipt) is not DeliveryReceipt:
        return ["DeliveryReceipt required"]
    problems = []
    if not _is_name(receipt.release_id):
        problems.append("release_id required without newline or pipe")
    if not _is_name(receipt.idempotency_key):
        problems.append("idempotency_key required without newline or pipe")
    if not _is_name(receipt.channel):
        problems.append("channel required without newline or pipe")
    if not _is_hex_digest(receipt.package_digest):
        problems.append("package digest must be 64 lowercase hex chars")
    if type(receipt.attempt_number) is not int or receipt.attempt_number < 1:
        problems.append("attempt_number must be a positive integer")
    if not _is_uint(receipt.delivered_at):
        problems.append("delivered_at must be a non-negative integer")
    if not _is_hex_digest(receipt.receipt_digest):
        problems.append("receipt digest must be 64 lowercase hex chars")
    elif not problems:
        expected = _receipt_digest(
            receipt.release_id, receipt.idempotency_key,
            receipt.channel, receipt.package_digest,
            receipt.attempt_number, receipt.delivered_at)
        if receipt.receipt_digest != expected:
            problems.append("receipt digest does not match fields")
    if approval is not None and not problems:
        if receipt.release_id != approval.release_id:
            problems.append("receipt release does not match approval")
        if receipt.channel != approval.channel:
            problems.append("receipt channel does not match approval")
        if receipt.package_digest != approval.package_digest:
            problems.append("receipt package does not match approval")
        if not approval.approved_at <= receipt.delivered_at < approval.expires_at:
            problems.append("receipt delivered outside approval window")
        if receipt.attempt_number > approval.max_attempts:
            problems.append("receipt attempt exceeds approved budget")
    return problems


def _find_approval(ledger, release_id):
    for approval in ledger.approvals:
        if approval.release_id == release_id:
            return approval
    return None


def add_approval(ledger, approval):
    """Return a new ledger carrying the approval, or raise ValueError.

    Re-adding the identical approval is a no-op; a different approval
    under an existing release_id is refused, so an approval cannot be
    swapped after the fact.
    """
    problems = approval_problems(approval)
    if problems:
        raise ValueError("; ".join(problems))
    existing = _find_approval(ledger, approval.release_id)
    if existing is not None:
        if existing == approval:
            return ledger
        raise ValueError("release_id already approved with other terms")
    return DeliveryLedger(
        ledger.approvals + (approval,), ledger.attempts,
        ledger.receipts, ledger.revoked_releases,
        ledger.revoked_channels)


def _revoke(ledger, subject, revoked_at, reason, releases):
    if not _is_name(subject):
        raise ValueError("revocation subject required without newline or pipe")
    if not _is_uint(revoked_at):
        raise ValueError("revoked_at must be a non-negative integer")
    if not _is_reason(reason):
        raise ValueError("revocation reason required")
    existing = ledger.revoked_releases if releases else ledger.revoked_channels
    for revocation in existing:
        if revocation.subject == subject:
            return ledger
    entry = Revocation(subject, revoked_at, reason)
    if releases:
        return DeliveryLedger(
            ledger.approvals, ledger.attempts, ledger.receipts,
            ledger.revoked_releases + (entry,),
            ledger.revoked_channels)
    return DeliveryLedger(
        ledger.approvals, ledger.attempts, ledger.receipts,
        ledger.revoked_releases,
        ledger.revoked_channels + (entry,))


def revoke_release(ledger, release_id, *, revoked_at, reason):
    """Block every later attempt for this release. Idempotent.

    An existing receipt is kept: revocation after delivery stops
    further delivery without erasing the delivery record.
    """
    return _revoke(ledger, release_id, revoked_at, reason, True)


def revoke_channel(ledger, channel, *, revoked_at, reason):
    """Block every later attempt on this channel. Idempotent."""
    return _revoke(ledger, channel, revoked_at, reason, False)


def _is_revoked(revocations, subject):
    for revocation in revocations:
        if revocation.subject == subject:
            return True
    return False


def attempt_delivery(ledger, *, release_id, idempotency_key,
                     output_digest, now, transport_outcome):
    """Enforce and record one delivery attempt.

    The caller reports the transport outcome; enforcement runs first
    and a denied attempt records nothing. A delivered idempotency
    key replays as DUPLICATE with the original receipt. A failed key
    may retry after deterministic backoff within the attempt budget.
    """
    def denied(reason):
        return DeliveryResult(DENIED, ledger, None, (reason,))

    if not _is_name(release_id):
        return denied("release_id required without newline or pipe")
    if not _is_name(idempotency_key):
        return denied("idempotency_key required without newline or pipe")
    if not _is_hex_digest(output_digest):
        return denied("output digest must be 64 lowercase hex chars")
    if not _is_uint(now):
        return denied("now must be a non-negative integer")
    if transport_outcome not in (TRANSPORT_DELIVERED, TRANSPORT_FAILED):
        return denied("unknown transport outcome")
    approval = _find_approval(ledger, release_id)
    if approval is None:
        return denied("no approval for release: " + release_id)
    problems = approval_problems(approval)
    if problems:
        return denied("approval is not consistent: "
                      + "; ".join(problems))
    for receipt in ledger.receipts:
        if receipt.idempotency_key == idempotency_key:
            if (receipt.release_id == release_id
                    and receipt.package_digest == output_digest):
                return DeliveryResult(
                    DUPLICATE, ledger, receipt,
                    ("idempotency key already delivered",))
            return denied("idempotency key bound to a different "
                          "release or output")
    for receipt in ledger.receipts:
        if receipt.release_id == release_id:
            return denied("release already delivered")
    for attempt in ledger.attempts:
        if (attempt.idempotency_key == idempotency_key
                and (attempt.release_id != release_id
                     or attempt.output_digest != output_digest)):
            return denied("idempotency key bound to a different "
                          "release or output")
    if _is_revoked(ledger.revoked_releases, release_id):
        return denied("release revoked")
    if _is_revoked(ledger.revoked_channels, approval.channel):
        return denied("channel revoked: " + approval.channel)
    if now < approval.approved_at:
        return denied("approval not yet valid")
    if now >= approval.expires_at:
        return denied("approval expired")
    if output_digest != approval.package_digest:
        return denied("output digest does not match approved package")
    prior = [attempt for attempt in ledger.attempts
             if attempt.release_id == release_id]
    if len(prior) >= approval.max_attempts:
        return denied("attempt budget exhausted")
    if prior:
        last = prior[-1]
        if now < last.attempted_at:
            return denied("attempt clock rollback rejected")
        due = last.attempted_at + approval.retry_delay * len(prior)
        if now < due:
            return denied("retry not yet due")
    attempt = DeliveryAttempt(
        release_id, idempotency_key, len(prior) + 1, output_digest,
        now, transport_outcome)
    attempts = ledger.attempts + (attempt,)
    if transport_outcome == TRANSPORT_FAILED:
        updated = DeliveryLedger(
            ledger.approvals, attempts, ledger.receipts,
            ledger.revoked_releases, ledger.revoked_channels)
        if len(prior) + 1 >= approval.max_attempts:
            return DeliveryResult(
                FAILED_EXHAUSTED, updated, None,
                ("attempt budget exhausted by failure",))
        return DeliveryResult(
            FAILED_RETRYABLE, updated, None,
            ("transport failed; retry after backoff",))
    receipt = DeliveryReceipt(
        release_id, idempotency_key, approval.channel,
        approval.package_digest, attempt.attempt_number, now,
        _receipt_digest(release_id, idempotency_key, approval.channel,
                        approval.package_digest,
                        attempt.attempt_number, now))
    updated = DeliveryLedger(
        ledger.approvals, attempts, ledger.receipts + (receipt,),
        ledger.revoked_releases, ledger.revoked_channels)
    return DeliveryResult(DELIVERED, updated, receipt, ())


def _attempt_problems(attempt):
    if type(attempt) is not DeliveryAttempt:
        return ["DeliveryAttempt required"]
    problems = []
    if not _is_name(attempt.release_id):
        problems.append("release_id required without newline or pipe")
    if not _is_name(attempt.idempotency_key):
        problems.append("idempotency_key required without newline "
                        "or pipe")
    if (type(attempt.attempt_number) is not int
            or attempt.attempt_number < 1):
        problems.append("attempt_number must be a positive integer")
    if not _is_hex_digest(attempt.output_digest):
        problems.append("output digest must be 64 lowercase hex chars")
    if not _is_uint(attempt.attempted_at):
        problems.append("attempted_at must be a non-negative integer")
    if attempt.transport_outcome not in (TRANSPORT_DELIVERED,
                                         TRANSPORT_FAILED):
        problems.append("unknown transport outcome")
    return problems


def _revocation_problems(revocation):
    if type(revocation) is not Revocation:
        return ["Revocation required"]
    problems = []
    if not _is_name(revocation.subject):
        problems.append("revocation subject required without newline "
                        "or pipe")
    if not _is_uint(revocation.revoked_at):
        problems.append("revoked_at must be a non-negative integer")
    if not _is_reason(revocation.reason):
        problems.append("revocation reason required")
    return problems


def reconcile_ledger(ledger):
    """Re-check the whole ledger; return a list of problems.

    An empty list means: every approval is consistent and no
    release_id carries duplicate approvals; every attempt and
    receipt binds to an approval (no orphans); no idempotency key
    is bound to two releases/outputs or delivered twice and no
    release delivered more than once; each release's attempts are
    numbered sequentially from 1, run at non-decreasing instants
    (monotonic, no clock rollback), and respect the deterministic
    retry backoff ``attempt_delivery`` enforces; every receipt
    matches a delivered attempt and every delivered attempt has
    its receipt, with no attempt after delivery; and no attempt
    exceeded its budget, ran after its release or channel was
    revoked, or ran outside its approval window. It proves
    nothing about any real channel; live evidence remains OPEN-G7.
    """
    if type(ledger) is not DeliveryLedger:
        return ["DeliveryLedger required"]
    problems = []

    approvals_by_id = {}
    for approval in ledger.approvals:
        if type(approval) is not ReleaseApproval:
            problems.append("approval entry is not a ReleaseApproval")
            continue
        for problem in approval_problems(approval):
            problems.append("approval %s: %s"
                            % (approval.release_id, problem))
        if approval.release_id in approvals_by_id:
            problems.append("duplicate approval for release: %s"
                            % (approval.release_id,))
        else:
            approvals_by_id[approval.release_id] = approval

    revocations = {"release": [], "channel": []}
    for label, entries in (("release", ledger.revoked_releases),
                           ("channel", ledger.revoked_channels)):
        seen_subjects = []
        for revocation in entries:
            for problem in _revocation_problems(revocation):
                problems.append("%s revocation: %s" % (label, problem))
            if type(revocation) is not Revocation:
                continue
            if revocation.subject in seen_subjects:
                problems.append("duplicate %s revocation: %s"
                                % (label, revocation.subject))
            seen_subjects.append(revocation.subject)
            revocations[label].append(revocation)

    attempts_by_release = {}
    key_bindings = {}
    for attempt in ledger.attempts:
        if type(attempt) is not DeliveryAttempt:
            problems.append("attempt entry is not a DeliveryAttempt")
            continue
        for problem in _attempt_problems(attempt):
            problems.append("attempt %s: %s"
                            % (attempt.idempotency_key, problem))
        if attempt.release_id not in approvals_by_id:
            problems.append("orphan attempt without approval: %s"
                            % (attempt.release_id,))
        binding = (attempt.release_id, attempt.output_digest)
        if attempt.idempotency_key in key_bindings:
            if key_bindings[attempt.idempotency_key] != binding:
                problems.append(
                    "idempotency key bound to a different release "
                    "or output: %s" % (attempt.idempotency_key,))
        else:
            key_bindings[attempt.idempotency_key] = binding
        attempts_by_release.setdefault(attempt.release_id,
                                       []).append(attempt)

    receipts_by_release = {}
    seen_keys = []
    for receipt in ledger.receipts:
        if type(receipt) is not DeliveryReceipt:
            problems.append("receipt entry is not a DeliveryReceipt")
            continue
        approval = approvals_by_id.get(receipt.release_id)
        if approval is None:
            problems.append("receipt without approval: %s"
                            % (receipt.release_id,))
        for problem in receipt_problems(receipt, approval):
            problems.append("receipt %s: %s"
                            % (receipt.idempotency_key, problem))
        if receipt.idempotency_key in seen_keys:
            problems.append("idempotency key delivered twice: %s"
                            % (receipt.idempotency_key,))
        seen_keys.append(receipt.idempotency_key)
        if receipt.release_id in receipts_by_release:
            problems.append("release delivered more than once: %s"
                            % (receipt.release_id,))
        receipts_by_release.setdefault(receipt.release_id,
                                       []).append(receipt)

    for release_id, approval in approvals_by_id.items():
        attempts = attempts_by_release.get(release_id, [])
        receipts = receipts_by_release.get(release_id, [])
        if (type(approval.max_attempts) is int
                and len(attempts) > approval.max_attempts):
            problems.append("attempt budget exceeded: " + release_id)
        window_known = (_is_uint(approval.approved_at)
                        and _is_uint(approval.expires_at))
        delivered_seen = False
        for index, attempt in enumerate(attempts):
            if delivered_seen:
                problems.append("attempt after delivery: "
                                + release_id)
            if attempt.transport_outcome == TRANSPORT_DELIVERED:
                delivered_seen = True
            if attempt.attempt_number != index + 1:
                problems.append(
                    "attempt numbers not sequential for release: "
                    + release_id)
            if attempt.output_digest != approval.package_digest:
                problems.append("attempt output differs from "
                                "approval: " + release_id)
            if (window_known and _is_uint(attempt.attempted_at)
                    and not approval.approved_at
                    <= attempt.attempted_at < approval.expires_at):
                problems.append("attempt outside approval window: "
                                + release_id)
            if index > 0:
                previous = attempts[index - 1]
                if (_is_uint(attempt.attempted_at)
                        and _is_uint(previous.attempted_at)):
                    if attempt.attempted_at < previous.attempted_at:
                        problems.append(
                            "non-monotonic attempt time for "
                            "release: " + release_id)
                    elif _is_uint(approval.retry_delay):
                        # attempt_delivery: a retry is due at
                        # last + retry_delay * len(prior attempts);
                        # here len(prior) is this attempt's index.
                        due = (previous.attempted_at
                               + approval.retry_delay * index)
                        if attempt.attempted_at < due:
                            problems.append(
                                "attempt before retry backoff due "
                                "for release: " + release_id)
            if _is_uint(attempt.attempted_at):
                for revocation in revocations["release"]:
                    if (revocation.subject == release_id
                            and _is_uint(revocation.revoked_at)
                            and attempt.attempted_at
                            >= revocation.revoked_at):
                        problems.append(
                            "attempt after release revocation: "
                            + release_id)
                for revocation in revocations["channel"]:
                    if (revocation.subject == approval.channel
                            and _is_uint(revocation.revoked_at)
                            and attempt.attempted_at
                            >= revocation.revoked_at):
                        problems.append(
                            "attempt after channel revocation: "
                            + release_id)
        delivered = [attempt for attempt in attempts
                     if attempt.transport_outcome
                     == TRANSPORT_DELIVERED]
        if len(delivered) > 1:
            problems.append("multiple delivered attempts for "
                            "release: " + release_id)
        for receipt in receipts:
            matched = any(
                attempt.idempotency_key == receipt.idempotency_key
                and attempt.attempt_number == receipt.attempt_number
                and attempt.attempted_at == receipt.delivered_at
                and attempt.output_digest == receipt.package_digest
                for attempt in delivered)
            if not matched:
                problems.append(
                    "receipt without matching delivered attempt: %s"
                    % (receipt.idempotency_key,))
        for attempt in delivered:
            matched = any(
                receipt.idempotency_key == attempt.idempotency_key
                and receipt.attempt_number == attempt.attempt_number
                and receipt.delivered_at == attempt.attempted_at
                and receipt.package_digest == attempt.output_digest
                for receipt in receipts)
            if not matched:
                problems.append(
                    "delivered attempt without receipt: %s"
                    % (attempt.idempotency_key,))
    return problems
