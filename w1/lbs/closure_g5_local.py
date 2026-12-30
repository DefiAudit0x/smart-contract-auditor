"""G5 local exercise: authority rotation and revocation end to end.

Executes locally what can be executed without a root custody
arrangement, real keys, or live grant issuance: a Batch 2
authority registry issues scoped expiring grants, revocation
denies a grant and blocks reissue of its id, and root rotation
keeps previous-version grants valid only inside a bounded
overlap window (exclusive), after which they are retired.
Issuance under a non-current root version, rotation to a
non-newer version, and a non-future overlap bound must all
fail closed, and a second rotation retires grants older than
the immediately previous version even inside its overlap.

Known limitations, demonstrated not hidden: issuer and subject
are labels, so any caller can construct a registry carrying a
grant under any issuer name and authorization allows it -- no
signature or custody binds a grant to a real root; replaying
an older registry snapshot revives a revoked grant and the
pre-rotation root, because nothing anchors the latest registry
outside caller storage; and the caller supplies the instant,
so rolling that instant back revives an expired grant. Root
custody evidence under settled D-ROOT-CUSTODY option A, live
scoped issuance and rotation evidence, and independent review
remain required, so this
integration-kind local exercise closes no step: G5 remains
OPEN, 0 steps close, Q6 remains GATE FAIL / DO NOT QUALIFY.
"""
from dataclasses import dataclass

from .closure_batch2 import (
    ALLOWED, DENIED, AuthorityRegistry, Grant, authorize,
    issue_grant, revoke_grant, rotate_root)

LOCAL_ONLY = "LOCAL_EXERCISE_ONLY"
EXERCISE_OK = "AUTHORITY_ROTATION_LOCAL"
EXERCISE_FAIL = "EXERCISE_FAIL_CLOSED"
EVIDENCE_KIND = "integration"  # never "live" or "independent"

_ISSUER = "local-root"


@dataclass(frozen=True)
class G5LocalResult:
    status: str
    outcome: str
    evidence_kind: str
    scoped_grant_enforced: bool
    revocation_enforced: bool
    overlap_window_enforced: bool
    rotation_without_overlap_retires: bool
    second_rotation_retires_older: bool
    invalid_rotation_refused: bool
    forged_issuer_label_accepted: bool
    stale_snapshot_revives_revoked: bool
    clock_rollback_revives_expired: bool
    steps_closed: int
    gates_closed: int
    reasons: tuple


def _grant(grant_id="g-1", subject="sealer", scopes=("seal",),
           issued_at=100, expires_at=1000, key_version=1,
           issuer=_ISSUER):
    return Grant(grant_id=grant_id, subject=subject, scopes=scopes,
                 issued_at=issued_at, expires_at=expires_at,
                 key_version=key_version, issuer=issuer)


def _refused(call):
    try:
        call()
    except ValueError:
        return True
    return False


def run_local_exercise():
    reasons = []
    scoped_ok = revocation_ok = overlap_ok = False
    no_overlap_ok = second_ok = invalid_ok = False
    forged = stale_revives = rollback_revives = False
    try:
        registry = issue_grant(AuthorityRegistry(), _grant())

        # A grant authorizes only its subject, only its scopes,
        # and only inside [issued_at, expires_at).
        scoped_ok = (
            authorize(registry, "sealer", "seal", 100).outcome
            == ALLOWED
            and authorize(registry, "sealer", "seal", 999).outcome
            == ALLOWED
            and authorize(registry, "sealer", "release",
                          500).outcome == DENIED
            and authorize(registry, "other", "seal", 500).outcome
            == DENIED
            and authorize(registry, "sealer", "seal", 99).outcome
            == DENIED
            and authorize(registry, "sealer", "seal", 1000).outcome
            == DENIED)

        # Revocation denies the grant, is idempotent, and the
        # revoked id can never be reissued.
        revoked = revoke_grant(registry, "g-1")
        revocation_ok = (
            authorize(revoked, "sealer", "seal", 500).outcome
            == DENIED
            and revoke_grant(revoked, "g-1") == revoked
            and _refused(lambda: issue_grant(revoked, _grant()))
            and _refused(lambda: issue_grant(registry, _grant())))

        # Rotation with a bounded overlap: the old-version
        # grant stays valid strictly before overlap_until and
        # is retired at and after it; a new-version grant is
        # valid throughout; issuing under the old version is
        # refused once rotation has happened.
        rotated = rotate_root(registry, 2, now=500,
                              overlap_until=600)
        rotated = issue_grant(
            rotated, _grant(grant_id="g-2", subject="releaser",
                            scopes=("release",), issued_at=500,
                            key_version=2))
        overlap_ok = (
            authorize(rotated, "sealer", "seal", 500).outcome
            == ALLOWED
            and authorize(rotated, "sealer", "seal", 599).outcome
            == ALLOWED
            and authorize(rotated, "sealer", "seal", 600).outcome
            == DENIED
            and authorize(rotated, "sealer", "seal", 700).outcome
            == DENIED
            and authorize(rotated, "releaser", "release",
                          700).outcome == ALLOWED
            and _refused(lambda: issue_grant(
                rotated, _grant(grant_id="g-3", issued_at=500,
                                key_version=1))))

        # Rotation without an overlap window retires
        # old-version grants immediately.
        hard = rotate_root(registry, 2, now=500)
        no_overlap_ok = (
            authorize(hard, "sealer", "seal", 500).outcome
            == DENIED)

        # A second rotation keeps only the immediately
        # previous version inside its overlap: the version-1
        # grant stays retired even before the new bound.
        twice = rotate_root(rotated, 3, now=550,
                            overlap_until=900)
        second_ok = (
            authorize(twice, "sealer", "seal", 560).outcome
            == DENIED
            and authorize(twice, "releaser", "release",
                          560).outcome == ALLOWED
            and authorize(twice, "releaser", "release",
                          900).outcome == DENIED)

        # Rotation must move strictly forward and any overlap
        # bound must lie strictly after the rotation instant.
        invalid_ok = (
            _refused(lambda: rotate_root(registry, 1, now=500))
            and _refused(lambda: rotate_root(rotated, 2, now=550))
            and _refused(lambda: rotate_root(
                registry, 2, now=500, overlap_until=500))
            and _refused(lambda: rotate_root(
                registry, 2, now=500, overlap_until=400)))

        # Limitation: the issuer is a label, not proof. A
        # grant constructed under any issuer name authorizes;
        # no signature or custody binds it to a real root.
        forged_registry = issue_grant(
            AuthorityRegistry(),
            _grant(issuer="anyone-at-all"))
        forged = authorize(forged_registry, "sealer", "seal",
                           500).outcome == ALLOWED

        # Limitation: an older registry snapshot still
        # authorizes after revocation and rotation, because
        # the latest registry is not anchored anywhere.
        stale_revives = (
            authorize(registry, "sealer", "seal", 500).outcome
            == ALLOWED
            and authorize(revoked, "sealer", "seal", 500).outcome
            == DENIED)

        # Limitation: the caller supplies the instant, so
        # evaluating at an earlier instant revives a grant
        # that is expired at the real instant.
        rollback_revives = (
            authorize(registry, "sealer", "seal", 1500).outcome
            == DENIED
            and authorize(registry, "sealer", "seal", 500).outcome
            == ALLOWED)
    except Exception as exc:  # fail closed, never raise out
        reasons.append("exercise error: " + exc.__class__.__name__)

    checks = (scoped_ok, revocation_ok, overlap_ok,
              no_overlap_ok, second_ok, invalid_ok)
    if not scoped_ok:
        reasons.append("scoped grant window was not enforced")
    if not revocation_ok:
        reasons.append("revocation was not enforced")
    if not overlap_ok:
        reasons.append("rotation overlap window was not enforced")
    if not no_overlap_ok:
        reasons.append(
            "rotation without overlap did not retire old grants")
    if not second_ok:
        reasons.append(
            "second rotation did not retire older versions")
    if not invalid_ok:
        reasons.append("invalid rotation was accepted")
    if forged:
        reasons.append(
            "grant under a forged issuer label is accepted: "
            "issuer identity is not authenticated and no root "
            "custody exists (OPEN-G5)")
    if stale_revives:
        reasons.append(
            "stale registry snapshot revives a revoked grant: "
            "latest registry is not anchored outside caller "
            "storage (OPEN-G5)")
    if rollback_revives:
        reasons.append(
            "caller-supplied instant rollback revives an "
            "expired grant: no trusted time binds evaluation "
            "(OPEN-G5)")
    reasons.append(
        "D-ROOT-CUSTODY settled option A; custody, live scoped "
        "issuance and rotation evidence, and independent review "
        "remain required; in-process "
        "exercise is not live evidence (OPEN-G5)")
    ok = all(checks)
    return G5LocalResult(
        status=LOCAL_ONLY,
        outcome=EXERCISE_OK if ok else EXERCISE_FAIL,
        evidence_kind=EVIDENCE_KIND,
        scoped_grant_enforced=scoped_ok,
        revocation_enforced=revocation_ok,
        overlap_window_enforced=overlap_ok,
        rotation_without_overlap_retires=no_overlap_ok,
        second_rotation_retires_older=second_ok,
        invalid_rotation_refused=invalid_ok,
        forged_issuer_label_accepted=forged,
        stale_snapshot_revives_revoked=stale_revives,
        clock_rollback_revives_expired=rollback_revives,
        steps_closed=0,
        gates_closed=0,
        reasons=tuple(reasons),
    )
