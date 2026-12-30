"""G8 local exercise: review and adoption workflow end to end.

Executes locally what can be executed without an independent
reviewer, authenticated identities, or an owner adoption decision:
a Batch 6 review subject binds one exact artifact digest and
policy version, distinct reviewer labels must reach quorum on that
exact digest, approvals recorded for changed content are stale,
the author label cannot review, one label counts once with its
latest decision controlling, any current REJECT or
REQUEST_CHANGES blocks, and a local adoption record is produced
only when quorum is present together with an owner decision
reference. An evidence bundle carrying this exercise at
integration kind still leaves both G8 steps as gaps, because
G8-1 and G8-2 each require independent evidence.

Known limitations, demonstrated not hidden: reviewer and owner
identities are labels, so directly constructed approval records
and any non-empty owner reference produce a local ADOPTED record;
the same owner reference is not bound to one subject, digest, or
policy; approvals do not bind the policy version or subject
digest, so changing only the policy reuses them; evaluation does
not recompute the subject digest, so a manually altered subject
carrying the old digest is still evaluated; aliases count as
distinct reviewers; and caller-supplied decision times have no
trusted-time or future bound, so a future-dated approval can
override an earlier rejection. The artifact digest is supplied
by the caller and is not recomputed here from specification
bytes. Independent review sign-off on the exact specification
digest and later owner adoption remain required. D-ADOPTION
option A, settled 2026-12-30, is deferral until that review, so
this
integration-kind local exercise closes no step: G8 remains OPEN,
0 steps close, Q6 remains GATE FAIL / DO NOT QUALIFY.
"""
from dataclasses import dataclass

from .closure_batch6 import (
    ADOPTED, APPROVE, NOT_ADOPTED, REJECT, REQUEST_CHANGES,
    EvidenceItem, ReviewDecision, ReviewSubject,
    build_evidence_bundle, bundle_gaps, evaluate_adoption,
    make_review_subject, record_review_decision)

LOCAL_ONLY = "LOCAL_EXERCISE_ONLY"
EXERCISE_OK = "REVIEW_ADOPTION_LOCAL"
EXERCISE_FAIL = "EXERCISE_FAIL_CLOSED"
EVIDENCE_KIND = "integration"  # never "independent"

_SUBJECT_ID = "local-spec-review"
_AUTHOR = "local-author"
_POLICY = "policy-v1"
_OWNER_REF = "local-owner-ref"
_DIGEST = (
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
_CHANGED_DIGEST = (
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")


@dataclass(frozen=True)
class G8LocalResult:
    status: str
    outcome: str
    evidence_kind: str
    exact_digest_quorum_enforced: bool
    material_change_invalidates: bool
    author_and_duplicates_enforced: bool
    latest_decision_and_blockers_enforced: bool
    owner_reference_required: bool
    integration_evidence_insufficient: bool
    forged_reviewer_decisions_accepted: bool
    owner_ref_not_bound_or_authenticated: bool
    policy_change_reuses_approvals: bool
    subject_digest_not_verified: bool
    reviewer_aliases_count_separately: bool
    future_decision_time_accepted: bool
    steps_closed: int
    gates_closed: int
    reasons: tuple


def _subject(digest=_DIGEST, policy=_POLICY, required=2):
    return make_review_subject(
        _SUBJECT_ID, digest, policy, _AUTHOR, required)


def _approval(subject, reviewer, decided_at):
    return record_review_decision(
        subject, reviewer, APPROVE, decided_at)


def _quorum(subject):
    return (
        _approval(subject, "reviewer-a", 10),
        _approval(subject, "reviewer-b", 11),
    )


def _refused(call):
    try:
        call()
    except ValueError:
        return True
    return False


def run_local_exercise():
    reasons = []
    exact_ok = change_ok = author_ok = False
    latest_ok = owner_ok = evidence_ok = False
    forged = owner_unbound = policy_reuse = False
    subject_unverified = aliases = future_time = False
    try:
        subject = _subject()
        quorum = _quorum(subject)
        adopted = evaluate_adoption(subject, quorum, _OWNER_REF)
        other_subject = make_review_subject(
            "other-review", _DIGEST, _POLICY, _AUTHOR, 2)
        exact_ok = (
            adopted.status == ADOPTED
            and adopted.approvals == ("reviewer-a", "reviewer-b")
            and adopted.artifact_digest == _DIGEST
            and evaluate_adoption(
                subject, quorum[:1], _OWNER_REF).status
            == NOT_ADOPTED
            and evaluate_adoption(
                subject, _quorum(other_subject),
                _OWNER_REF).status == NOT_ADOPTED)

        # A material change creates a different artifact digest;
        # approvals for the earlier digest are stale and cannot
        # ride on the changed subject, even with an owner ref.
        changed = _subject(digest=_CHANGED_DIGEST)
        stale = evaluate_adoption(changed, quorum, _OWNER_REF)
        explicit_stale = evaluate_adoption(
            subject,
            (record_review_decision(
                subject, "reviewer-a", APPROVE, 10,
                artifact_digest=_CHANGED_DIGEST),
             _approval(subject, "reviewer-b", 11)),
            _OWNER_REF)
        change_ok = (
            stale.status == NOT_ADOPTED
            and stale.approvals == ()
            and explicit_stale.status == NOT_ADOPTED
            and explicit_stale.approvals == ("reviewer-b",))

        # The author label is refused at recording time and a
        # directly constructed author decision is filtered out.
        # Repeating one reviewer label cannot manufacture quorum.
        fabricated_author = ReviewDecision(
            _SUBJECT_ID, _DIGEST, _AUTHOR, APPROVE, 12)
        duplicates = (
            _approval(subject, "reviewer-a", 10),
            _approval(subject, "reviewer-a", 11),
        )
        author_ok = (
            _refused(lambda: record_review_decision(
                subject, _AUTHOR, APPROVE, 10))
            and evaluate_adoption(
                subject, quorum[:1] + (fabricated_author,),
                _OWNER_REF).status == NOT_ADOPTED
            and evaluate_adoption(
                subject, duplicates, _OWNER_REF).status
            == NOT_ADOPTED)

        # Per reviewer, the latest current decision controls.
        # A later approval can supersede that reviewer's earlier
        # rejection, while another reviewer's current
        # REQUEST_CHANGES blocks despite quorum approvals.
        rejected = quorum + (
            record_review_decision(
                subject, "reviewer-a", REJECT, 20),)
        superseded = rejected + (
            _approval(subject, "reviewer-a", 21),)
        changes_requested = quorum + (
            record_review_decision(
                subject, "reviewer-c", REQUEST_CHANGES, 20),)
        rejected_record = evaluate_adoption(
            subject, rejected, _OWNER_REF)
        latest_ok = (
            rejected_record.status == NOT_ADOPTED
            and "reviewer-a: REJECT" in rejected_record.blockers
            and evaluate_adoption(
                subject, superseded, _OWNER_REF).status == ADOPTED
            and evaluate_adoption(
                subject, changes_requested,
                _OWNER_REF).status == NOT_ADOPTED)

        # Quorum alone is not a local adoption record: a
        # non-empty owner decision reference is also required.
        owner_ok = (
            evaluate_adoption(subject, quorum).status
            == NOT_ADOPTED
            and evaluate_adoption(
                subject, quorum, "   ").status == NOT_ADOPTED
            and evaluate_adoption(
                subject, quorum, _OWNER_REF).status == ADOPTED)

        # This exercise is integration evidence. Both G8 steps
        # require independent evidence, so both remain gaps.
        bundle = build_evidence_bundle((
            EvidenceItem("G8-1", EVIDENCE_KIND,
                         "local-review-exercise", _DIGEST),
            EvidenceItem("G8-2", EVIDENCE_KIND,
                         "local-adoption-exercise",
                         _CHANGED_DIGEST),
        ))
        gaps = {}
        for gap in bundle_gaps(bundle):
            gaps[gap.step_id] = gap
        evidence_ok = (
            gaps["G8-1"].required_kind == "independent"
            and gaps["G8-1"].present_kinds == (EVIDENCE_KIND,)
            and gaps["G8-2"].required_kind == "independent"
            and gaps["G8-2"].present_kinds == (EVIDENCE_KIND,))

        # Limitation: approval records can be constructed
        # directly under invented reviewer labels. No identity,
        # signature, or independent party is authenticated.
        forged_decisions = (
            ReviewDecision(_SUBJECT_ID, _DIGEST,
                           "invented-reviewer-a", APPROVE, 10),
            ReviewDecision(_SUBJECT_ID, _DIGEST,
                           "invented-reviewer-b", APPROVE, 11),
        )
        forged = evaluate_adoption(
            subject, forged_decisions,
            "invented-owner-ref").status == ADOPTED

        # Limitation: an owner reference is only a non-empty
        # label. The same reference adopts a different subject
        # and digest; it is bound to neither.
        owner_unbound = (
            evaluate_adoption(
                subject, quorum, _OWNER_REF).status == ADOPTED
            and evaluate_adoption(
                changed, _quorum(changed),
                _OWNER_REF).status == ADOPTED)

        # Limitation: decisions bind subject id and artifact
        # digest, not policy version or subject digest. A
        # policy-only change therefore reuses prior approvals.
        policy_changed = _subject(policy="policy-v2")
        policy_reuse = (
            policy_changed.subject_digest != subject.subject_digest
            and evaluate_adoption(
                policy_changed, quorum,
                _OWNER_REF).status == ADOPTED)

        # Limitation: evaluation does not recompute the subject
        # digest from subject fields. A manually altered subject
        # retaining the original digest is still evaluated.
        altered_subject = ReviewSubject(
            subject.subject_id, subject.artifact_digest,
            "policy-v2", "different-author", 1,
            subject.subject_digest)
        subject_unverified = evaluate_adoption(
            altered_subject, quorum[:1],
            _OWNER_REF).status == ADOPTED

        # Limitation: distinct labels are treated as distinct
        # reviewers, so aliases for one party can reach quorum.
        aliases = evaluate_adoption(
            subject,
            (_approval(subject, "reviewer-a", 10),
             _approval(subject, "reviewer-a-alias", 11)),
            _OWNER_REF).status == ADOPTED

        # Limitation: decision times are caller-supplied with
        # no trusted clock or future bound. A future-dated
        # approval supersedes an earlier rejection locally.
        future_time = evaluate_adoption(
            subject,
            (record_review_decision(
                subject, "reviewer-a", REJECT, 20),
             _approval(subject, "reviewer-b", 21),
             _approval(subject, "reviewer-a", 999999)),
            _OWNER_REF).status == ADOPTED
    except Exception:  # fail closed, never raise out
        reasons.append("exercise error")

    checks = (exact_ok, change_ok, author_ok, latest_ok,
              owner_ok, evidence_ok)
    if not exact_ok:
        reasons.append("exact-digest quorum was not enforced")
    if not change_ok:
        reasons.append(
            "material change did not invalidate approvals")
    if not author_ok:
        reasons.append(
            "author or duplicate reviewer handling failed")
    if not latest_ok:
        reasons.append(
            "latest decision or blocker handling failed")
    if not owner_ok:
        reasons.append("owner reference was not required")
    if not evidence_ok:
        reasons.append(
            "integration evidence was treated as sufficient")
    if forged:
        reasons.append(
            "directly constructed approvals under invented "
            "reviewer labels are accepted: reviewer identity "
            "and independence are not authenticated (OPEN-G8)")
    if owner_unbound:
        reasons.append(
            "the same owner reference adopts different subjects: "
            "owner identity and decision binding are not "
            "authenticated (OPEN-G8)")
    if policy_reuse:
        reasons.append(
            "policy-only change reuses prior approvals: "
            "decisions do not bind policy version or subject "
            "digest (OPEN-G8)")
    if subject_unverified:
        reasons.append(
            "altered subject carrying the original subject "
            "digest is evaluated: subject digest is not "
            "recomputed during evaluation (OPEN-G8)")
    if aliases:
        reasons.append(
            "reviewer aliases count separately: distinct labels "
            "are not proof of distinct independent reviewers "
            "(OPEN-G8)")
    if future_time:
        reasons.append(
            "future-dated approval supersedes rejection: "
            "decision times are caller-supplied without trusted "
            "time (OPEN-G8)")
    reasons.append(
        "independent review sign-off on the exact specification "
        "digest and later owner adoption remain required; "
        "D-ADOPTION option A is deferral, not adoption; "
        "the caller-supplied artifact digest is not recomputed "
        "from specification bytes here, and this in-process "
        "exercise is not independent evidence (OPEN-G8)")
    return G8LocalResult(
        status=LOCAL_ONLY,
        outcome=EXERCISE_OK if all(checks) else EXERCISE_FAIL,
        evidence_kind=EVIDENCE_KIND,
        exact_digest_quorum_enforced=exact_ok,
        material_change_invalidates=change_ok,
        author_and_duplicates_enforced=author_ok,
        latest_decision_and_blockers_enforced=latest_ok,
        owner_reference_required=owner_ok,
        integration_evidence_insufficient=evidence_ok,
        forged_reviewer_decisions_accepted=forged,
        owner_ref_not_bound_or_authenticated=owner_unbound,
        policy_change_reuses_approvals=policy_reuse,
        subject_digest_not_verified=subject_unverified,
        reviewer_aliases_count_separately=aliases,
        future_decision_time_accepted=future_time,
        steps_closed=0,
        gates_closed=0,
        reasons=tuple(reasons),
    )
