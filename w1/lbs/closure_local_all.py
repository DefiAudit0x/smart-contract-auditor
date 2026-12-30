"""Combined runner for the G1-G9/K13 local closure exercises.

Runs every local exercise in one deterministic pass and aggregates
the outcomes fail-closed: a branch counts as ok only when its
exercise reports the expected local outcome, LOCAL_EXERCISE_ONLY
status, integration evidence kind, and zero steps/gates closed.
Any exception, unexpected outcome, stronger evidence claim, or
closure claim from a runner fails that branch, so no runner can
smuggle live/independent evidence or a closure through the
aggregate.

The G7 exercise rebuilds the full route inventory, which is
expensive, so it runs only when include_g7_inventory=True (or a
G7 runner is injected); otherwise G7 is reported NOT_RUN and the
combined outcome is incomplete, never ok.

This is integration-kind local evidence only. The ten owner
decisions are settled, but live delivery/capture/migration
evidence, independent review and
recompute, and a qualified K13 provider remain pending, so every
branch remains OPEN, 0/35 steps close, and Q6 remains
GATE FAIL / DO NOT QUALIFY.
"""
from dataclasses import dataclass

from . import closure_g1_local as _g1
from . import closure_g2_local as _g2
from . import closure_g3_local as _g3
from . import closure_g4_local as _g4
from . import closure_g5_local as _g5
from . import closure_g6_local as _g6
from . import closure_g7_local as _g7
from . import closure_g8_local as _g8
from . import closure_g9_local as _g9
from . import closure_k13_local as _k13
from .closure_batch2 import AuthorityRegistry, Grant, issue_grant
from .closure_batch4 import PackageFile

LOCAL_ONLY = "LOCAL_EXERCISE_ONLY"
COMBINED_OK = "COMBINED_LOCAL_OK"
COMBINED_INCOMPLETE = "COMBINED_INCOMPLETE_LOCAL"
EXERCISE_FAIL = "EXERCISE_FAIL_CLOSED"
NOT_RUN = "NOT_RUN_INVENTORY_REQUIRED"
EVIDENCE_KIND = "integration"  # never "live" or "independent"

BRANCHES = (
    "G1", "G2", "G3", "G4", "G5",
    "G6", "G7", "G8", "G9", "K13",
)

_EXPECTED_OK = {
    "G1": _g1.EXERCISE_OK,
    "G2": _g2.EXERCISE_OK,
    "G3": _g3.EXERCISE_OK,
    "G4": _g4.EXERCISE_OK,
    "G5": _g5.EXERCISE_OK,
    "G6": _g6.EXERCISE_OK,
    "G7": _g7.ENFORCEMENT_OK,
    "G8": _g8.EXERCISE_OK,
    "G9": _g9.EXERCISE_OK,
    "K13": _k13.EXERCISE_OK,
}


@dataclass(frozen=True)
class ExerciseSummary:
    branch: str
    outcome: str
    ok: bool
    evidence_kind: str
    steps_closed: int
    gates_closed: int
    reasons: tuple


@dataclass(frozen=True)
class CombinedLocalResult:
    status: str
    outcome: str
    evidence_kind: str
    summaries: tuple
    exercises_run: int
    exercises_ok: int
    exercises_failed: int
    exercises_not_run: int
    steps_closed: int
    gates_closed: int
    q6: str
    reasons: tuple


def _run_g1():
    grant = Grant("g-seal", "sealer", ("seal",), 0, 1000, 1, "owner")
    registry = issue_grant(AuthorityRegistry(), grant)
    files = (
        PackageFile("src/main.py", b"print('hi')\n"),
        PackageFile("README.md", b"# pkg\n"),
        PackageFile("empty.txt", b""),
    )
    return _g1.run_local_exercise(
        "pkg-local-all", "policy-v1", files, registry,
        authority="sealer", sealed_at=100)


def _default_runners():
    return {
        "G1": _run_g1,
        "G2": _g2.run_local_exercise,
        "G3": _g3.run_local_exercise,
        "G4": _g4.run_local_exercise,
        "G5": _g5.run_local_exercise,
        "G6": _g6.run_local_exercise,
        "G7": _g7.run_local_exercise,
        "G8": _g8.run_local_exercise,
        "G9": _g9.run_local_exercise,
        "K13": _k13.run_local_exercise,
    }


def _summarize(branch, result):
    if branch == "G7":
        outcome = result.enforcement
    else:
        outcome = result.outcome
    problems = []
    if result.status != LOCAL_ONLY:
        problems.append("status is not LOCAL_EXERCISE_ONLY")
    if outcome != _EXPECTED_OK[branch]:
        problems.append("outcome is not the expected local outcome")
    if result.evidence_kind != EVIDENCE_KIND:
        problems.append("evidence kind is not capped at integration")
    if result.steps_closed != 0 or result.gates_closed != 0:
        problems.append("local exercise claimed a closure")
    reasons = []
    for reason in result.reasons:
        reasons.append(branch + ": " + reason)
    for problem in problems:
        reasons.append(branch + ": " + problem)
    return ExerciseSummary(
        branch=branch,
        outcome=outcome,
        ok=len(problems) == 0,
        evidence_kind=EVIDENCE_KIND,
        steps_closed=0,
        gates_closed=0,
        reasons=tuple(reasons),
    )


def run_combined_local_exercises(include_g7_inventory=False,
                                 runners=None):
    """Run all local exercises once, in branch order, fail-closed.

    runners may override individual branches (branch -> callable
    returning that branch's local result); unknown branches and
    non-callables are refused. Without include_g7_inventory or a
    G7 override, G7 is NOT_RUN and the result is incomplete.
    """
    selected = _default_runners()
    if runners is not None:
        if type(runners) is not dict:
            raise ValueError("runners must be a dict")
        for branch in runners:
            if branch not in BRANCHES:
                raise ValueError("unknown branch: " + branch)
            try:
                runners[branch].__call__
            except AttributeError:
                raise ValueError(
                    "runner is not callable: " + branch)
            selected[branch] = runners[branch]
    summaries = []
    for branch in BRANCHES:
        if (branch == "G7" and not include_g7_inventory
                and (runners is None or "G7" not in runners)):
            summaries.append(ExerciseSummary(
                branch=branch,
                outcome=NOT_RUN,
                ok=False,
                evidence_kind=EVIDENCE_KIND,
                steps_closed=0,
                gates_closed=0,
                reasons=(
                    "G7: full route inventory not run; pass "
                    "include_g7_inventory=True to execute it",
                    "G7: known legacy bypass routes remain pinned, "
                    "not closed",
                ),
            ))
            continue
        try:
            result = selected[branch]()
            summaries.append(_summarize(branch, result))
        except Exception as exc:  # fail closed, never propagate ok
            summaries.append(ExerciseSummary(
                branch=branch,
                outcome=EXERCISE_FAIL,
                ok=False,
                evidence_kind=EVIDENCE_KIND,
                steps_closed=0,
                gates_closed=0,
                reasons=(
                    branch + ": exercise raised "
                    + exc.__class__.__name__,
                ),
            ))
    run_count = 0
    ok_count = 0
    failed_count = 0
    not_run_count = 0
    reasons = []
    for summary in summaries:
        if summary.outcome == NOT_RUN:
            not_run_count += 1
        else:
            run_count += 1
            if summary.ok:
                ok_count += 1
            else:
                failed_count += 1
        for reason in summary.reasons:
            reasons.append(reason)
    if failed_count > 0:
        outcome = EXERCISE_FAIL
    elif not_run_count > 0:
        outcome = COMBINED_INCOMPLETE
    else:
        outcome = COMBINED_OK
    reasons.append(
        "local exercises close no step: owner decisions are "
        "settled, but live and independent evidence remain required")
    return CombinedLocalResult(
        status=LOCAL_ONLY,
        outcome=outcome,
        evidence_kind=EVIDENCE_KIND,
        summaries=tuple(summaries),
        exercises_run=run_count,
        exercises_ok=ok_count,
        exercises_failed=failed_count,
        exercises_not_run=not_run_count,
        steps_closed=0,
        gates_closed=0,
        q6="GATE FAIL / DO NOT QUALIFY",
        reasons=tuple(reasons),
    )
