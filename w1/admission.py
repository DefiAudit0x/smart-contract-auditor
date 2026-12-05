"""Pure Standard admission; supplied limits are configuration, never promises."""
from dataclasses import dataclass

from .models import Exclusion, Immutable, Region, Selection, Snapshot
from .snapshot import digest, verify_snapshot


@dataclass(frozen=True)
class Limits(Immutable):
    bytes: int | None = None
    characters: int | None = None
    tokens: int | None = None

    def __post_init__(self):
        super().__post_init__()
        for value in (self.bytes, self.characters, self.tokens):
            if value is not None and (type(value) is not int or value < 0):
                raise ValueError("limits must be explicitly supplied nonnegative counts")


@dataclass(frozen=True)
class Admission(Immutable):
    run_id: str
    snapshot_digest: str
    declared_scope: Selection
    profile: str
    support_variant: str | None
    bytes: int | None
    characters: int
    tokens: int | None
    limits: Limits | None
    exclusions: tuple[Exclusion, ...]
    status: str
    blockers: tuple[str, ...]

    @property
    def identity(self):
        return digest(self)

    @property
    def variant_state(self):
        return "undeclared" if self.support_variant is None else "caller-declared; qualification unproven"


def admit(run_id: str, snapshot: Snapshot, declared_scope: Selection, profile: str,
          support_variant: str | None = None, *, admitted_regions: tuple[Region, ...] | None = None,
          exclusions: tuple[Exclusion, ...] = (), limits: Limits | None = None,
          token_count: int | None = None, oversized: bool | None = None) -> Admission:
    """Compare original promised regions to admitted regions; never perform clipping.

    Already clipped bytes cannot reveal an unavailable original: callers must
    supply the original snapshot/scope and observations of prior losses.
    None admitted_regions means the snapshot's declared selection, not all text.
    Oversize observations without configured limits are rejected as well.
    """
    if token_count is not None and (type(token_count) is not int or token_count < 0):
        raise ValueError("token count must be supplied, nonnegative and exact")
    problems = list(verify_snapshot(snapshot))
    if profile != "Standard":
        problems.append("only Standard is implemented")
    if declared_scope != snapshot.selection:
        problems.append("declared scope differs from immutable snapshot selection")
    if snapshot.exclusions is None:
        problems.append("unknown original exclusions")
    all_exclusions = list(snapshot.exclusions or ()) + list(exclusions)
    arts = {u.decoded.artifact_id: u.decoded.text for u in snapshot.units}
    admitted = snapshot.selection.regions if admitted_regions is None else admitted_regions
    if declared_scope.regions is None or admitted is None:
        problems.append("unknown declared/admitted regions")
    for r in (declared_scope.regions or ()) + (admitted or ()):
        if r.artifact_id not in arts or not 0 <= r.start <= r.end <= len(arts[r.artifact_id]):
            problems.append("invalid or unavailable region: " + r.artifact_id)
    for r in declared_scope.regions or ():
        cursor = r.start
        for a in sorted((a for a in admitted or () if a.artifact_id == r.artifact_id), key=lambda a: a.start):
            lo, hi = max(r.start, a.start), min(r.end, a.end)
            if hi <= lo:
                continue
            if lo > cursor:
                all_exclusions.append(Exclusion(Region(r.artifact_id, cursor, lo),
                                                "declared content not admitted (clip/slice/limit)", "admission", False))
            cursor = max(cursor, hi)
        if cursor < r.end:
            all_exclusions.append(Exclusion(Region(r.artifact_id, cursor, r.end),
                                            "declared content not admitted (clip/slice/limit)", "admission", False))
    if any(e.reason is None or e.chain_point is None for e in all_exclusions):
        problems.append("exclusion reason/chain point unknown")
    byte_count = sum(len(u.original) for u in snapshot.units) if all(isinstance(u.original, bytes) for u in snapshot.units) else None
    characters = sum(len(u.decoded.text) for u in snapshot.units)
    if limits:
        for name, count in (("bytes", byte_count), ("characters", characters), ("tokens", token_count)):
            limit = getattr(limits, name)
            if limit is not None:
                if count is None:
                    problems.append("cannot check configured " + name + " limit")
                elif count > limit:
                    problems.append("oversized: " + name)
    if oversized is True:
        problems.append("caller reports oversized input; reject before work")
    return Admission(run_id, snapshot.digest, declared_scope, profile, support_variant,
                     byte_count, characters, token_count, limits, tuple(all_exclusions),
                     "REJECTED" if problems else "ADMITTED", tuple(problems))
