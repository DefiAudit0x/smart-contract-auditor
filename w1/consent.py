"""Immutable disclosures and the exact approved 5B-1/5B-2 interaction.

Identity assertions and ordering observations are supplied by the caller. This
library does not authenticate users, observers, or API confirmations.
"""
from dataclasses import dataclass

from .models import Exclusion, Immutable, Selection, StageIdentity
from .snapshot import digest

PARTIAL = "Analyze this partial scope"
INCOMPLETE = "Proceed with this incomplete profile"
RELEASE = "Release these limited findings"
REVISE = "Revise submission"
CANCEL = "Cancel"


@dataclass(frozen=True)
class Disclosure(Immutable):
    snapshot_digest: str
    original_scope: Selection
    profile: str
    support_variant: str | None
    service: str
    subset: Selection | None
    omissions: tuple[Exclusion, ...]
    participants: tuple[str, ...]
    stages: tuple[StageIdentity, ...]
    stage_limitations: tuple[str, ...]
    context_limitations: tuple[str, ...]
    source_limitations: tuple[str, ...]
    unexpected: bool

    @property
    def identity(self):
        return digest(self)

    @property
    def source_limited(self):
        # Coverage, not selection identity: _subset always builds a new
        # Selection ("attributable-subset") for the observed subset, so full
        # Selection equality would label every disclosed subset as partial
        # even when it covers exactly the declared scope. PARTIAL SOURCE
        # COVERAGE requires identified omissions / narrower coverage
        # (contract §8 / Appendix A: "known subset with identified
        # omissions"); an unknown subset is INCONCLUSIVE, not partial.
        return bool(self.omissions or self.source_limitations or
                    (self.subset is not None and
                     self.subset.regions != self.original_scope.regions))

    @property
    def profile_limited(self):
        return bool(self.stage_limitations or self.context_limitations)

    def actions(self, dimension: str) -> tuple[str, str, str]:
        if dimension not in ("source", "profile"):
            raise ValueError("source and profile authorizations are separate")
        return (RELEASE if self.unexpected else PARTIAL if dimension == "source" else INCOMPLETE,
                REVISE, CANCEL)

    @property
    def prompt(self):
        labels = tuple(label for condition, label in ((self.source_limited, "PARTIAL SOURCE COVERAGE"),
                       (self.profile_limited, "INCOMPLETE PROFILE")) if condition)
        if self.subset is None:
            labels = labels + ("INCONCLUSIVE — unknown analyzed subset",)
        return ("LIMITED ANALYSIS — consent required\nOutcome/service offered: " + " / ".join(labels) +
                "\nDisclosure: " + self.identity + "\nSnapshot: " + self.snapshot_digest +
                "\nRequested profile: " + self.profile + "\nOriginally declared scope: " + repr(self.original_scope) +
                "\nIdentified source covered or proposed: " + repr(self.subset) +
                "\nOmitted or unknown source: " + repr((self.omissions, self.source_limitations)) +
                "\nMandatory stages/participants/context: " + repr((self.stages, self.participants,
                    self.stage_limitations, self.context_limitations)) +
                "\nUseful findings apply only to the identified source and completed work. "
                "The result retains its limitation labels and will not represent Complete coverage "
                "for the originally requested scope and profile.")


@dataclass(frozen=True)
class Authorization(Immutable):
    disclosure_id: str
    dimension: str
    action: str
    actor: str
    confirmation_ref: str
    sequence: int

    def __post_init__(self):
        super().__post_init__()
        if self.dimension not in ("source", "profile") or type(self.sequence) is not int or self.sequence < 0:
            raise ValueError("explicit dimension and nonnegative event sequence required")


def confirm(disclosure: Disclosure, *, disclosure_id: str, dimension: str, action: str,
            actor: str, confirmation_ref: str, sequence: int) -> Authorization:
    """API-equivalent deliberate confirmation; no preselected affirmative action."""
    if disclosure_id != disclosure.identity or action not in disclosure.actions(dimension):
        raise ValueError("confirmation must reference the exact immutable disclosure and approved action")
    return Authorization(disclosure_id, dimension, action, actor, confirmation_ref, sequence)


def authorized(disclosure: Disclosure, authorizations: tuple[Authorization, ...], *,
               actor: str, before_sequence: int | None = None) -> bool:
    subset = disclosure.subset
    if subset is None or not subset.regions or subset.confirmation_ref is None:
        return False
    for region in subset.regions:
        if not (0 <= region.start < region.end and any(
                declared.artifact_id == region.artifact_id and
                declared.start <= region.start <= region.end <= declared.end
                for declared in disclosure.original_scope.regions or ())):
            return False
        if any(e.region is not None and e.region.artifact_id == region.artifact_id and
               max(e.region.start, region.start) < min(e.region.end, region.end)
               for e in disclosure.omissions):
            return False
    for dimension, needed in (("source", disclosure.source_limited), ("profile", disclosure.profile_limited)):
        if not needed:
            continue
        events = tuple(a for a in authorizations if a.disclosure_id == disclosure.identity and
                       a.dimension == dimension and a.actor == actor and
                       (before_sequence is None or a.sequence < before_sequence))
        if not events:
            return False
        latest = max(events, key=lambda a: a.sequence)
        if sum(a.sequence == latest.sequence for a in events) != 1 or latest.action != disclosure.actions(dimension)[0]:
            return False
    return True


def permit_intentional_work(disclosure: Disclosure, authorizations: tuple[Authorization, ...], *,
                            actor: str, work_sequence: int) -> bool:
    return not disclosure.unexpected and authorized(disclosure, authorizations, actor=actor,
                                                   before_sequence=work_sequence)
