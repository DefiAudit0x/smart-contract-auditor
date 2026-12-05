"""Immutable intake accounting. None is unknown; empty tuples are explicit none."""
from dataclasses import dataclass

from ..models import Immutable
from ..registry import draft_registry
from ..snapshot import digest

UNMAPPED = "Unmapped — qualified core-profile mapping not established (owner decision)"


def route_profile(row_id: str) -> str | None:
    rows = tuple(r for r in draft_registry().rows if r.key == row_id)
    if len(rows) != 1 or not row_id.startswith("K"):
        raise ValueError("expected an existing K row")
    profile = rows[0].variants[0].profile
    return None if profile is None else "Standard"


@dataclass(frozen=True)
class CollectionItem(Immutable):
    # entry_id identifies an enumeration occurrence, even for duplicate paths.
    entry_id: str
    path: str | None
    artifact_id: str | None
    digest: str | None


@dataclass(frozen=True)
class CollectionShortfall(Immutable):
    entry_id: str
    kind: str
    reason: str

    def __post_init__(self):
        super().__post_init__()
        if self.kind not in ("missing file", "unreadable entry", "unsupported type", "ambiguous identity",
                             "rejected container", "unknown"):
            raise ValueError("unknown collection shortfall kind")


@dataclass(frozen=True)
class CollectionExclusion(Immutable):
    entry_id: str
    reason: str
    shortfall: CollectionShortfall | None = None


@dataclass(frozen=True)
class CollectionInventory(Immutable):
    row_id: str
    items: tuple[CollectionItem, ...]
    enumeration_source: str
    source_identity: str | None
    completeness: str
    completeness_reason: str | None
    shortfalls: tuple[CollectionShortfall, ...] = ()

    def __post_init__(self):
        super().__post_init__()
        route_profile(self.row_id)
        if len({i.entry_id for i in self.items}) != len(self.items):
            raise ValueError("enumeration occurrences require distinct entry ids")
        if self.completeness not in ("complete", "partial", "unknown"):
            raise ValueError("unknown enumeration completeness")
        if self.completeness == "partial" and self.completeness_reason is None:
            raise ValueError("partial enumeration requires a reason")
        failures = list(self.shortfalls)
        for item in self.items:
            if item.path is None or item.artifact_id is None:
                failures.append(CollectionShortfall(item.entry_id, "ambiguous identity", "path/artifact identity unknown"))
            if item.digest is None:
                failures.append(CollectionShortfall(item.entry_id, "missing file", "content digest unavailable"))
        for item in self.items:
            if item.artifact_id is not None and sum(i.artifact_id == item.artifact_id for i in self.items) > 1:
                failures.append(CollectionShortfall(item.entry_id, "ambiguous identity", "duplicate artifact identity"))
            if item.path is not None and sum(i.path == item.path for i in self.items) > 1:
                failures.append(CollectionShortfall(item.entry_id, "ambiguous identity", "duplicate path identity"))
        if self.source_identity is None:
            failures.append(CollectionShortfall("enumeration", "ambiguous identity", "enumeration source identity unknown"))
        if self.completeness != "complete":
            failures.append(CollectionShortfall("enumeration", "unknown", self.completeness_reason or "enumeration completeness unknown"))
        object.__setattr__(self, "shortfalls", tuple(dict.fromkeys(failures)))

    @property
    def profile(self):
        return route_profile(self.row_id)

    @property
    def profile_state(self):
        return UNMAPPED if self.profile is None else "Standard mapping; qualification unproven"

    @property
    def identity(self):
        return digest(self)

    @property
    def complete_blockers(self):
        problems = []
        if self.completeness != "complete":
            problems.append("enumeration " + self.completeness + ": " + (self.completeness_reason or "unknown reason"))
        if self.source_identity is None:
            problems.append("unknown enumeration source identity")
        for item in self.items:
            if None in (item.path, item.artifact_id, item.digest):
                problems.append(item.entry_id + ": unknown path/artifact/content identity")
        identities = tuple(i.artifact_id for i in self.items if i.artifact_id is not None)
        if len(set(identities)) != len(identities):
            problems.append("ambiguous duplicate artifact identity")
        problems.extend(s.entry_id + ": " + s.reason for s in self.shortfalls)
        return tuple(problems)


@dataclass(frozen=True)
class SelectedItem(Immutable):
    entry_id: str
    reason: str


@dataclass(frozen=True)
class AnalyticalSelection(Immutable):
    inventory: CollectionInventory
    selected: tuple[SelectedItem, ...]
    exclusions: tuple[CollectionExclusion, ...]
    shortfalls: tuple[CollectionShortfall, ...]
    confirmation_ref: str | None

    def __post_init__(self):
        super().__post_init__()
        ids = {i.entry_id for i in self.inventory.items}
        selected = tuple(i.entry_id for i in self.selected)
        if len(set(selected)) != len(selected) or not set(selected) <= ids:
            raise ValueError("selected entries must uniquely belong to this inventory")
        if not set(self.inventory.shortfalls) <= set(self.shortfalls):
            raise ValueError("inventory shortfalls cannot disappear at selection")
        if any(e.shortfall is not None and (e.shortfall not in self.shortfalls or
                                           e.entry_id != e.shortfall.entry_id or e.reason != e.shortfall.reason)
               for e in self.exclusions):
            raise ValueError("shortfall exclusions must retain exact identity/reason")
        if any(not any(e.shortfall == s for e in self.exclusions) for s in self.shortfalls):
            raise ValueError("every collection shortfall requires a separate exclusion")
        ordinary = tuple(e.entry_id for e in self.exclusions if e.shortfall is None)
        if len(set(ordinary)) != len(ordinary) or not set(ordinary) <= ids or set(ordinary) & set(selected):
            raise ValueError("ordinary exclusions must uniquely partition the inventory")
        accounted = set(selected) | {e.entry_id for e in self.exclusions}
        if not ids <= accounted:
            raise ValueError("every enumerated file needs a selection, exclusion, or shortfall")

    @property
    def profile(self):
        return self.inventory.profile

    @property
    def complete_blockers(self):
        # These are collection prerequisites only, never a positive Complete decision.
        return (self.inventory.complete_blockers + tuple(s.entry_id + ": " + s.reason for s in self.shortfalls) +
                (() if self.confirmation_ref else ("selection not explicitly confirmed",)))


def select(inventory: CollectionInventory, selected: tuple[SelectedItem, ...], *,
           exclusions: tuple[CollectionExclusion, ...] = (), confirmation_ref: str | None,
           shortfalls: tuple[CollectionShortfall, ...] = ()) -> AnalyticalSelection:
    failures = tuple(dict.fromkeys(inventory.shortfalls + shortfalls))
    failure_exclusions = tuple(CollectionExclusion(s.entry_id, s.reason, s) for s in failures)
    return AnalyticalSelection(inventory, selected, exclusions + failure_exclusions, failures, confirmation_ref)
