"""Explorer retrieval identity is separate from compiler context and bytecode."""
from dataclasses import dataclass, field, replace

from ..models import Immutable
from .collection import AnalyticalSelection, CollectionExclusion, CollectionShortfall


@dataclass(frozen=True)
class ProxyBoundary(Immutable):
    proxy_address: str | None
    implementation_address: str | None
    observation_ref: str | None
    not_verified: tuple[str, ...]
    bytecode_correspondence_verified: bool = field(default=False, init=False)


@dataclass(frozen=True)
class ExplorerPackage(Immutable):
    chain: str | None
    address: str | None
    provider: str | None
    package_identity: str | None
    compiler: str | None
    compiler_version: str | None
    unit_selection: AnalyticalSelection
    retrieved_units: tuple[str, ...]
    retrieval_completeness: str
    retrieval_reason: str | None
    proxy_boundary: ProxyBoundary
    not_verified: tuple[str, ...]
    bytecode_correspondence_verified: bool = field(default=False, init=False)

    def __post_init__(self):
        super().__post_init__()
        inventory = self.unit_selection.inventory
        if inventory.enumeration_source != "Explorer" or inventory.source_identity != self.package_identity:
            raise ValueError("units must identify the supplied Explorer package")
        if self.retrieval_completeness not in ("complete", "partial", "unknown"):
            raise ValueError("unknown retrieval completeness")
        if self.retrieval_completeness == "partial" and self.retrieval_reason is None:
            raise ValueError("partial retrieval requires a reason")
        if len(set(self.retrieved_units)) != len(self.retrieved_units) or not set(self.retrieved_units) <= {
                i.entry_id for i in inventory.items}:
            raise ValueError("retrieved units must uniquely belong to this package")
        failures = tuple(CollectionShortfall(i.entry_id, "missing file", "selected Explorer unit not retrieved")
                         for i in self.unit_selection.selected if i.entry_id not in self.retrieved_units)
        if self.retrieval_completeness != "complete":
            failures += (CollectionShortfall("Explorer-retrieval", "unknown",
                         self.retrieval_reason or "retrieval completeness unknown"),)
        failures = tuple(s for s in failures if s not in self.unit_selection.shortfalls)
        if failures:
            object.__setattr__(self, "unit_selection", replace(self.unit_selection,
                shortfalls=self.unit_selection.shortfalls + failures,
                exclusions=self.unit_selection.exclusions + tuple(CollectionExclusion(s.entry_id, s.reason, s)
                                                                 for s in failures)))

    @property
    def complete_blockers(self):
        problems = list(self.unit_selection.complete_blockers)
        if None in (self.chain, self.address, self.provider, self.package_identity):
            problems.append("Explorer chain/address/provider/package identity unknown")
        if self.retrieval_completeness != "complete":
            problems.append("retrieval " + self.retrieval_completeness + ": " + (self.retrieval_reason or "unknown reason"))
        problems.extend(i.entry_id + ": selected unit not retrieved" for i in self.unit_selection.selected
                        if i.entry_id not in self.retrieved_units)
        return tuple(problems)
