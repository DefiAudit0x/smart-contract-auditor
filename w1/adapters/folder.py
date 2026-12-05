"""Caller-observed folder discovery and independent per-file batch references."""
from dataclasses import dataclass, field

from ..models import Immutable
from .collection import AnalyticalSelection, CollectionInventory


@dataclass(frozen=True)
class FolderInventory(Immutable):
    root: str
    inventory: CollectionInventory

    def __post_init__(self):
        super().__post_init__()
        if self.inventory.enumeration_source != "folder" or self.inventory.source_identity != self.root:
            raise ValueError("folder discovery must identify its explicit root")


@dataclass(frozen=True)
class FolderSelection(Immutable):
    inventory: FolderInventory
    selection: AnalyticalSelection

    def __post_init__(self):
        super().__post_init__()
        if self.selection.inventory != self.inventory.inventory:
            raise ValueError("selection belongs to another folder discovery")


@dataclass(frozen=True)
class BatchChild(Immutable):
    entry_id: str
    run_id: str
    snapshot_digest: str


@dataclass(frozen=True)
class BatchParent(Immutable):
    parent_id: str
    selection: AnalyticalSelection
    children: tuple[BatchChild, ...]
    relationship_analysis: bool = field(default=False, init=False)
    cross_file_findings: tuple[str, ...] = field(default=(), init=False)

    def __post_init__(self):
        super().__post_init__()
        if self.selection.inventory.row_id not in ("K10", "K11", "K15"):
            raise ValueError("batch parent requires K10/K11/K15")
        ids = tuple(c.entry_id for c in self.children)
        selected = {i.entry_id for i in self.selection.selected}
        if len(set(ids)) != len(ids) or not set(ids) <= selected:
            raise ValueError("children must independently reference selected entries")
        if len({c.run_id for c in self.children}) != len(ids) or len({c.snapshot_digest for c in self.children}) != len(ids):
            raise ValueError("each file requires an independent run and snapshot")
        if not selected <= set(ids) | {s.entry_id for s in self.selection.shortfalls}:
            raise ValueError("selected files without a child run require an explicit shortfall")
