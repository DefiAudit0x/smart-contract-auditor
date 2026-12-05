"""Caller-supplied GitHub observations. No moving-ref resolution or downloads."""
from dataclasses import dataclass, replace

from ..models import Immutable
from ..snapshot import digest
from .collection import AnalyticalSelection, CollectionInventory


@dataclass(frozen=True)
class GitHubRevision(Immutable):
    owner: str | None
    repo: str | None
    ref: str | None
    commit_sha: str | None

    @property
    def pinned(self):
        return all(v is not None for v in (self.owner, self.repo, self.commit_sha))

    @property
    def identity(self):
        return digest(self)


@dataclass(frozen=True)
class GitHubInventory(Immutable):
    revision: GitHubRevision
    inventory: CollectionInventory

    def __post_init__(self):
        super().__post_init__()
        if self.inventory.enumeration_source != "GitHub" or self.inventory.source_identity != self.revision.identity:
            raise ValueError("inventory must bind exactly one supplied revision")

    @property
    def complete_blockers(self):
        return self.inventory.complete_blockers + (() if self.revision.pinned else ("GitHub revision unpinned",))


@dataclass(frozen=True)
class GitHubSelection(Immutable):
    inventory: GitHubInventory
    selection: AnalyticalSelection
    invalidation_reason: str | None = None
    observed_revision: GitHubRevision | None = None

    def __post_init__(self):
        super().__post_init__()
        if self.selection.inventory != self.inventory.inventory:
            raise ValueError("selection cannot mix inventories or revisions")
        if self.observed_revision is not None and self.observed_revision != self.inventory.revision:
            if self.invalidation_reason is None:
                raise ValueError("revision change must explicitly invalidate selection")

    def observe_revision(self, revision: GitHubRevision):
        if revision == self.inventory.revision:
            return self  # A prior invalidation is never cleared by returning to the old ref.
        return replace(self, observed_revision=revision,
                       invalidation_reason="revision changed; selection invalidated; new confirmation required")

    @property
    def complete_blockers(self):
        return (self.inventory.complete_blockers + self.selection.complete_blockers +
                (() if self.invalidation_reason is None else (self.invalidation_reason,)))
