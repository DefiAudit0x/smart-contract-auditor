"""ZIP observations, not an extractor. Occurrences survive duplicate identities."""
from dataclasses import dataclass
from pathlib import PurePosixPath

from ..models import Immutable
from .collection import CollectionInventory, CollectionItem, CollectionShortfall


@dataclass(frozen=True)
class ZipEntryState(Immutable):
    entry_id: str
    path: str | None
    artifact_id: str | None
    digest: str | None
    state: str
    reason: str | None = None

    def __post_init__(self):
        super().__post_init__()
        if self.state not in ("present", "extracted", "duplicate identity", "unsupported entry",
                              "rejected container", "unreadable"):
            raise ValueError("unknown ZIP entry state")
        if self.state not in ("present", "extracted") and self.reason is None:
            raise ValueError("failed ZIP entries require a reason")


@dataclass(frozen=True)
class ZipAmbiguity(Immutable):
    entry_ids: tuple[str, ...]
    claimed_identity: str | None
    reason: str


def _identity(path):
    if path is None or "\\" in path or "\x00" in path:
        return None
    parsed = PurePosixPath(path)
    if parsed.is_absolute() or ".." in parsed.parts or not parsed.parts:
        return None
    return str(parsed)


@dataclass(frozen=True)
class ZipInventory(Immutable):
    row_id: str
    archive_digest: str | None
    entries: tuple[ZipEntryState, ...]
    completeness: str
    completeness_reason: str | None
    container_state: str
    container_reason: str | None = None

    def __post_init__(self):
        super().__post_init__()
        if len({e.entry_id for e in self.entries}) != len(self.entries):
            raise ValueError("ZIP entry occurrences need distinct ids")
        if self.container_state not in ("opened", "rejected container", "unknown"):
            raise ValueError("unknown ZIP container state")
        if self.container_state == "rejected container" and self.container_reason is None:
            raise ValueError("rejected container requires a reason")
        self.inventory  # Validate shared accounting even for rejected/empty containers.

    @property
    def ambiguities(self):
        groups, problems = {}, []
        for entry in self.entries:
            identity = _identity(entry.path)
            if identity is None or entry.artifact_id is None:
                problems.append(ZipAmbiguity((entry.entry_id,), None, "entry identity cannot be established"))
            if identity is not None:
                groups.setdefault(("path", identity), []).append(entry.entry_id)
            if entry.artifact_id is not None:
                groups.setdefault(("artifact", entry.artifact_id), []).append(entry.entry_id)
            if entry.state == "duplicate identity":
                problems.append(ZipAmbiguity((entry.entry_id,), identity, entry.reason))
        problems.extend(ZipAmbiguity(tuple(ids), key[1], "duplicate identity")
                        for key, ids in groups.items() if len(ids) > 1)
        return tuple(problems)

    @property
    def inventory(self):
        failures = []
        if self.container_state != "opened":
            failures.append(CollectionShortfall("zip-container", "rejected container" if
                self.container_state == "rejected container" else "unknown",
                self.container_reason or "container state unknown"))
        kinds = {"present": "unreadable entry", "unsupported entry": "unsupported type",
                 "rejected container": "rejected container", "unreadable": "unreadable entry",
                 "duplicate identity": "ambiguous identity"}
        for entry in self.entries:
            if entry.state != "extracted":
                failures.append(CollectionShortfall(entry.entry_id, kinds[entry.state],
                    entry.reason or "entry present but extraction not established"))
        for ambiguity in self.ambiguities:
            failures.extend(CollectionShortfall(e, "ambiguous identity", ambiguity.reason) for e in ambiguity.entry_ids)
        return CollectionInventory(self.row_id,
            tuple(CollectionItem(e.entry_id, e.path, e.artifact_id, e.digest) for e in self.entries),
            "ZIP", self.archive_digest, self.completeness, self.completeness_reason,
            tuple(dict.fromkeys(failures)))

    @property
    def complete_blockers(self):
        return self.inventory.complete_blockers
