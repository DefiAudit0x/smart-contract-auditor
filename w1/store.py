"""Protected local evidence primitives; no application integration or retention term.

LocalEvidenceStore is a TEST/DEVELOPMENT backend ONLY. It is NOT an
operationally approved storage arrangement. The owner must decide that separately.
Caller-supplied identities are assertions, not authenticated sessions. OS access,
external backups, malicious filesystem writers and physical durability require
separate operational controls. All supported writes stay under the configured
root; symlinked managed paths are refused. POSIX flock serializes processes.
"""
from contextlib import contextmanager
from dataclasses import dataclass, fields, is_dataclass, replace
from enum import Enum
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import threading
from typing import Protocol
from uuid import uuid4

from . import models
from .models import Blocker, Immutable, MatchDecision, MatchRecord, Snapshot, Status
from .snapshot import digest, verify_snapshot

SCHEMA_VERSION = 1  # Artifact envelopes and event log remain unchanged.
RECORD_SCHEMA_VERSION = 2
# These records change protected state and may be emitted only by the guarded
# store/governance/authority methods, never by the public observation appender.
_RESERVED_EVENTS = frozenset((
    "artifact-stored", "store-refused", "freeze", "release", "release-refused",
    "delete-refused", "expire-refused", "deferral-approved", "deferral-replaced",
    "retention-settled", "obligation-started", "obligation-ended",
    "verification-started", "authority-recorded", "finding-transition-refused",
))


class SchemaVersionError(ValueError):
    """An unknown schema must never be reinterpreted as a known record."""


class IntegrityError(ValueError):
    """A completed record has an invalid identity or structure."""


class Purpose(str, Enum):
    REVIEW = "review"
    REVERIFICATION = "re-verification"
    DISPUTE = "dispute"


def _text(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("explicit nonempty identity/value required")
    return value


def _ids(values):
    if not isinstance(values, tuple) or not values:
        raise ValueError("explicit nonempty immutable artifact scope required")
    if len(set(values)) != len(values):
        raise ValueError("duplicate artifact identity")
    for value in values:
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
            raise ValueError("artifact identity must be a Phase 1 digest")
    return values


def _json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _version(value):
    if type(value) is not int or value != SCHEMA_VERSION:
        raise SchemaVersionError("unsupported evidence schema: " + repr(value))


@dataclass(frozen=True)
class ReviewGrant(Immutable):
    reviewer: str
    review_id: str
    artifact_ids: tuple[str, ...]
    purposes: tuple[Purpose, ...]

    def __post_init__(self):
        super().__post_init__()
        _ids(self.artifact_ids)
        if not self.purposes:
            raise ValueError("grant requires explicit purposes")


@dataclass(frozen=True)
class AccessPolicy(Immutable):
    """Only explicitly supplied owner/grants; no auth/admin/account integration."""
    owner: str
    grants: tuple[ReviewGrant, ...]

    def require_owner(self, identity):
        if identity != self.owner:
            raise PermissionError("explicit owner identity required")

    def authorize(self, identity, artifact_id, purpose, review_id):
        if not isinstance(purpose, Purpose):
            raise PermissionError("only review, re-verification or dispute purposes")
        if identity == self.owner:
            return
        if any(g.reviewer == identity and g.review_id == review_id and
               artifact_id in g.artifact_ids and purpose in g.purposes for g in self.grants):
            return
        raise PermissionError("identity is not named for this review and evidence scope")


@dataclass(frozen=True)
class Event(Immutable):
    schema_version: int
    sequence: int
    event_id: str
    previous_id: str | None
    kind: str
    actor: str
    when: str
    payload_json: str

    @property
    def data(self):
        """A fresh value; mutating it never edits the immutable stored event."""
        return json.loads(self.payload_json)


@dataclass(frozen=True)
class ArtifactRead(Immutable):
    artifact_id: str
    content: str | bytes | None
    problem: str | None

    @property
    def valid(self):
        return self.problem is None and self.content is not None


@dataclass(frozen=True)
class RecordRead(Immutable):
    artifact_id: str
    record: Immutable | None
    problem: str | None

    @property
    def valid(self):
        return self.problem is None and self.record is not None


@dataclass(frozen=True)
class DependencyCheck(Immutable):
    checked: tuple[str, ...]
    missing: tuple[str, ...]
    corrupt: tuple[str, ...]

    @property
    def valid(self):
        return bool(self.checked) and not (self.missing or self.corrupt)

    @property
    def blockers(self):
        return tuple(Blocker("storage-" + reason, artifact_id, None, None, False)
                     for reason, ids in (("missing", self.missing), ("corrupt", self.corrupt))
                     for artifact_id in ids)


def invalidate_match(record: MatchRecord, dependencies: DependencyCheck) -> MatchRecord:
    """Withdraw a supplied Match when its supporting storage is unavailable.

    Availability alone never computes Match or proves substantive sufficiency.
    The caller must supply the FULL supporting dependency set for this record.
    """
    if dependencies.valid:
        return record
    reasons = tuple(b.code + ": " + b.detail for b in dependencies.blockers) or ("unknown storage dependencies",)
    return replace(record, match_status=MatchDecision(Status.INCONCLUSIVE, reasons, dependencies.checked))


class EvidenceStore(Protocol):
    """Backend contract; no backend selection or operational approval implied."""
    access: AccessPolicy

    def put_artifact(self, content, *, actor, when, run_id, attempt_id, purposes, artifact_id=None) -> str: ...
    def read_artifact(self, artifact_id, *, identity, purpose, review_id=None) -> ArtifactRead: ...
    def check_dependencies(self, artifact_ids, *, identity, purpose, review_id=None) -> DependencyCheck: ...
    def append_event(self, kind, data, *, actor, when) -> Event: ...
    # Package-private backend hook: callers use guarded service methods.
    def _append_event(self, kind, data, *, actor, when) -> Event: ...
    def events(self, *, identity) -> tuple[Event, ...]: ...
    def put_record(self, record, **metadata) -> str: ...
    def read_record(self, artifact_id, **access) -> RecordRead: ...
    def frozen_ids(self, *, identity) -> tuple[str, ...]: ...
    def completed_artifact_ids(self, *, identity) -> tuple[str, ...]: ...
    def delete(self, artifact_id, *, actor, when): ...
    def expire(self, artifact_id, *, actor, when): ...
    def freeze(self, artifact_ids, *, actor, when, approval_ref, scope, obligations) -> Event: ...
    def release(self, artifact_ids, *, actor, when, reason) -> Event: ...
    def transaction(self): ...


def _encode_record(value):
    if isinstance(value, Enum):
        return {"enum": type(value).__name__, "value": value.value}
    if is_dataclass(value):
        return {"type": type(value).__name__, "fields": {f.name: _encode_record(getattr(value, f.name)) for f in fields(value)}}
    if isinstance(value, bytes):
        return {"bytes": value.hex()}
    if isinstance(value, tuple):
        return {"tuple": [_encode_record(v) for v in value]}
    if value is None or type(value) in (str, int, bool):
        return value
    raise TypeError("unsupported record value")


def _record_types():
    # Lazy, fixed imports avoid the Phase 3A outcomes -> store dependency cycle.
    # Never resolve a module or type from stored input.
    from .admission import Admission, Limits
    from .authority import Specification
    from .context import ContextRecord, ContextCheck
    from .execution import StandardDeclaration, Attempt, GateOutcome
    from .outcomes import Outcome, Dimension, StageEvidence
    from .consent import Disclosure, Authorization
    from .delivery import CoverageEnvelope, Delivery
    from .transport import TransportAttempt
    roots = (Admission, Limits, ContextRecord, ContextCheck, StandardDeclaration,
             Attempt, GateOutcome, Outcome, Dimension, StageEvidence, Disclosure,
             Authorization, CoverageEnvelope, Delivery, TransportAttempt)
    return roots, roots + (Specification, DependencyCheck)


def _decode_record(value, schema_version=RECORD_SCHEMA_VERSION):
    if type(schema_version) is not int or schema_version not in (1, RECORD_SCHEMA_VERSION):
        raise SchemaVersionError("unsupported record schema: " + repr(schema_version))
    if not isinstance(value, dict):
        if value is None or type(value) in (str, int, bool):
            return value
        raise IntegrityError("invalid record value")
    if set(value) == {"tuple"} and isinstance(value["tuple"], list):
        return tuple(_decode_record(v, schema_version) for v in value["tuple"])
    if set(value) == {"bytes"} and isinstance(value["bytes"], str):
        return bytes.fromhex(value["bytes"])
    # Preserve the inert Phase 1 vocabulary; extend only with fixed known types.
    allowed = {name: kind for name, kind in vars(models).items()
               if isinstance(kind, type) and kind.__module__ == models.__name__ and
               (is_dataclass(kind) or issubclass(kind, Enum))}
    if schema_version == RECORD_SCHEMA_VERSION:
        allowed.update({kind.__name__: kind for kind in _record_types()[1]})
    if set(value) == {"enum", "value"}:
        kind = allowed.get(value["enum"]) if isinstance(value["enum"], str) else None
        if kind is not None and issubclass(kind, Enum):
            return kind(value["value"])
    if set(value) == {"type", "fields"}:
        kind = allowed.get(value["type"]) if isinstance(value["type"], str) else None
        data = value["fields"]
        if (kind is not None and is_dataclass(kind) and isinstance(data, dict) and
                set(data) == {f.name for f in fields(kind)}):
            return kind(**{k: _decode_record(v, schema_version) for k, v in data.items()})
    raise IntegrityError("unknown or malformed record type")


def _validate_snapshots(value):
    """New composite records cannot smuggle an invalid Phase 1 snapshot."""
    if isinstance(value, Snapshot) and verify_snapshot(value):
        raise IntegrityError("invalid Phase 1 snapshot")
    if is_dataclass(value):
        for field in fields(value):
            _validate_snapshots(getattr(value, field.name))
    elif isinstance(value, tuple):
        for item in value:
            _validate_snapshots(item)


class LocalEvidenceStore:
    """TEST/DEVELOPMENT ONLY; NOT an operationally approved storage arrangement.

    Completed artifacts require BOTH atomic artifact publication and a published
    artifact-stored event. Private temporary files and orphan publications are
    not completed evidence. Each event is a separate immutable, hash-linked file.
    No delete/expiry policy has been approved: these operations always refuse.
    """

    def __init__(self, root, access: AccessPolicy):
        if not isinstance(access, AccessPolicy):
            raise TypeError("explicit AccessPolicy required")
        self.root = Path(root).absolute()
        self.access = access
        self._mutex = threading.RLock()
        self._local = threading.local()
        # Refuse symlink ancestors as well as managed child paths.
        for path in reversed((self.root,) + tuple(self.root.parents)):
            if path.is_symlink():
                raise ValueError("symlinked evidence root refused")
        # Creating missing ancestors would write outside the configured root.
        self.root.mkdir(exist_ok=True)
        for name in ("artifacts", "events", "temporary"):
            path = self.root / name
            if path.is_symlink():
                raise ValueError("symlinked store directory refused")
            path.mkdir(exist_ok=True)
        with self.transaction():
            self._events()  # Reject unknown/corrupt completed event schemas on reload.

    def _path(self, directory, name):
        path = self.root / directory / name
        if self.root.is_symlink() or path.parent.is_symlink() or path.is_symlink():
            raise IntegrityError("symlinked managed path refused")
        return path

    @contextmanager
    def transaction(self):
        """One lock across read/decision/append, including nested service calls."""
        with self._mutex:
            depth = getattr(self._local, "depth", 0)
            fd = None
            if depth == 0:
                if self.root.is_symlink():
                    raise IntegrityError("symlinked root refused")
                fd = os.open(self.root / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
            self._local.depth = depth + 1
            try:
                yield
            finally:
                self._local.depth = depth
                if fd is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                    os.close(fd)

    def _load(self, path):
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "r", encoding="ascii") as stream:
            result = json.load(stream)
        if not isinstance(result, dict):
            raise IntegrityError("record envelope is not an object")
        _version(result.get("schema_version"))
        return result

    def _publish(self, directory, name, value):
        target = self._path(directory, name)
        if target.exists():
            raise IntegrityError("refusing to overwrite immutable publication")
        temporary = self._path("temporary", uuid4().hex + ".partial")
        try:
            with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600),
                           "w", encoding="ascii") as stream:
                stream.write(_json(value))
                stream.flush()
                os.fsync(stream.fileno())
                os.fchmod(stream.fileno(), stat.S_IRUSR)
            os.replace(temporary, target)  # Serialized, checked target; atomic visibility.
            fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            if temporary.exists():
                temporary.unlink()

    def _events(self):
        result, previous = [], None
        directory = self._path("events", "unused").parent
        for path in sorted(directory.glob("*.json")):
            if path.name != f"{len(result) + 1:020d}.json":
                raise IntegrityError("event log gap or unexpected completed event")
            value = self._load(self._path("events", path.name))
            identity = value.get("event_id")
            core = {k: v for k, v in value.items() if k != "event_id"}
            if (set(core) != {"schema_version", "sequence", "previous_id", "kind", "actor", "when", "data"} or
                    core["sequence"] != len(result) + 1 or core["previous_id"] != previous or digest(core) != identity):
                raise IntegrityError("event log identity/continuity failure")
            if not isinstance(core["data"], dict):
                raise IntegrityError("invalid event data")
            result.append(Event(SCHEMA_VERSION, core["sequence"], identity, previous,
                                core["kind"], core["actor"], core["when"], _json(core["data"])))
            previous = identity
        return tuple(result)

    def events(self, *, identity):
        self.access.require_owner(identity)
        with self.transaction():
            return self._events()

    def append_event(self, kind, data, *, actor, when):
        """Append observational metadata; protected transitions use guarded APIs."""
        self.access.require_owner(actor)
        if kind in _RESERVED_EVENTS:
            raise PermissionError("reserved state event requires its guarded service method")
        return self._append_event(kind, data, actor=actor, when=when)

    def _append_event(self, kind, data, *, actor, when):
        self.access.require_owner(actor)
        _text(kind), _text(when)
        if not isinstance(data, dict):
            raise TypeError("event data must be a JSON object")
        data = json.loads(_json(data))  # Detached from caller-owned mutable data.
        with self.transaction():
            events = self._events()
            core = dict(schema_version=SCHEMA_VERSION, sequence=len(events) + 1,
                        previous_id=events[-1].event_id if events else None,
                        kind=kind, actor=actor, when=when, data=data)
            identity = digest(core)
            self._publish("events", f"{len(events) + 1:020d}.json", dict(core, event_id=identity))
            return Event(SCHEMA_VERSION, core["sequence"], identity, core["previous_id"], kind, actor, when, _json(data))

    def put_artifact(self, content, *, actor, when, run_id, attempt_id, purposes, artifact_id=None):
        self.access.require_owner(actor)
        _text(run_id), _text(attempt_id), _text(when)
        if type(content) not in (bytes, str):
            raise TypeError("artifacts are exact immutable bytes or text")
        if not isinstance(purposes, tuple) or not purposes or any(not isinstance(p, Purpose) for p in purposes):
            raise ValueError("explicit recorded purposes required")
        expected = digest(content)
        if artifact_id is not None and artifact_id != expected:
            self._append_event("store-refused", {"artifact_id": artifact_id, "computed_id": expected,
                                               "run_id": run_id, "attempt_id": attempt_id}, actor=actor, when=when)
            raise IntegrityError("artifact identity conflicts with content")
        with self.transaction():
            path = self._path("artifacts", expected + ".json")
            envelope = dict(schema_version=SCHEMA_VERSION, artifact_id=expected,
                            content_type="bytes" if isinstance(content, bytes) else "text",
                            content=content.hex() if isinstance(content, bytes) else content)
            if path.exists():
                # Also validate orphan publications before completing them.
                if self._load(path) != envelope:
                    self._append_event("store-refused", {"artifact_id": expected, "reason": "existing content conflicts"},
                                      actor=actor, when=when)
                    raise IntegrityError("existing artifact content conflicts")
            else:
                self._publish("artifacts", expected + ".json", envelope)
            self._append_event("artifact-stored", {"artifact_id": expected, "run_id": run_id,
                              "attempt_id": attempt_id, "purposes": [p.value for p in purposes]}, actor=actor, when=when)
            return expected

    def _read(self, artifact_id):
        _ids((artifact_id,))
        events = self._events()
        if not any(e.kind == "artifact-stored" and e.data["artifact_id"] == artifact_id for e in events):
            return ArtifactRead(artifact_id, None, "missing")
        try:
            value = self._load(self._path("artifacts", artifact_id + ".json"))
            if set(value) != {"schema_version", "artifact_id", "content_type", "content"}:
                raise IntegrityError("invalid artifact envelope")
            if value["content_type"] == "bytes":
                content = bytes.fromhex(value["content"])
            elif value["content_type"] == "text" and isinstance(value["content"], str):
                content = value["content"]
            else:
                raise IntegrityError("unknown artifact content type")
            if value["artifact_id"] != artifact_id or digest(content) != artifact_id:
                raise IntegrityError("artifact digest mismatch")
            return ArtifactRead(artifact_id, content, None)
        except SchemaVersionError:
            raise
        except FileNotFoundError:
            return ArtifactRead(artifact_id, None, "missing")
        except (ValueError, TypeError, KeyError, OSError):
            return ArtifactRead(artifact_id, None, "corrupt")

    def read_artifact(self, artifact_id, *, identity, purpose, review_id=None):
        self.access.authorize(identity, artifact_id, purpose, review_id)
        with self.transaction():
            stored = [e for e in self._events() if e.kind == "artifact-stored" and e.data["artifact_id"] == artifact_id]
            if stored and not any(purpose.value in e.data["purposes"] for e in stored):
                raise PermissionError("purpose not recorded for this artifact")
            return self._read(artifact_id)

    def completed_artifact_ids(self, *, identity):
        self.access.require_owner(identity)
        with self.transaction():
            ids = tuple(dict.fromkeys(e.data["artifact_id"] for e in self._events() if e.kind == "artifact-stored"))
            return tuple(a for a in ids if self._read(a).valid)

    def check_dependencies(self, artifact_ids, *, identity, purpose, review_id=None):
        _ids(artifact_ids)
        with self.transaction():
            results = tuple(self.read_artifact(a, identity=identity, purpose=purpose, review_id=review_id) for a in artifact_ids)
            return DependencyCheck(artifact_ids, tuple(r.artifact_id for r in results if r.problem == "missing"),
                                   tuple(r.artifact_id for r in results if r.problem == "corrupt"))

    def put_record(self, record, **metadata):
        roots, _ = _record_types()
        if type(record) not in (MatchRecord, Snapshot) + roots:
            raise TypeError("supported W1 record required")
        version = 1 if type(record) in (MatchRecord, Snapshot) else RECORD_SCHEMA_VERSION
        encoded = _encode_record(record)
        _decode_record(encoded, version)  # Validate the same explicit vocabulary on write.
        _validate_snapshots(record)
        return self.put_artifact(_json(dict(schema_version=version, record=encoded)), **metadata)

    def read_record(self, artifact_id, **access):
        result = self.read_artifact(artifact_id, **access)
        if not result.valid:
            return RecordRead(artifact_id, None, result.problem)
        try:
            value = json.loads(result.content)
            if not isinstance(value, dict):
                raise IntegrityError("invalid record envelope")
            version = value.get("schema_version")
            if type(version) is not int or version not in (1, RECORD_SCHEMA_VERSION):
                raise SchemaVersionError("unsupported record schema: " + repr(version))
            if set(value) != {"schema_version", "record"}:
                raise IntegrityError("invalid record envelope")
            record = _decode_record(value["record"], version)
            roots = (MatchRecord, Snapshot) + (_record_types()[0] if version == RECORD_SCHEMA_VERSION else ())
            if type(record) not in roots:
                raise IntegrityError("unexpected record type")
            _validate_snapshots(record)
            return RecordRead(artifact_id, record, None)
        except SchemaVersionError:
            raise
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            return RecordRead(artifact_id, None, "corrupt")

    def freeze(self, artifact_ids, *, actor, when, approval_ref, scope, obligations):
        self.access.require_owner(actor)
        _ids(artifact_ids), _text(approval_ref)
        if not isinstance(obligations, tuple) or not obligations:
            raise TypeError("explicit continuing obligations required")
        # Snapshot mutable service arguments before checking and publishing them.
        scope = json.loads(_json(scope))
        obligations = tuple(json.loads(_json(value)) for value in obligations)
        for obligation in obligations:
            if not isinstance(obligation, dict) or set(obligation) != {"obligation_id", "kind", "requires", "artifact_ids"}:
                raise ValueError("each continuing obligation must name its requirement and evidence")
            _text(obligation["obligation_id"]), _text(obligation["requires"])
            if obligation["kind"] not in ("D6", "acceptance", "dispute", "re-verification"):
                raise ValueError("unknown continuing obligation kind")
            if not set(_ids(tuple(obligation["artifact_ids"]))) <= set(artifact_ids):
                raise ValueError("obligation scope omitted from freeze")
        groups = ("primary", "supporting", "backups", "derived")
        if set(scope) != set(groups) or set(artifact_ids) != {a for key in groups for a in scope[key]}:
            raise ValueError("freeze must include the full declared primary/support/backup/derived scope")
        for key in groups:
            if scope[key]:
                _ids(tuple(scope[key]))
        obligation_ids = tuple(o["obligation_id"] for o in obligations)
        if (len(set(obligation_ids)) != len(obligation_ids) or
                set(artifact_ids) != {a for o in obligations for a in o["artifact_ids"]}):
            raise ValueError("unique obligations must cover every frozen artifact")
        with self.transaction():
            used = set()
            for event in self._events():
                if event.kind == "freeze":
                    used.update(o["obligation_id"] for o in event.data["obligations"])
                elif event.kind == "obligation-started":
                    used.add(event.data["obligation_id"])
            if used.intersection(obligation_ids):
                raise ValueError("freeze cannot replace or reuse an earlier obligation identity")
            if not all(self._read(a).valid for a in artifact_ids):
                raise IntegrityError("cannot establish freeze over missing/corrupt evidence")
            return self._append_event("freeze", {"artifact_ids": artifact_ids, "approval_ref": approval_ref,
                                      "scope": scope, "obligations": obligations}, actor=actor, when=when)

    def frozen_ids(self, *, identity):
        self.access.require_owner(identity)
        with self.transaction():
            frozen = set()
            for e in self._events():
                if e.kind == "freeze":
                    frozen.update(e.data["artifact_ids"])
                elif e.kind == "release":
                    frozen.difference_update(e.data["artifact_ids"])
            return tuple(sorted(frozen))

    def release(self, artifact_ids, *, actor, when, reason):
        self.access.require_owner(actor)
        _ids(artifact_ids), _text(reason)
        with self.transaction():
            needed, deferred = {}, False
            for e in self._events():
                d = e.data
                if e.kind in ("deferral-approved", "deferral-replaced"):
                    deferred = True
                elif e.kind == "retention-settled":
                    deferred = False
                elif e.kind == "freeze":
                    for obligation in d["obligations"]:
                        needed[obligation["obligation_id"]] = set(obligation["artifact_ids"])
                elif e.kind == "obligation-started":
                    needed[d["obligation_id"]] = set(d["artifact_ids"])
                elif e.kind == "obligation-ended":
                    needed.pop(d["obligation_id"], None)
            if deferred or any(set(artifact_ids) & ids for ids in needed.values()):
                self._append_event("release-refused", {"artifact_ids": artifact_ids, "reason": reason,
                                  "blocker": "deferral or continuing obligation"}, actor=actor, when=when)
                raise PermissionError("preservation still required")
            return self._append_event("release", {"artifact_ids": artifact_ids, "reason": reason}, actor=actor, when=when)

    def _refuse_removal(self, operation, artifact_id, actor, when):
        self.access.require_owner(actor)
        _ids((artifact_id,))
        with self.transaction():
            self._append_event(operation + "-refused", {"artifact_id": artifact_id,
                              "frozen": artifact_id in self.frozen_ids(identity=actor),
                              "reason": "no approved removal procedure"}, actor=actor, when=when)
            raise PermissionError("evidence removal is unavailable; no deletion/expiry policy is approved")

    def delete(self, artifact_id, *, actor, when):
        self._refuse_removal("delete", artifact_id, actor, when)

    def expire(self, artifact_id, *, actor, when):
        self._refuse_removal("expire", artifact_id, actor, when)
