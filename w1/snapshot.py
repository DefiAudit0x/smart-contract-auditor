"""Pure content identities. Digests bind supplied material, never completeness."""
import hashlib
import json
from dataclasses import fields, is_dataclass
from enum import Enum

from .models import Artifact, Decoding, Snapshot, SourceUnit


def _canonical(value):
    if is_dataclass(value):
        return {f.name: _canonical(getattr(value, f.name)) for f in fields(value)}
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, bytes):
        return {"bytes_hex": value.hex()}
    if isinstance(value, tuple):
        return [_canonical(v) for v in value]
    return value


def digest(value) -> str:
    """Domain-separated deterministic identity, retaining text/bytes distinctions."""
    payload = json.dumps(_canonical(value), ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(("w1-phase1-v1:" + payload).encode("ascii")).hexdigest()


def artifact(artifact_id: str, text: str) -> Artifact:
    return Artifact(artifact_id, text, digest(text))


def source_bytes(unit_id: str, path: str, order: int, content: bytes, encoding: str = "utf-8") -> SourceUnit:
    """Strict decoding only. BOM/newline/whitespace are never normalized.

    A strict codec that strips a BOM or fails to round-trip is refused too.
    Other encodings here are identity mechanics, not operational qualification.
    """
    if not isinstance(content, bytes):
        raise TypeError("supply immutable original bytes")
    text = content.decode(encoding, errors="strict")
    if text.encode(encoding, errors="strict") != content:
        raise ValueError("decoding does not preserve original identity")
    # UTF-8-sig can round-trip a present BOM while hiding it in decoded text.
    if encoding.lower().replace("_", "-") == "utf-8-sig":
        raise ValueError("BOM-stripping conversion is unsupported")
    return SourceUnit(unit_id, path, order, content, digest(content), artifact(unit_id + ":text", text),
                      Decoding(encoding, "strict", "decode", True))


def source_text(unit_id: str, path: str, order: int, content: str) -> SourceUnit:
    if not isinstance(content, str):
        raise TypeError("supply exact source-field text")
    return SourceUnit(unit_id, path, order, content, digest(content), artifact(unit_id + ":text", content),
                      Decoding(None, "strict", "exact-source-field", True))


def snapshot_identity(event, units, inventory, selection, exclusions) -> str:
    return digest((event, units, inventory, selection, exclusions))


def create_snapshot(event, units, inventory, selection, exclusions) -> Snapshot:
    """Caller supplies a distinct event ID for each submission; no I/O or clock."""
    if not isinstance(units, tuple) or not units:
        raise ValueError("explicit nonempty ordered source units required")
    if len({u.unit_id for u in units}) != len(units):
        raise ValueError("duplicate unit identity; paths may repeat")
    if len({u.decoded.artifact_id for u in units}) != len(units):
        raise ValueError("duplicate artifact identity")
    if tuple(u.order for u in units) != tuple(range(len(units))):
        raise ValueError("units must retain declared contiguous order")
    return Snapshot(event, units, inventory, selection, exclusions,
                    snapshot_identity(event, units, inventory, selection, exclusions))


def verify_snapshot(snapshot: Snapshot) -> tuple[str, ...]:
    problems = []
    if snapshot.digest != snapshot_identity(snapshot.event, snapshot.units, snapshot.inventory,
                                            snapshot.selection, snapshot.exclusions):
        problems.append("snapshot digest differs from supplied material")
    for unit in snapshot.units:
        try:
            if isinstance(unit.original, bytes):
                expected = source_bytes(unit.unit_id, unit.path, unit.order, unit.original, unit.decoding.encoding)
            else:
                expected = source_text(unit.unit_id, unit.path, unit.order, unit.original)
            if expected != unit:
                problems.append(f"{unit.unit_id}: original/decoded identity or decoding differs")
        except (ValueError, TypeError, UnicodeError, LookupError):
            problems.append(f"{unit.unit_id}: unsupported or lossy decoding")
    if len({u.unit_id for u in snapshot.units}) != len(snapshot.units):
        problems.append("duplicate unit identity")
    if len({u.decoded.artifact_id for u in snapshot.units}) != len(snapshot.units):
        problems.append("duplicate source artifact identity")
    if tuple(u.order for u in snapshot.units) != tuple(range(len(snapshot.units))):
        problems.append("source order is ambiguous")
    return tuple(problems)
