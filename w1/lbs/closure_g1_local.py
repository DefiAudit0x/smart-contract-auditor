"""G1 local exercise: reproducible packaging, verifier recompute.

Executes locally what can be executed without an independent
party: builds the Batch 4 manifest and sealed package twice from
differently ordered inputs and requires byte-identical output,
then re-parses the package bytes from scratch with a separately
written verifier that recomputes every entry digest, the
manifest digest, and the seal digest from the presented bytes
alone, and requires a tampered package to be rejected.

The verifier is a second code path over the same local checksum
spec; it is not another party, not a signature check, and not
signed independent recompute evidence. D-SEALING-AUTHORITY option
A was settled 2026-12-30, but G1-1 still requires independent
evidence. G1-2 and G1-3 also require independent
evidence and G1-4 requires live evidence, so this integration-
kind local exercise closes no step: G1 remains OPEN, 0 steps
close, Q6 remains GATE FAIL / DO NOT QUALIFY.
"""
from dataclasses import dataclass

from .closure_batch4 import (
    build_manifest,
    manifest_canonical_bytes,
    package_canonical_bytes,
    seal_package,
)

LOCAL_ONLY = "LOCAL_EXERCISE_ONLY"
EXERCISE_OK = "REPRODUCIBLE_AND_RECOMPUTED_LOCAL"
EXERCISE_FAIL = "EXERCISE_FAIL_CLOSED"
RECOMPUTED_MATCH = "RECOMPUTED_MATCH"
RECOMPUTED_REJECTED = "RECOMPUTED_REJECTED"
EVIDENCE_KIND = "integration"  # never "independent" or "live"

_PACKAGE_MAGIC = b"lbs-package-v1"
_MANIFEST_MAGIC = b"lbs-manifest-v1"
_HEX = "0123456789abcdef"


@dataclass(frozen=True)
class RecomputeReport:
    outcome: str
    problems: tuple
    entry_count: int
    manifest_digest: str
    seal_digest: str


@dataclass(frozen=True)
class G1LocalResult:
    status: str
    outcome: str
    evidence_kind: str
    file_count: int
    manifest_reproducible: bool
    package_reproducible: bool
    recompute_match: bool
    tamper_rejected: bool
    steps_closed: int
    gates_closed: int
    q6: str
    reasons: tuple


def _digest(data):
    """Verifier-side recompute of the Batch 4 checksum spec.

    Written separately from closure_batch4._digest_bytes so a
    defect in one path is not silently shared by construction;
    same spec, same non-cryptographic limits.
    """
    out = []
    lane = 0
    while lane < 8:
        total = 2166136261 ^ (lane * 16777619)
        index = 0
        while index < len(data):
            total = ((total ^ data[index]) * 16777619) % 4294967296
            index += 1
        shift = 28
        while shift >= 0:
            out.append(_HEX[(total >> shift) % 16])
            shift -= 4
        lane += 1
    return "".join(out)


def _parse_uint(raw):
    """Decimal bytes to int, or None if not plain decimal."""
    if len(raw) == 0:
        return None
    value = 0
    for byte in raw:
        if byte < 48 or byte > 57:
            return None
        value = value * 10 + (byte - 48)
    return value


def _is_hex_digest(raw):
    if len(raw) != 64:
        return False
    for byte in raw:
        if byte not in b"0123456789abcdef":
            return False
    return True


class _Cursor:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def line(self):
        end = self.data.find(b"\n", self.pos)
        if end < 0:
            return None
        raw = self.data[self.pos:end]
        self.pos = end + 1
        return raw

    def take(self, count):
        if count < 0 or self.pos + count > len(self.data):
            return None
        raw = self.data[self.pos:self.pos + count]
        self.pos += count
        return raw

    def at_end(self):
        return self.pos == len(self.data)


def _path_ok(raw):
    if len(raw) == 0 or raw.startswith(b"/") or b"\\" in raw:
        return False
    if b"\x00" in raw:
        return False
    for segment in raw.split(b"/"):
        if segment in (b"", b".", b".."):
            return False
    return True


def recompute_package_bytes(data):
    """Re-parse and recompute a sealed package from bytes alone.

    Fail-closed: any structural defect, digest mismatch, unsorted
    or duplicate path, size mismatch, or trailing byte is
    RECOMPUTED_REJECTED with named problems. A match proves only
    that the presented bytes are internally consistent under the
    local checksum spec; it proves no authority and no signature.
    """
    if type(data) is not bytes or len(data) == 0:
        return RecomputeReport(
            RECOMPUTED_REJECTED, ("package bytes required",), 0, "", "")
    cursor = _Cursor(data)
    if cursor.line() != _PACKAGE_MAGIC:
        return RecomputeReport(
            RECOMPUTED_REJECTED, ("package magic mismatch",), 0, "", "")
    authority = cursor.line()
    sealed_at_raw = cursor.line()
    seal_digest_raw = cursor.line()
    if authority is None or len(authority) == 0:
        return RecomputeReport(
            RECOMPUTED_REJECTED, ("authority missing",), 0, "", "")
    sealed_at = _parse_uint(sealed_at_raw) \
        if sealed_at_raw is not None else None
    if sealed_at is None:
        return RecomputeReport(
            RECOMPUTED_REJECTED, ("seal instant malformed",), 0, "", "")
    if seal_digest_raw is None or not _is_hex_digest(seal_digest_raw):
        return RecomputeReport(
            RECOMPUTED_REJECTED, ("seal digest malformed",), 0, "", "")
    if cursor.line() != _MANIFEST_MAGIC:
        return RecomputeReport(
            RECOMPUTED_REJECTED, ("manifest magic mismatch",), 0, "", "")
    package_id = cursor.line()
    policy_version = cursor.line()
    count_raw = cursor.line()
    if not package_id or not policy_version or count_raw is None:
        return RecomputeReport(
            RECOMPUTED_REJECTED, ("manifest header incomplete",),
            0, "", "")
    count = _parse_uint(count_raw)
    if count is None or count == 0:
        return RecomputeReport(
            RECOMPUTED_REJECTED, ("manifest count malformed",),
            0, "", "")
    entries = []
    problems = []
    previous_path = None
    for _unused in range(count):
        raw_line = cursor.line()
        if raw_line is None:
            problems.append("manifest entry missing")
            break
        parts = raw_line.split(b"|")
        if len(parts) != 3:
            problems.append("manifest entry malformed")
            break
        path, size_raw, digest_raw = parts
        size = _parse_uint(size_raw)
        if not _path_ok(path):
            problems.append("manifest path invalid")
        if previous_path is not None and path <= previous_path:
            problems.append("manifest entries not strictly sorted")
        previous_path = path
        if size is None:
            problems.append("manifest entry size malformed")
            break
        if not _is_hex_digest(digest_raw):
            problems.append("manifest entry digest malformed")
        entries.append((path, size, digest_raw))
    if problems or len(entries) != count:
        if not problems:
            problems.append("manifest entry count mismatch")
        return RecomputeReport(
            RECOMPUTED_REJECTED, tuple(problems), len(entries), "", "")
    manifest_digest_raw = cursor.line()
    if manifest_digest_raw is None \
            or not _is_hex_digest(manifest_digest_raw):
        return RecomputeReport(
            RECOMPUTED_REJECTED, ("manifest digest malformed",),
            count, "", "")
    body_lines = [_MANIFEST_MAGIC, package_id, policy_version, count_raw]
    for path, size, digest_raw in entries:
        body_lines.append(path + b"|" + _decimal(size) + b"|" + digest_raw)
    recomputed_manifest = _digest(b"\n".join(body_lines))
    if recomputed_manifest.encode() != manifest_digest_raw:
        problems.append("manifest digest does not recompute")
    seal_material = b"|".join(
        (b"lbs-package-v1", manifest_digest_raw, authority,
         sealed_at_raw))
    recomputed_seal = _digest(seal_material)
    if recomputed_seal.encode() != seal_digest_raw:
        problems.append("seal digest does not recompute")
    for path, size, digest_raw in entries:
        if cursor.line() != path:
            problems.append("content path mismatch")
            break
        length_raw = cursor.line()
        length = _parse_uint(length_raw) \
            if length_raw is not None else None
        if length is None or length != size:
            problems.append("content length mismatch")
            break
        content = cursor.take(length)
        if content is None:
            problems.append("content truncated")
            break
        if cursor.take(1) != b"\n":
            problems.append("content terminator missing")
            break
        if _digest(content).encode() != digest_raw:
            problems.append("entry digest does not recompute")
    if not problems and not cursor.at_end():
        problems.append("trailing bytes after package")
    if problems:
        return RecomputeReport(
            RECOMPUTED_REJECTED, tuple(problems), count,
            manifest_digest_raw.decode(), seal_digest_raw.decode())
    return RecomputeReport(
        RECOMPUTED_MATCH, (), count,
        manifest_digest_raw.decode(), seal_digest_raw.decode())


def _decimal(value):
    if value == 0:
        return b"0"
    digits = []
    while value > 0:
        digits.append(_HEX[value % 10])
        value = value // 10
    digits.reverse()
    return "".join(digits).encode()


def run_local_exercise(package_id, policy_version, files, registry,
                       authority, sealed_at):
    """Reproducibility + recompute + tamper probe, local only.

    Builds twice from opposite input orders, requires identical
    manifest and package bytes, recomputes the package from bytes
    alone, and requires a one-byte content tamper to be rejected.
    Raises ValueError on invalid inputs (via Batch 4); a failed
    check is EXERCISE_FAIL_CLOSED, never a closure.
    """
    if type(files) is not tuple or len(files) == 0:
        raise ValueError("package must contain at least one file")
    reversed_files = tuple(reversed(files))
    first = build_manifest(package_id, policy_version, files)
    second = build_manifest(package_id, policy_version, reversed_files)
    manifest_reproducible = (
        first == second
        and manifest_canonical_bytes(first)
        == manifest_canonical_bytes(second))
    sealed = seal_package(first, registry, authority=authority,
                          sealed_at=sealed_at)
    package_first = package_canonical_bytes(sealed, files)
    package_second = package_canonical_bytes(sealed, reversed_files)
    package_reproducible = package_first == package_second
    recompute = recompute_package_bytes(package_first)
    recompute_match = (
        recompute.outcome == RECOMPUTED_MATCH
        and recompute.manifest_digest == first.manifest_digest
        and recompute.seal_digest == sealed.seal_digest
        and recompute.entry_count == len(files))
    tamper_rejected = False
    if len(package_first) > 2:
        mutated = bytearray(package_first)
        mutated[len(mutated) - 2] ^= 1
        probe = recompute_package_bytes(bytes(mutated))
        tamper_rejected = probe.outcome == RECOMPUTED_REJECTED
    reasons = [
        "D-SEALING-AUTHORITY settled option A; independent sealing "
        "evidence still required",
        "no signed independent recompute by another party",
        "no live TOCTOU-safe acquisition evidence",
    ]
    outcome = EXERCISE_OK
    if not (manifest_reproducible and package_reproducible
            and recompute_match and tamper_rejected):
        outcome = EXERCISE_FAIL
        reasons.insert(0, "local reproducibility or recompute failed")
    return G1LocalResult(
        status=LOCAL_ONLY,
        outcome=outcome,
        evidence_kind=EVIDENCE_KIND,
        file_count=len(files),
        manifest_reproducible=manifest_reproducible,
        package_reproducible=package_reproducible,
        recompute_match=recompute_match,
        tamper_rejected=tamper_rejected,
        steps_closed=0,
        gates_closed=0,
        q6="GATE FAIL / DO NOT QUALIFY",
        reasons=tuple(reasons),
    )
