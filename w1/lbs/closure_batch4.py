"""Closure Batch 4: sealing and reproducible packaging.

Local mechanisms only; no sealing authority is created:

- G1 deterministic manifest: package files are validated (relative
  paths, no traversal, no duplicates), sorted by path, and bound by
  size and content digest into a canonical manifest whose bytes and
  digest do not depend on input order, timestamps, or host state.
  Rebuilding from the same inputs reproduces the identical manifest.
- G1 authority-bound sealing: sealing requires a live scoped grant
  (scope ``seal``) from the Batch 2 authority registry at the seal
  instant; the seal binds manifest digest, authority, and instant.
  It is not a cryptographic signature and proves no custody of any
  real sealing key. Sealing evidence remains OPEN-G1.
  D-SEALING-AUTHORITY option A was settled 2026-12-30 and closes
  no step.
- G1/G6 independent verification: verification rebuilds the manifest
  from presented files and compares entries, manifest digest, and
  seal digest, optionally re-checking that the authority held a live
  grant at the seal instant. Any changed, added, removed, or renamed
  file, and any tampered manifest or seal field, is rejected
  fail-closed. It proves no independent reproduction by another
  party; that evidence remains OPEN-G1/G6.

Digests are SHA-256 over domain-separated canonical framing
(closure_crypto); a digest is not a signature and proves no custody.

G1 and G6 remain OPEN. Q6 remains GATE FAIL / DO NOT QUALIFY.
Passing these local tests closes no gate and no closing step.
"""
from dataclasses import dataclass

from .closure_crypto import sha256_bytes, verify_signed_pinned
from .closure_batch2 import authorize

SEAL_SCOPE = "seal"
VERIFIED = "VERIFIED"
REJECTED = "REJECTED"

_MANIFEST_MAGIC = "lbs-manifest-v1"
_PACKAGE_MAGIC = "lbs-package-v1"


def _is_uint(value):
    return type(value) is int and value >= 0


def _has_delimiter(value):
    # Canonical manifest/package encodings are newline- and
    # pipe-delimited; an identifier or path carrying either delimiter
    # (or a carriage return) could forge extra fields or lines.
    return "\n" in value or "\r" in value or "|" in value


def _is_name(value):
    return (type(value) is str and len(value) > 0
            and value == value.strip() and not _has_delimiter(value))


def _digest_bytes(data):
    """SHA-256 domain-separated digest, 64 lowercase hex."""
    return sha256_bytes("package", data)


def _is_hex_digest(value):
    if type(value) is not str or len(value) != 64:
        return False
    for char in value:
        if char not in "0123456789abcdef":
            return False
    return True


def _path_problems(path):
    if type(path) is not str or len(path) == 0:
        return ["path required"]
    problems = []
    if path != path.strip():
        problems.append("path must not have surrounding whitespace")
    if path.startswith("/") or path.startswith("\\"):
        problems.append("path must be relative")
    if "\\" in path:
        problems.append("path must use forward slashes")
    if "\x00" in path:
        problems.append("path must not contain NUL")
    if _has_delimiter(path):
        problems.append("path must not contain newline or pipe")
    for segment in path.split("/"):
        if segment == "" or segment == "." or segment == "..":
            problems.append("path segments must be plain names")
            break
    return problems


# ------------------------------------------------------------------ G1

@dataclass(frozen=True)
class PackageFile:
    path: str
    content: bytes


@dataclass(frozen=True)
class ManifestEntry:
    path: str
    size: int
    digest: str


@dataclass(frozen=True)
class Manifest:
    package_id: str
    policy_version: str
    entries: tuple
    manifest_digest: str


def _entry_line(entry):
    return entry.path + "|" + f"{entry.size}" + "|" + entry.digest


def _manifest_body(package_id, policy_version, entries):
    lines = [_MANIFEST_MAGIC, package_id, policy_version,
             f"{len(entries)}"]
    for entry in entries:
        lines.append(_entry_line(entry))
    return "\n".join(lines)


def build_manifest(package_id, policy_version, files):
    """Deterministic manifest over ``files`` (tuple of PackageFile).

    Input order does not affect the result. Raises ValueError on any
    invalid, duplicate, or empty package definition.
    """
    if not _is_name(package_id):
        raise ValueError("package_id required without newline or pipe")
    if not _is_name(policy_version):
        raise ValueError("policy_version required without newline or pipe")
    if type(files) is not tuple or len(files) == 0:
        raise ValueError("package must contain at least one file")
    seen = []
    entries = []
    for item in files:
        if type(item) is not PackageFile:
            raise ValueError("PackageFile required")
        problems = _path_problems(item.path)
        if problems:
            raise ValueError("; ".join(problems))
        if item.path in seen:
            raise ValueError("duplicate path: " + item.path)
        seen.append(item.path)
        if type(item.content) is not bytes:
            raise ValueError("content must be bytes: " + item.path)
        entries.append(ManifestEntry(
            item.path, len(item.content), _digest_bytes(item.content)))
    entries = tuple(sorted(entries, key=lambda entry: entry.path))
    body = _manifest_body(package_id, policy_version, entries)
    return Manifest(package_id, policy_version, entries,
                    _digest_bytes(body.encode()))


def manifest_canonical_bytes(manifest):
    """Canonical manifest bytes; identical inputs reproduce them.

    A presented manifest that fails manifest_problems (including a
    newline/pipe in package_id, policy_version, or an entry path) is
    refused rather than serialized, so a forged manifest cannot
    inject extra canonical lines or fields.
    """
    problems = manifest_problems(manifest)
    if problems:
        raise ValueError("; ".join(problems))
    body = _manifest_body(manifest.package_id, manifest.policy_version,
                          manifest.entries)
    return (body + "\n" + manifest.manifest_digest + "\n").encode()


def manifest_problems(manifest):
    """Structural and digest consistency of a presented manifest."""
    if type(manifest) is not Manifest:
        return ["Manifest required"]
    problems = []
    if not _is_name(manifest.package_id):
        problems.append("package_id required without newline or pipe")
    if not _is_name(manifest.policy_version):
        problems.append("policy_version required without newline or pipe")
    if type(manifest.entries) is not tuple or len(manifest.entries) == 0:
        problems.append("manifest must contain at least one entry")
        return problems
    paths = []
    for entry in manifest.entries:
        if type(entry) is not ManifestEntry:
            problems.append("ManifestEntry required")
            continue
        problems.extend(_path_problems(entry.path))
        if entry.path in paths:
            problems.append("duplicate path: " + entry.path)
        paths.append(entry.path)
        if not _is_uint(entry.size):
            problems.append("entry size must be a non-negative integer")
        if not _is_hex_digest(entry.digest):
            problems.append("entry digest must be 64 lowercase hex chars")
    if paths != sorted(paths):
        problems.append("entries must be sorted by path")
    if not _is_hex_digest(manifest.manifest_digest):
        problems.append("manifest digest must be 64 lowercase hex chars")
    elif not problems:
        body = _manifest_body(manifest.package_id,
                              manifest.policy_version, manifest.entries)
        if _digest_bytes(body.encode()) != manifest.manifest_digest:
            problems.append("manifest digest does not match entries")
    return problems


@dataclass(frozen=True)
class SealedPackage:
    manifest: Manifest
    authority: str
    sealed_at: int
    seal_digest: str


def _seal_digest(manifest_digest, authority, sealed_at):
    material = "|".join((_PACKAGE_MAGIC, manifest_digest, authority,
                         f"{sealed_at}"))
    return _digest_bytes(material.encode())


def seal_package(manifest, registry, *, authority, sealed_at):
    """Seal a manifest under a live scoped grant, or raise ValueError.

    Authorization is checked at the seal instant against the Batch 2
    registry. This creates no signature and no key custody.
    """
    problems = manifest_problems(manifest)
    if problems:
        raise ValueError("; ".join(problems))
    if not _is_name(authority):
        raise ValueError("authority required without newline or pipe")
    if not _is_uint(sealed_at):
        raise ValueError("sealed_at must be a non-negative integer")
    decision = authorize(registry, authority, SEAL_SCOPE, sealed_at)
    if not decision.allowed:
        raise ValueError("sealing not authorized: "
                         + "; ".join(decision.reasons))
    return SealedPackage(
        manifest, authority, sealed_at,
        _seal_digest(manifest.manifest_digest, authority, sealed_at))


def package_canonical_bytes(sealed, files):
    """Deterministic package bytes: seal header, manifest, contents.

    Contents are length-prefixed in manifest order. Raises ValueError
    if the presented files do not match the sealed manifest exactly,
    so changed inputs cannot be packaged under an existing seal.
    """
    report = verify_package(sealed, files)
    if report.outcome != VERIFIED:
        raise ValueError("files do not match sealed manifest: "
                         + "; ".join(report.problems))
    by_path = {}
    for item in files:
        by_path[item.path] = item.content
    chunks = [(_PACKAGE_MAGIC + "\n" + sealed.authority + "\n"
               + f"{sealed.sealed_at}" + "\n"
               + sealed.seal_digest + "\n").encode(),
              manifest_canonical_bytes(sealed.manifest)]
    for entry in sealed.manifest.entries:
        content = by_path[entry.path]
        chunks.append((entry.path + "\n" + f"{len(content)}"
                       + "\n").encode())
        chunks.append(content)
        chunks.append(b"\n")
    return b"".join(chunks)


# ------------------------------------------------------- G1/G6 verify

@dataclass(frozen=True)
class VerificationReport:
    outcome: str
    problems: tuple = ()


def verify_package(sealed, files, registry=None, *, authority_public_key=None, authority_signature=None, require_signed=False, authority_pinned_public_key=None, authority_pinned_fingerprint=None):
    """Independent verification of presented files against a seal.

    Rebuilds the manifest from ``files`` and compares it with the
    sealed manifest; recomputes the seal digest; when ``registry``
    is given, also requires that the authority held a live ``seal``
    grant at the seal instant. Fail-closed: any mismatch, tampering,
    or invalid input is REJECTED with reasons.
    """
    if type(sealed) is not SealedPackage:
        return VerificationReport(REJECTED, ("SealedPackage required",))
    problems = manifest_problems(sealed.manifest)
    if not _is_name(sealed.authority):
        problems.append("authority required without newline or pipe")
    if not _is_uint(sealed.sealed_at):
        problems.append("sealed_at must be a non-negative integer")
    if not _is_hex_digest(sealed.seal_digest):
        problems.append("seal digest must be 64 lowercase hex chars")
    if problems:
        return VerificationReport(REJECTED, tuple(problems))
    expected_seal = _seal_digest(sealed.manifest.manifest_digest,
                                 sealed.authority, sealed.sealed_at)
    if sealed.seal_digest != expected_seal:
        return VerificationReport(
            REJECTED, ("seal digest does not match manifest, "
                       "authority, and seal instant",))
    try:
        rebuilt = build_manifest(sealed.manifest.package_id,
                                 sealed.manifest.policy_version, files)
    except ValueError as error:
        return VerificationReport(REJECTED, (error.args[0],))
    if rebuilt.entries != sealed.manifest.entries:
        sealed_paths = [entry.path for entry in sealed.manifest.entries]
        rebuilt_paths = [entry.path for entry in rebuilt.entries]
        reasons = []
        for path in sealed_paths:
            if path not in rebuilt_paths:
                reasons.append("missing file: " + path)
        for path in rebuilt_paths:
            if path not in sealed_paths:
                reasons.append("unlisted file: " + path)
        if not reasons:
            reasons.append("file contents differ from sealed manifest")
        return VerificationReport(REJECTED, tuple(reasons))
    if rebuilt.manifest_digest != sealed.manifest.manifest_digest:
        return VerificationReport(
            REJECTED, ("rebuilt manifest digest differs from seal",))
    if require_signed or authority_public_key is not None or authority_signature is not None or authority_pinned_public_key is not None or authority_pinned_fingerprint is not None:
        # Core pre-seal fields only (REV3 10.2): seal_digest excluded.
        core = (sealed.manifest.package_id, sealed.manifest.policy_version, sealed.manifest.manifest_digest, sealed.authority, sealed.sealed_at)
        if not verify_signed_pinned("seal", core, authority_public_key, authority_signature, authority_pinned_public_key, authority_pinned_fingerprint):
            return VerificationReport(REJECTED, ("authority signature invalid or key not pinned; label/caller key alone insufficient",))
    if registry is not None:
        decision = authorize(registry, sealed.authority, SEAL_SCOPE,
                             sealed.sealed_at)
        if not decision.allowed:
            return VerificationReport(
                REJECTED,
                ("authority held no live seal grant at seal instant: "
                 + "; ".join(decision.reasons),))
    return VerificationReport(VERIFIED, ())
