"""Governed local identity component, Stage 3A only. Linux, fail closed.

Snapshot input is an already immutable bytes object from the authorized holder,
never a mutable path/buffer. The kernel seals a complete private copy before any
fingerprinting. Source stays in the holder's process and sealed local object.
External authority/isolation evidence is required, not manufactured here.

G1 package-capture hardening: the four package files are captured and
re-checked through one pinned directory fd, each opened O_NOFOLLOW |
O_NONBLOCK and required to be a bounded, stable, single-link regular file
that is not world-writable. This narrows symlink/FIFO/oversize/directory-
replacement races; it does not authenticate the capture, reject symlinks in
earlier path components, check owner/group-write, or prove reproducible
packaging. Sealing authority remains OPEN-G1; Q6 FAIL.
"""
from dataclasses import dataclass
import fcntl
import json
import importlib
import inspect
import selectors
import stat
import time
import types
import os
from pathlib import Path
import subprocess
import sys

from . import canonical as c

COMPONENT_ID = "lbs-local-identity-sealer"
COMPONENT_VERSION = "lbs-stage3a-sealer-v1"
CONFIGURATION = c.canonical_json({"component_version": COMPONENT_VERSION,
    "snapshot": "linux-memfd-kernel-seals", "worker": "isolated-python-seccomp-default-deny",
    "operations": c.OPERATIONS, "output": "fingerprint-and-byte-count-only"})
CONFIG_HASH = c.blob_digest("SealingConfiguration", CONFIGURATION)
PACKAGE_FILES = ("canonical.py", "registration.py", "sealing.py", "sealing_worker.py")
_REQUIRED_SEALS = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL


_PACKAGE_FILE_LIMIT = 1 << 20
_PACKAGE_TOTAL_LIMIT = 2 << 20


def _open_package_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o002:
            raise ValueError("package directory is unsafe")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read_package_entry(dir_fd, name, limit=_PACKAGE_FILE_LIMIT):
    if name not in PACKAGE_FILES:
        raise ValueError("unknown package file")
    fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW |
                 os.O_NONBLOCK, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                info.st_mode & 0o002 or not 0 < info.st_size <= limit):
            raise ValueError("package entry is unsafe: " + name)
        identity = (info.st_dev, info.st_ino, info.st_size,
                    info.st_mtime_ns, info.st_ctime_ns)
        chunks, total = [], 0
        while total <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        info = os.fstat(fd)
        if (total != identity[2] or
                (info.st_dev, info.st_ino, info.st_size,
                 info.st_mtime_ns, info.st_ctime_ns) != identity):
            raise ValueError("package entry changed during read: " + name)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _capture_package(directory):
    dir_fd = _open_package_directory(directory)
    try:
        entries = tuple((name, _read_package_entry(dir_fd, name))
                        for name in PACKAGE_FILES)
        if sum(len(data) for _, data in entries) > _PACKAGE_TOTAL_LIMIT:
            raise ValueError("package exceeds total size limit")
        return dir_fd, entries
    except BaseException:
        os.close(dir_fd)
        raise


# Capture once through a pinned directory fd: later path/directory
# replacement cannot redirect the re-check, and disk changes cannot
# redefine the authorized package. The fd is O_CLOEXEC and held for the
# process lifetime on purpose.
_PACKAGE_DIR_FD, _PACKAGE = _capture_package(Path(__file__).parent)


def package_bytes():
    """Immutable captured source package, NOT complete executed-process proof.

    Interpreter, stdlib, libseccomp and mutable globals remain host dependencies.
    """
    return b"".join(name.encode("ascii") + b"\0" + len(data).to_bytes(8, "big") + data
                    for name, data in _PACKAGE)


def code_hash():
    """Captured source identity; see verify_loaded_package for residual gaps."""
    return c.blob_digest("SealingCode", package_bytes())


def verify_loaded_package():
    """Reject changed disk bytes and changed loaded source functions/methods.

    Attribute-reachable code only (top-level functions and class methods,
    nested classes included). Generated dataclass methods are outside the
    source check. This detects stale imports/replacements, NOT an attacker
    controlling the checker, globals, dependencies or concurrent mutation.
    Python 3.10 compatible: paths are built from co_name, never co_qualname
    (added in 3.11). Nested functions are not collected: they are not module
    attributes, so they cannot be reached by the getattr walk below.
    PROPOSAL for owner: authenticated immutable deployment/runtime boundary.
    """
    for name, data in _PACKAGE:
        path = Path(__file__).with_name(name)
        if _read_package_entry(_PACKAGE_DIR_FD, name) != data:
            raise ValueError("package disk bytes changed")
        module = importlib.import_module("w1.lbs." + name[:-3])
        compiled = compile(data, str(path), "exec", dont_inherit=True, optimize=sys.flags.optimize)
        expected = {}

        def visit(code, prefix=""):
            for item in code.co_consts:
                if not isinstance(item, types.CodeType) or item.co_name.startswith("<"):
                    continue
                item_path = prefix + item.co_name
                if item.co_flags & inspect.CO_NEWLOCALS:
                    expected[item_path] = item
                else:
                    visit(item, item_path + ".")  # class body: recurse for methods
        visit(compiled)
        for path, code in expected.items():
            obj = module
            for part in path.split("."):
                obj = inspect.getattr_static(obj, part, None)
            if isinstance(obj, property):
                obj = obj.fget
            obj = inspect.unwrap(obj)
            if (type(obj) is not types.FunctionType or
                    obj.__code__ != code):
                raise ValueError("loaded package code mismatch: " + name + ":" + path)


def _bounded_output(process, limit=160, timeout=15):
    """Collect at most limit+1 bytes; kill/reap on overflow, error or timeout."""
    output = bytearray()
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise subprocess.TimeoutExpired(process.args, timeout)
                chunk = os.read(process.stdout.fileno(), limit + 1 - len(output))
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > limit:
                    raise ValueError("non-allowlisted component output: overflow")
        if process.wait(timeout=max(0, deadline - time.monotonic())) != 0:
            raise subprocess.CalledProcessError(process.returncode, process.args)
        return bytes(output)
    except BaseException:
        process.kill()
        process.wait()
        raise
    finally:
        process.stdout.close()


class ImmutableSnapshot:
    """Owns an OS capability, no raw-source attribute, no path reopening."""
    def __init__(self, source):
        if type(source) is not bytes:
            raise ValueError("snapshot acquisition requires immutable exact bytes")
        self._fd = os.memfd_create("lbs-local-snapshot", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
        try:
            offset = 0
            while offset < len(source):
                n = os.write(self._fd, source[offset:offset + 65536])
                if n <= 0:
                    raise RuntimeError("incomplete snapshot acquisition")
                offset += n
            fcntl.fcntl(self._fd, fcntl.F_ADD_SEALS, _REQUIRED_SEALS)
            stat = os.fstat(self._fd)
            self._identity = (stat.st_dev, stat.st_ino, stat.st_size)
            self.snapshot_id = "memfd:%d:%d" % self._identity[:2]
            self.verify()
        except BaseException:
            os.close(self._fd)
            raise

    def verify(self):
        stat = os.fstat(self._fd)
        if ((stat.st_dev, stat.st_ino, stat.st_size) != self._identity or
                fcntl.fcntl(self._fd, fcntl.F_GET_SEALS) & _REQUIRED_SEALS != _REQUIRED_SEALS):
            raise ValueError("snapshot replaced or not immutable")

    def close(self):
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def fingerprint(snapshot):
    if type(snapshot) is not ImmutableSnapshot:
        raise ValueError("kernel-sealed snapshot capability required")
    snapshot.verify()
    # Only snapshot/script capabilities and metadata stdout cross exec (stdin
    # and stderr are /dev/null). No environment or unrelated inherited IPC.
    verify_loaded_package()
    # Execute captured worker bytes from a kernel-sealed capability, not disk
    # or a pycache file. The worker closes this script fd before confinement.
    with ImmutableSnapshot(dict(_PACKAGE)["sealing_worker.py"]) as worker:
        with subprocess.Popen([sys.executable, "-I", "-S", "/proc/self/fd/%d" % worker._fd,
                               str(snapshot._fd)], pass_fds=(snapshot._fd, worker._fd), env={},
                              stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              stdout=subprocess.PIPE) as process:
            output = _bounded_output(process)
    snapshot.verify()
    verify_loaded_package()
    value = json.loads(output)
    if set(value) != {"size_bytes", "source_fingerprint"}:
        raise ValueError("non-allowlisted component output")
    c.uint(value["size_bytes"])
    c.hex32(value["source_fingerprint"])
    if value["size_bytes"] != snapshot._identity[2]:
        raise ValueError("snapshot size changed")
    return value


@dataclass(frozen=True, kw_only=True)
class SealingComponent:
    authorization: c.SealingComponentAuthorization
    authority_ref: c.SealRef
    snapshot_evidence_ref: c.BlobRef
    isolation_evidence_refs: tuple[c.BlobRef, ...]

    def __post_init__(self):
        verify_loaded_package()
        if self.authorization.code_hash != code_hash():
            raise ValueError("component package authorization mismatch")

    def validate(self, now):
        # TYPED REFERENCES ONLY: shape/presence, not evidence contents.
        # Later work must define OPEN schemas, resolve bytes, authenticate digest,
        # size, authority, provenance, freshness and snapshot/runtime binding.
        verify_loaded_package()
        c.uint(now)
        c.expect(self.authority_ref, "SealingComponentAuthorization")
        a = self.authorization
        if (a.component_id != COMPONENT_ID or a.component_version != COMPONENT_VERSION
                or a.code_hash != code_hash() or a.config_hash != CONFIG_HASH
                or not a.effective_from <= now < a.expires_at or a.allowed_operations != c.OPERATIONS
                or type(self.snapshot_evidence_ref) is not c.BlobRef
                or not self.isolation_evidence_refs
                or any(type(v) is not c.BlobRef for v in self.isolation_evidence_refs)):
            raise ValueError("component pin/authority interval/isolation evidence mismatch")

    def acquire(self, source, now):
        self.validate(now)
        return ImmutableSnapshot(source)

    def declare(self, snapshot, artifact_id, now):
        self.validate(now)
        return c.DeclaredArtifact(artifact_id=artifact_id, encoding=c.ENCODING, **fingerprint(snapshot))
