"""Pinned Linux fingerprint worker. Invoked only by sealing.py, never a service.

No source is decoded or returned. After setup, kernel seccomp denies filesystem
opens, networking, process creation, inherited IPC and writes except the metadata
pipe. The parent enforces 160 bytes while collecting; seccomp bounds the fd,
not the write size. Failure to install confinement is fatal.
"""
import ctypes
import errno
import hashlib
import json
import os
import resource
import sys


def confine(snapshot_fd, output_fd):
    lib = ctypes.CDLL("libseccomp.so.2", use_errno=True)
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_rule_add.restype = ctypes.c_int
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_load.restype = ctypes.c_int
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    ctx = lib.seccomp_init(0x00050000 | errno.EPERM)
    if not ctx:
        raise RuntimeError("seccomp unavailable")
    allow = 0x7FFF0000

    class ArgCmp(ctypes.Structure):
        _fields_ = [("arg", ctypes.c_uint), ("op", ctypes.c_uint),
                    ("datum_a", ctypes.c_uint64), ("datum_b", ctypes.c_uint64)]

    try:
        for name in ("brk", "mmap", "mprotect", "munmap", "mremap", "futex", "clock_gettime",
                     "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "exit", "exit_group"):
            nr = lib.seccomp_syscall_resolve_name(name.encode())
            if nr < 0 or lib.seccomp_rule_add(ctx, allow, nr, 0) != 0:
                raise RuntimeError("seccomp rule failure")
        for name, fd in (("pread64", snapshot_fd), ("write", output_fd)):
            nr = lib.seccomp_syscall_resolve_name(name.encode())
            if lib.seccomp_rule_add(ctx, allow, nr, 1, ArgCmp(0, 4, fd, 0)) != 0:
                raise RuntimeError("seccomp fd rule failure")
        if lib.seccomp_load(ctx) != 0:
            raise RuntimeError("seccomp load failure")
    finally:
        lib.seccomp_release(ctx)


def main():
    snapshot_fd = int(sys.argv[1])
    size = os.fstat(snapshot_fd).st_size
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    # exec uses -I -S and an empty environment; no site hooks or credentials.
    # Close stdin/stderr and every inherited descriptor except snapshot/output.
    for fd in tuple(int(v) for v in os.listdir("/proc/self/fd")):
        if fd not in (snapshot_fd, 1):
            try:
                os.close(fd)
            except OSError:
                pass
    digest = hashlib.sha256(b"LBS-CONSOLIDATED-DRAFT/v1/source-bytes\0" + size.to_bytes(8, "big"))
    confine(snapshot_fd, 1)
    offset = 0
    while offset < size:
        chunk = os.pread(snapshot_fd, min(65536, size - offset), offset)
        if not chunk:
            os._exit(2)
        digest.update(chunk)
        offset += len(chunk)
    result = json.dumps({"size_bytes": offset, "source_fingerprint": digest.hexdigest()},
                        sort_keys=True, separators=(",", ":")).encode("ascii")
    if os.write(1, result) != len(result):
        os._exit(3)
    os._exit(0)


if __name__ == "__main__":
    main()
