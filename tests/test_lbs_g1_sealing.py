"""G1 smallest slice: worker socket denial + independent same-snapshot recompute.

Spec: LBS-CONSOLIDATED-SPEC-REV2-2026-12-11.md section 4.1 (line 167, 169, 171,
173) and section 15 G1 row (line 697); source-fingerprint recipe at line 61.

Existing mechanism exercised (no production change):
- w1/lbs/sealing_worker.py:17-50 confine() installs a real libseccomp
  default-deny filter (default action EPERM) allowing only a small syscall
  allowlist plus pread64 on the snapshot fd and write on stdout.
- w1/lbs/sealing.py:161-185 fingerprint() runs that worker under seccomp.

Honesty / scope:
- The production worker's main() does not itself attempt a socket; if it
  tried, confinement is what would deny it. The socket probes below therefore
  run in a separate harness process that imports and installs the exact
  production confine() and then attempts socket creation/connection. This is
  the codebase's own Stage 3A convention for this boundary
  (tests/test_lbs_stage3a.py:428-470 _seccomp_probe). It is not a mock of
  seccomp: the child loads the real libseccomp filter via confine().
- The independent recompute below does not call c.source_fingerprint(),
  s.fingerprint() or the worker for its expected value; it applies the
  spec line-61 recipe directly with hashlib to the pinned bytes.
- This file makes NO authorization claim: it does not claim any party is
  authorised to seal, that sealing authority is granted/closed, or that G1
  is closed. See final report for what remains unproven for G1.
"""
import errno
import hashlib
from pathlib import Path
import select
import socket
import subprocess
import sys
import textwrap
import unittest

from w1.lbs import sealing as s

# Fixed deterministic pinned snapshot fed to BOTH paths in the recompute test.
# Contains NUL, invalid UTF-8, CR/LF and LF so decoding/normalisation or a
# length change cannot silently pass.
PINNED_SNAPSHOT = b"G1_PINNED_SNAPSHOT\x00\xff\r\nsecond-line\n"

WORKER_PATH = Path(s.__file__).with_name("sealing_worker.py")


def _independent_fingerprint(data):
    """Spec line-61 recipe, computed without any production digest function.

    SHA256(UTF8("LBS-CONSOLIDATED-DRAFT/v1/source-bytes") || 0x00
           || uint64be(len(b)) || b), lowercase hex.
    """
    return hashlib.sha256(
        b"LBS-CONSOLIDATED-DRAFT/v1/source-bytes\x00"
        + len(data).to_bytes(8, "big")
        + data
    ).hexdigest()


class G1SealingTests(unittest.TestCase):
    def _worker_socket_probe(self, mode, host, port, snapshot):
        """Child: install production confine(), then attempt socket op.

        mode="create": socket.socket() after confinement.
        mode="connect": socket created before confinement (valid fd),
                        connect() to (host, port) after confinement.
        On OSError the child writes the errno to fd 1 (the only writable fd
        confine() allows) and exits 0; on unexpected success it exits 91.
        """
        script = textwrap.dedent("""
            import importlib.util, os, socket, sys
            spec = importlib.util.spec_from_file_location('worker', sys.argv[1])
            worker = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(worker)
            snapshot_fd = int(sys.argv[2])
            mode = sys.argv[3]
            host = sys.argv[4]
            port = int(sys.argv[5])
            sock = None
            if mode == 'connect':
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            worker.confine(snapshot_fd, 1)
            try:
                if mode == 'create':
                    socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                else:
                    sock.connect((host, port))
            except OSError as exc:
                os.write(1, str(exc.errno).encode('ascii'))
                os._exit(0)
            os._exit(91)
        """)
        return subprocess.run(
            [sys.executable, "-I", "-S", "-c", script, str(WORKER_PATH),
             str(snapshot._fd), mode, host, str(port)],
            pass_fds=(snapshot._fd,), env={},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)

    def test_worker_socket_creation_and_connect_denied_no_seal_no_connection(self):
        # Real TCP listener representing a sealing-service endpoint.
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))
        listener.listen(5)
        listener.settimeout(5)
        host, port = listener.getsockname()[:2]

        # Control (outside the worker): the same address is reachable, so a
        # denial inside the worker cannot pass vacuously via a typo'd address
        # or a dead endpoint.
        control = socket.create_connection((host, port), timeout=5)
        self.addCleanup(control.close)
        control.sendall(b"g1-control\n")
        accepted, _ = listener.accept()
        self.addCleanup(accepted.close)
        accepted.settimeout(5)
        self.assertEqual(accepted.recv(1024), b"g1-control\n")

        with s.ImmutableSnapshot(PINNED_SNAPSHOT) as snapshot:
            # A genuine production seal for this snapshot (parent context);
            # worker probes below must not produce it.
            production = s.fingerprint(snapshot)
            production_fp = production["source_fingerprint"].encode("ascii")
            for mode in ("create", "connect"):
                with self.subTest(mode=mode):
                    result = self._worker_socket_probe(mode, host, port, snapshot)
                    # EPERM (1) from seccomp default-deny: not ECONNREFUSED
                    # (111), not EBADF, and not success (child would exit 91).
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout,
                                     str(errno.EPERM).encode("ascii"))
                    # No seal produced by the denied worker attempt.
                    self.assertNotIn(b"source_fingerprint", result.stdout)
                    self.assertNotIn(production_fp, result.stdout)
                    # No sealing request reached the listener as a result:
                    # nothing new is pending after the child has exited.
                    readable, _, _ = select.select([listener], [], [], 0.2)
                    self.assertEqual(readable, [])

    def test_independent_recompute_on_same_snapshot_matches_and_tamper_fails(self):
        with s.ImmutableSnapshot(PINNED_SNAPSHOT) as snapshot:
            identity_before = snapshot._identity
            self.assertEqual(identity_before[2], len(PINNED_SNAPSHOT))
            self.assertEqual(snapshot.snapshot_id,
                             "memfd:%d:%d" % identity_before[:2])
            snapshot.verify()

            # Production path: kernel-sealed snapshot -> seccomp worker.
            production = s.fingerprint(snapshot)
            # Pin identity after production: same object, still sealed/same size.
            snapshot.verify()
            self.assertEqual(snapshot._identity, identity_before)
            self.assertEqual(production["size_bytes"], len(PINNED_SNAPSHOT))

            # Independent path: manual spec recipe over the same pinned bytes.
            expected = _independent_fingerprint(PINNED_SNAPSHOT)
            self.assertEqual(production["source_fingerprint"], expected)

            # Tamper case 1: mutate one snapshot byte (same length). Both the
            # independent recompute and a fresh production fingerprint of the
            # mutated snapshot must differ from the original seal, and must
            # agree with each other on the mutated bytes.
            tampered = PINNED_SNAPSHOT[:-1] + bytes([PINNED_SNAPSHOT[-1] ^ 0x01])
            self.assertNotEqual(tampered, PINNED_SNAPSHOT)
            self.assertEqual(len(tampered), len(PINNED_SNAPSHOT))
            self.assertNotEqual(_independent_fingerprint(tampered), expected)
            with s.ImmutableSnapshot(tampered) as tampered_snapshot:
                tampered_production = s.fingerprint(tampered_snapshot)
            self.assertNotEqual(tampered_production["source_fingerprint"], expected)
            self.assertEqual(tampered_production["source_fingerprint"],
                             _independent_fingerprint(tampered))

            # Tamper case 2: mutate the seal itself; flipped hex must not
            # equal the independently recomputed value.
            flipped = ("0" if expected[0] != "0" else "1") + expected[1:]
            self.assertNotEqual(flipped, expected)
            self.assertNotEqual(flipped, production["source_fingerprint"])


if __name__ == "__main__":
    unittest.main()
