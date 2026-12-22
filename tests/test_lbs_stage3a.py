"""Stage 3A synthetic authority/signature fixtures. No real keys or services."""
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import textwrap
import tempfile
import unittest
from unittest.mock import patch

from w1.lbs import canonical as c
from w1.lbs import sealing as s
from w1.lbs.registration import Registrar, ReservationStore, ConstructionOrderError

ROOT = "a" * 64
NS = "lbs:" + ROOT + ":registration:test"
PARTY = "lbs:" + ROOT + ":sealing:test"
MARKER = b"DISTINCTIVE_PRIVATE_SOURCE_3A_93f8\x00\xff\r\n"


def ref(kind, ns=NS):
    return c.SealRef(record_type=kind, issuer_namespace=ns,
                     digest=hashlib.sha256((kind + ns).encode()).hexdigest())


def blob(kind):
    return c.BlobRef(record_type=kind, issuer_namespace=NS, digest="b" * 64, size_bytes=8)


def context(ns):
    return c.SigningContext(issuer_namespace=ns, role_key_id="synthetic-fixture-no-key",
                           authority_ref=ref("AuthorityGrant", ns), policy_digest="c" * 64)


class FixtureSignatures:
    """NOT Ed25519. Deterministic test double for the external signature port."""
    def sign(self, ctx, message):
        return hashlib.sha512(ctx.issuer_namespace.encode() + message).digest()

    def verify(self, ctx, message, signature):
        if signature != self.sign(ctx, message):
            raise ValueError("fixture authentication failure")


class FixtureDependencies:
    """Synthetic prior-dependency authentication; no real authority appointed."""
    def __init__(self):
        self.records = {}
        self.parties = []

    def initial_head(self, namespace):
        return 1, ref("IDAllocation", namespace)

    def resolve(self, reference, expected_type):
        c.expect(reference, expected_type)
        value = self.records[reference]
        if type(value).__name__ != expected_type:
            raise ValueError("wrong prior dependency")
        return value

    def authenticate_component(self, context, authorization, authority, now):
        if context.issuer_namespace != PARTY or authorization.party_id != "fixture-sealing-party":
            raise ValueError("sealing party grant mismatch")

    def authenticate_parties(self, holder, party, authority, now):
        if holder != "fixture-source-holder" or party != "fixture-sealing-party":
            raise ValueError("unauthenticated party")
        self.parties.append((holder, party))


class Stage3ATests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / "reservations.sqlite")
        self.store = ReservationStore(self.path)
        self.addCleanup(self.store.close)
        self.sig = FixtureSignatures()
        self.deps = FixtureDependencies()
        self.ctx, self.party_ctx = context(NS), context(PARTY)
        self.reg = Registrar(self.store, self.ctx, self.sig, self.deps)
        self.auth = c.SealingComponentAuthorization(party_id="fixture-sealing-party",
            component_id=s.COMPONENT_ID, component_version=s.COMPONENT_VERSION, code_hash=s.code_hash(),
            config_hash=s.CONFIG_HASH, allowed_operations=c.OPERATIONS, effective_from=0, expires_at=1000,
            review_refs=(blob("FixtureReview"),))
        self.authority = ref("SealingComponentAuthorization")
        self.deps.records[self.authority] = self.auth
        self.component = s.SealingComponent(authorization=self.auth, authority_ref=self.authority,
            snapshot_evidence_ref=blob("FixtureSnapshotEvidence"), isolation_evidence_refs=(blob("FixtureIsolationEvidence"),))

    def issue(self, value):
        record = self.party_ctx.issue(value, self.sig)
        self.deps.records[record.ref] = value
        return record

    def scope(self, snapshot):
        artifact = self.component.declare(snapshot, "Fixture.sol", 3)
        region = c.Region(artifact_id="Fixture.sol", start=0, end=artifact.size_bytes)
        duty = self.issue(c.DutyTerms(duty_id="fixture-duty", instructions="owner-declared duty",
            completion_criteria=("fixture completion",), context_policy="fixture context required"))
        plans = tuple(c.StagePlan(stage_id=stage, duty_ref=duty.ref,
            obligations=(c.Obligation(obligation_ref=duty.ref, kind="source", region=region, producing_stage=None),)
                + (() if stage == "audit" else (c.Obligation(obligation_ref=duty.ref, kind="upstream",
                    region=None, producing_stage="audit"),))) for stage in ("audit", "validation"))
        terms = self.issue(c.PreworkTerms(terms_id="fixture-terms", service="fixture-only",
            variant="fixture-single-sol", limitations=c.A3_LIMITATION, requested_scope=(region,),
            requested_plans=plans, scope_election_text="fixture election", profile_election_text="fixture election"))
        return self.issue(c.Scope(inventory=(artifact,), original_scope=(region,), admitted_scope=(region,),
            exclusions=(), exclusion_reason_refs=(), plans=plans, declared_at=3, prework_ref=terms.ref))

    def start(self):
        rid, alloc = self.reg.allocate(now=1)
        nonce = self.reg.reserve_nonce(rid, now=2)
        snapshot = self.reg.acquire_snapshot(rid, source=MARKER, component=self.component, component_context=self.party_ctx, now=3)
        self.addCleanup(snapshot.close)
        scope = self.scope(snapshot)
        return rid, alloc, nonce, snapshot, scope

    def commit(self, rid, snapshot, scope):
        return self.reg.commitment(rid, snapshot=snapshot, artifact_id="Fixture.sol", scope=scope,
            scope_context=self.party_ctx, component=self.component, component_context=self.party_ctx, now=4)

    def run_seal(self, rid, scope):
        return self.reg.seal_run(rid, scope=scope, scope_context=self.party_ctx, component_context=self.party_ctx)

    def attest(self, rid, snapshot):
        return self.reg.attest(rid, snapshot=snapshot, component=self.component,
            component_context=self.party_ctx, acquired_at=3, now=5)

    def register(self, rid):
        return self.reg.register(rid, source_holder_id="fixture-source-holder", component_context=self.party_ctx, now=6)

    def test_order_and_out_of_order_rejection(self):
        rid, allocation = self.reg.allocate(now=1)
        with self.assertRaises(ConstructionOrderError):
            self.run_seal(rid, None)
        with self.assertRaises(ConstructionOrderError):
            self.commit(rid, None, None)
        with self.assertRaises(ConstructionOrderError):
            self.attest(rid, None)
        with self.assertRaises(ConstructionOrderError):
            self.register(rid)
        nonce = self.reg.reserve_nonce(rid, now=2)
        self.assertEqual(nonce.core["previous_head_ref"], c.primitive(allocation.ref))
        self.assertEqual(set(nonce.core["payload"]), {"identity", "registration_id_ref", "seal_nonce"})
        with self.assertRaises(ConstructionOrderError):
            self.reg.reserve_nonce(rid, now=3)
        with self.assertRaises(ConstructionOrderError):
            self.run_seal(rid, None)
        snapshot = self.reg.acquire_snapshot(rid, source=MARKER, component=self.component, component_context=self.party_ctx, now=3)
        self.addCleanup(snapshot.close)
        scope = self.scope(snapshot)
        self.commit(rid, snapshot, scope)
        with self.assertRaises(ConstructionOrderError):
            self.commit(rid, snapshot, scope)
        self.run_seal(rid, scope)
        with self.assertRaises(ConstructionOrderError):
            self.run_seal(rid, scope)
        with self.assertRaises(ConstructionOrderError):
            self.register(rid)
        self.attest(rid, snapshot)
        registration = self.register(rid)
        self.assertEqual(registration.encoded, self.reg.read_registration(rid).encoded)
        with self.assertRaises(ConstructionOrderError):
            self.register(rid)

    def test_namespacing_and_no_caller_run_id(self):
        with self.assertRaises(TypeError):
            self.reg.allocate(now=1, run_id="caller")
        a, first = self.reg.allocate(now=1)
        b, second = self.reg.allocate(now=1)
        self.assertEqual(a.value, "registrationid:1")
        self.assertEqual(b.value, "registrationid:2")
        self.assertEqual(first.core["payload"]["allocations"][0]["allocated_id"]["value"], "runid:1")
        other = Registrar(self.store, context(NS + "2"), self.sig, self.deps)
        foreign, _ = other.allocate(now=1)
        self.assertEqual(a.value, foreign.value)
        self.assertNotEqual(a, foreign)
        with self.assertRaises(ConstructionOrderError):
            other.reserve_nonce(a, now=2)
        with self.assertRaises(ValueError):
            Registrar(self.store, self.party_ctx, self.sig, self.deps)

    def test_nonce_freshness_and_store_uniqueness(self):
        a, _ = self.reg.allocate(now=1)
        b, _ = self.reg.allocate(now=1)
        n1 = self.reg.reserve_nonce(a, now=2).core["payload"]["seal_nonce"]
        n2 = self.reg.reserve_nonce(b, now=2).core["payload"]["seal_nonce"]
        self.assertNotEqual(n1, n2)
        self.assertEqual(len(n1), 64)
        rid, _ = self.reg.allocate(now=3)
        with patch("w1.lbs.registration.secrets.token_bytes", return_value=bytes.fromhex(n1)):
            with self.assertRaises(sqlite3.IntegrityError):
                self.reg.reserve_nonce(rid, now=4)
        # Local persistence across another connection; namespace+nonce stays reserved.
        other = ReservationStore(self.path)
        self.addCleanup(other.close)
        with self.assertRaises(sqlite3.IntegrityError):
            other.db.execute("INSERT INTO nonces VALUES(?,?,?)", (NS, n1, "registrationid:999"))

    def test_source_free_commitment_run_and_registration(self):
        rid, _, _, snapshot, scope = self.start()
        commitment = self.commit(rid, snapshot, scope)
        run = self.run_seal(rid, scope)
        attestation = self.attest(rid, snapshot)
        registration = self.register(rid)
        for record in (commitment, run, attestation, registration):
            self.assertNotIn(MARKER, record.encoded)
            self.assertNotIn(MARKER.hex().encode(), record.encoded)
            self.assertNotIn(b"source_bytes", record.encoded)
            _, payload = c.read_record(record.encoded, self.ctx if record is registration else self.party_ctx, self.sig)
            self.assertNotIn(MARKER, c.canonical_json(payload))
        self.assertNotIn("admission_ref", run.core["payload"])
        self.assertEqual(run.core["payload"]["registration_id_ref"], c.primitive(rid))
        self.assertEqual(commitment.core["payload"]["total_size_bytes"], len(MARKER))
        # Invalid UTF-8 is NOT decoded pre-Admission, fingerprint covers exact octets.
        self.assertEqual(commitment.core["payload"]["artifacts"][0]["source_fingerprint"], c.source_fingerprint(MARKER))
        self.assertEqual(run.core["payload"]["seal_nonce"], commitment.core["payload"]["seal_nonce"])

    def test_same_snapshot_recompute_no_rng_no_resigning(self):
        rid, _, _, snapshot, scope = self.start()
        commitment = self.commit(rid, snapshot, scope)
        run = self.run_seal(rid, scope)
        class VerifyOnly:
            verify = self.sig.verify
            def sign(self, *args):
                raise AssertionError("recompute must not sign")
        self.reg.signatures = VerifyOnly()
        with patch("w1.lbs.registration.secrets.token_bytes", side_effect=AssertionError("no randomness")):
            again = self.reg.recompute(rid, snapshot=snapshot, scope=scope, scope_context=self.party_ctx,
                component=self.component, component_context=self.party_ctx, now=7)
        self.assertEqual((commitment.encoded, run.encoded), tuple(r.encoded for r in again))
        with s.ImmutableSnapshot(MARKER) as replacement:
            with self.assertRaises(ValueError):
                self.reg.recompute(rid, snapshot=replacement, scope=scope, scope_context=self.party_ctx,
                    component=self.component, component_context=self.party_ctx, now=7)

    def test_attestation_pins_and_registration_fields(self):
        rid, allocation, nonce, snapshot, scope = self.start()
        commitment = self.commit(rid, snapshot, scope)
        run = self.run_seal(rid, scope)
        attestation = self.attest(rid, snapshot)
        reg = self.register(rid)
        a, r = attestation.core["payload"], reg.core["payload"]
        for name, value in (("component_id", s.COMPONENT_ID), ("component_version", s.COMPONENT_VERSION),
                            ("code_hash", s.code_hash()), ("config_hash", s.CONFIG_HASH)):
            self.assertEqual(a[name], value)
            self.assertEqual(r[name], value)
        self.assertEqual(a["operations"], list(c.OPERATIONS))
        self.assertEqual(a["snapshot_id"], snapshot.snapshot_id)
        self.assertEqual(a["run_ref"], c.primitive(run.ref))
        self.assertEqual(a["commitment_ref"], c.primitive(commitment.ref))
        self.assertEqual(r["attestation_ref"], c.primitive(attestation.ref))
        self.assertEqual(r["allocation_ref"], c.primitive(allocation.ref))
        self.assertEqual(r["nonce_reservation_ref"], c.primitive(nonce.ref))
        self.assertEqual(reg.core["event_id"], r["registration_id"])
        self.assertEqual(reg.core["occurred_at"], r["registered_at"])
        self.assertEqual(self.deps.parties, [("fixture-source-holder", "fixture-sealing-party")])
        self.assertEqual(reg.core["limitation"], c.A3_LIMITATION)

    def test_immutable_snapshot_kernel_enforcement(self):
        with self.assertRaises(ValueError):
            s.ImmutableSnapshot(bytearray(MARKER))
        with s.ImmutableSnapshot(MARKER) as snapshot:
            for operation in (lambda: os.write(snapshot._fd, b"X"),
                              lambda: os.ftruncate(snapshot._fd, 0),
                              lambda: os.pwrite(snapshot._fd, b"X", 0)):
                with self.assertRaises(OSError):
                    operation()
            self.assertEqual(s.fingerprint(snapshot)["source_fingerprint"], c.source_fingerprint(MARKER))
        with self.assertRaises(OSError):
            s.fingerprint(snapshot)

    def test_component_pin_expiry_and_missing_evidence_rejected(self):
        for changes in ({"authorization": replace(self.auth, code_hash="d" * 64)},
                        {"authorization": replace(self.auth, config_hash="d" * 64)},
                        {"authorization": replace(self.auth, component_version="other")},
                        {"isolation_evidence_refs": ()}):
            with self.assertRaises(ValueError):
                replace(self.component, **changes).acquire(MARKER, 3)
        with self.assertRaises(ValueError):
            self.component.acquire(MARKER, 1000)

    def test_failed_sealing_burns_candidate(self):
        rid, _, _, snapshot, scope = self.start()
        self.deps.records.pop(self.authority)
        with self.assertRaises(KeyError):
            self.commit(rid, snapshot, scope)
        self.deps.records[self.authority] = self.auth
        with self.assertRaises(ConstructionOrderError):
            self.commit(rid, snapshot, scope)
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM nonces").fetchone()[0], 1)

    def test_exact_digest_vectors_and_unicode_codec(self):
        raw = b"\xef\xbb\xbfhello\r\n\xff"
        expected = hashlib.sha256(b"LBS-CONSOLIDATED-DRAFT/v1/source-bytes\0" + len(raw).to_bytes(8, "big") + raw).hexdigest()
        self.assertEqual(c.source_fingerprint(raw), expected)
        self.assertNotEqual(c.source_fingerprint(raw), c.source_fingerprint(raw.replace(b"\r\n", b"\n")))
        self.assertEqual(c.canonical_json({"z": "é/\x00\b\t\n\f\r", "a": 12}),
                         b'{"a":12,"z":"\xc3\xa9/\\u0000\\b\\t\\n\\f\\r"}')
        for value in (b"raw", 1.1, -1, 2**63, "\ud800"):
            with self.assertRaises((ValueError, UnicodeError)):
                c.canonical_json(value)
        record = self.issue(c.Reason(reason_code="fixture", explanation="é"))
        core, sig = record.core, record.envelope["signature"]
        preimage = b"LBS-CONSOLIDATED-DRAFT/v1/seal/Reason\0" + c.canonical_json({"core": core, "signature": sig})
        self.assertEqual(record.ref.digest, hashlib.sha256(preimage).hexdigest())
        self.assertTrue(c.signature_input(core).startswith(b"LBS-CONSOLIDATED-DRAFT/v1/signature/Reason\0"))
        self.assertEqual(s.CONFIG_HASH, c.blob_digest("SealingConfiguration", s.CONFIGURATION))
        self.assertEqual(s.code_hash(), c.blob_digest("SealingCode", s.package_bytes()))

    def test_strict_readback_tamper_unknown_fields_and_versions(self):
        record = self.issue(c.Reason(reason_code="fixture", explanation="fixture reason"))
        for mutation in (lambda e: e.update(codec="legacy"),
                         lambda e: e["core"].update(schema_version="lbs-schema-v1"),
                         lambda e: e["core"]["payload"].update(source_bytes="leak"),
                         lambda e: e["core"]["payload"].update(explanation="tamper"),
                         lambda e: e["signature"].update(value="00" * 64)):
            env = record.envelope
            mutation(env)
            with self.assertRaises(ValueError):
                c.read_record(c.canonical_json(env), self.party_ctx, self.sig)
        with self.assertRaises(ValueError):
            c.read_record(record.encoded + b" ", self.party_ctx, self.sig)
        with self.assertRaises(ValueError):
            c.read_record(record.encoded.replace(b'"codec":', b'"codec":"duplicate","codec":', 1), self.party_ctx, self.sig)

    def test_scope_exclusions_and_fixed_roster_rejected(self):
        _, _, _, snapshot, record = self.start()
        scope = c.decode_value(c.Scope, record.core["payload"])
        with self.assertRaises(ValueError):
            replace(scope, exclusion_reason_refs=(ref("Reason"),))
        with self.assertRaises(ValueError):
            replace(scope, admitted_scope=())
        with self.assertRaises(ValueError):
            replace(scope, plans=(scope.plans[1], scope.plans[0]))

    def test_no_default_signature_or_dependency_authority(self):
        with self.assertRaises(AttributeError):
            self.party_ctx.issue(c.Reason(reason_code="fixture", explanation="fixture"), None)
        with self.assertRaises(ValueError):
            c.SigningContext(issuer_namespace=NS, role_key_id="fixture", authority_ref=ref("Admission"), policy_digest="c" * 64)
        with self.assertRaises(ValueError):
            c.SourceCommitment(identity=c.RunIdentity(registration_authority=NS,
                run_id=c.IDRef(record_type="RunID", issuer_namespace=NS, value="runid:1")),
                registration_id_ref=c.IDRef(record_type="RegistrationID", issuer_namespace=NS, value="registrationid:1"),
                snapshot_id="fixture", scope_ref=ref("Scope"), artifacts=(), total_size_bytes=0,
                encoding=c.ENCODING, fingerprint_algorithm="sha256", fingerprint_domain="wrong", seal_nonce="a" * 64)

    def test_loaded_function_replacement_rejected_at_construction_and_use(self):
        with patch.object(c, "source_fingerprint", lambda data: "0" * 64):
            with self.assertRaisesRegex(ValueError, "loaded package code mismatch"):
                replace(self.component)
            with self.assertRaisesRegex(ValueError, "loaded package code mismatch"):
                self.component.acquire(MARKER, 3)

    def test_loaded_method_code_mutation_rejected(self):
        original = s.ImmutableSnapshot.verify.__code__
        try:
            s.ImmutableSnapshot.verify.__code__ = (lambda self: None).__code__
            with self.assertRaisesRegex(ValueError, "loaded package code mismatch"):
                self.component.validate(3)
        finally:
            s.ImmutableSnapshot.verify.__code__ = original

    def test_disk_change_cannot_redefine_captured_hash(self):
        original_read = s._read_package_entry
        before = s.code_hash()
        def altered(dir_fd, name, limit=s._PACKAGE_FILE_LIMIT):
            data = original_read(dir_fd, name, limit)
            return data + b"\n# changed" if name == "canonical.py" else data
        with patch.object(s, "_read_package_entry", altered):
            self.assertEqual(s.code_hash(), before)
            with self.assertRaisesRegex(ValueError, "package disk bytes changed"):
                self.component.validate(3)

    def test_worker_executes_sealed_captured_script(self):
        popen = subprocess.Popen
        def launch(args, **kwargs):
            fd = int(args[3].rsplit("/", 1)[1])
            expected = dict(s._PACKAGE)["sealing_worker.py"]
            self.assertEqual(os.pread(fd, len(expected), 0), expected)
            with self.assertRaises(OSError):
                os.pwrite(fd, b"X", 0)
            return popen(args, **kwargs)
        with s.ImmutableSnapshot(MARKER) as snapshot, patch.object(s.subprocess, "Popen", launch):
            self.assertEqual(s.fingerprint(snapshot)["source_fingerprint"], c.source_fingerprint(MARKER))

    def test_worker_output_overflow_kills_without_unbounded_collection(self):
        script = "import os; chunk=b'x'*65536\nwhile True: os.write(1,chunk)"
        with subprocess.Popen([sys.executable, "-I", "-S", "-c", script],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
            reads = []
            real_read = os.read
            def read(fd, size):
                reads.append(size)
                return real_read(fd, size)
            with patch.object(s.os, "read", read):
                with self.assertRaisesRegex(ValueError, "overflow"):
                    s._bounded_output(process)
            self.assertLessEqual(sum(reads), 161)
            self.assertIsNotNone(process.poll())
            self.assertNotEqual(process.returncode, 0)

    def test_worker_output_boundary_timeout_and_failure(self):
        for size in (160, 161):
            with subprocess.Popen([sys.executable, "-c", "import os; os.write(1,b'x'*%d)" % size],
                                  stdout=subprocess.PIPE) as process:
                if size == 160:
                    self.assertEqual(s._bounded_output(process), b"x" * size)
                else:
                    with self.assertRaises(ValueError):
                        s._bounded_output(process)
        with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"],
                              stdout=subprocess.PIPE) as process:
            with self.assertRaises(subprocess.TimeoutExpired):
                s._bounded_output(process, timeout=0.05)
            self.assertIsNotNone(process.poll())
        with subprocess.Popen([sys.executable, "-c", "raise SystemExit(2)"],
                              stdout=subprocess.PIPE) as process:
            with self.assertRaises(subprocess.CalledProcessError):
                s._bounded_output(process)

    def _seccomp_probe(self, operation):
        # Separate harness, same production confine(), no production test switch.
        # Keep an extra inherited fd OPEN to prove policy denial, not just EBADF.
        worker = Path(s.__file__).with_name("sealing_worker.py")
        script = textwrap.dedent("""
            import errno, importlib.util, os, socket, sys
            spec = importlib.util.spec_from_file_location('worker', sys.argv[1])
            worker = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(worker)
            snapshot, unintended = int(sys.argv[2]), int(sys.argv[3])
            sock = socket.socket()
            probes = {
                'open': lambda: os.open('/etc/hostname', os.O_RDONLY),
                'connect': lambda: sock.connect(('127.0.0.1', 9)),
                'fork': os.fork,
                'pread': lambda: os.pread(unintended, 1, 0),
                'read': lambda: os.read(unintended, 1),
                'write': lambda: os.write(unintended, b'X'),
            }
            probe = probes[sys.argv[4]]
            worker.confine(snapshot, 1)
            try:
                probe()
            except OSError as exc:
                os.write(1, str(exc.errno).encode('ascii'))
                os._exit(0)
            os._exit(91)
        """)
        with s.ImmutableSnapshot(MARKER) as snapshot, tempfile.TemporaryFile() as extra:
            extra.write(b"secret")
            extra.flush()
            result = subprocess.run([sys.executable, "-I", "-S", "-c", script, str(worker),
                                     str(snapshot._fd), str(extra.fileno()), operation],
                                    pass_fds=(snapshot._fd, extra.fileno()), env={},
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"1")  # EPERM, not EBADF or ECONNREFUSED.

    def test_seccomp_denies_filesystem_open(self):
        self._seccomp_probe("open")

    def test_seccomp_denies_network_connection(self):
        self._seccomp_probe("connect")

    def test_seccomp_denies_process_creation(self):
        self._seccomp_probe("fork")

    def test_seccomp_denies_unintended_inherited_descriptors(self):
        for operation in ("pread", "read", "write"):
            with self.subTest(operation=operation):
                self._seccomp_probe(operation)

    def test_independent_record_correlation_with_interleaved_candidates(self):
        rid, allocation = self.reg.allocate(now=1)
        self.reg.allocate(now=1)  # predecessor need not be this allocation.
        nonce = self.reg.reserve_nonce(rid, now=2)
        snapshot = self.reg.acquire_snapshot(rid, source=MARKER, component=self.component,
                                           component_context=self.party_ctx, now=3)
        self.addCleanup(snapshot.close)
        scope = self.scope(snapshot)
        self.commit(rid, snapshot, scope)
        run = self.run_seal(rid, scope)
        self.attest(rid, snapshot)
        registration = self.register(rid)
        rr, rp = c.read_record(registration.encoded, self.ctx, self.sig)
        ar, ap = c.read_record(allocation.encoded, self.ctx, self.sig)
        nr, np = c.read_record(nonce.encoded, self.ctx, self.sig)
        _, runp = c.read_record(run.encoded, self.party_ctx, self.sig)
        self.assertEqual((rp.allocation_ref, rp.nonce_reservation_ref, rp.run_ref),
                         (ar.ref, nr.ref, run.ref))
        ids = {a.allocated_id.record_type: a.allocated_id for a in ap.allocations}
        self.assertEqual(ids["RunID"], runp.run_id)
        self.assertEqual(ids["RegistrationID"], rp.registration_id)
        self.assertEqual(ids["NonceReservationID"], c.decode_value(c.IDRef, nr.core["event_id"]))
        self.assertEqual(np.identity, rp.identity)
        self.assertEqual(np.registration_id_ref, runp.registration_id_ref)
        self.assertEqual(np.seal_nonce, runp.seal_nonce)
        head = rr
        while head.ref != ar.ref:
            previous = c.decode_value(c.SealRef, head.core["previous_head_ref"])
            encoded = self.store.db.execute("SELECT encoded FROM events WHERE digest=?",
                                            (previous.digest,)).fetchone()[0]
            prior, _ = c.read_record(encoded, self.ctx, self.sig)
            self.assertEqual(prior.ref, previous)
            self.assertEqual(prior.core["sequence"] + 1, head.core["sequence"])
            head = prior
        row = self.store.db.execute("SELECT allocation,nonce_event FROM candidates WHERE registration_id=?",
                                    (rid.value,)).fetchone()
        self.assertEqual(row, (allocation.encoded, nonce.encoded))
        self.assertNotIn("allocation_ref", nonce.core["payload"])


if __name__ == "__main__":
    unittest.main()
