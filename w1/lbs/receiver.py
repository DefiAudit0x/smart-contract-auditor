"""REV1 §4.2 local protected receiver; no service/worker/authority adapter.

SQLite is local durability ONLY. Required anchor/live-state ports have no
production implementation. Quarantine is an unlinked private temporary file;
only verified bytes can enter the durable pin table. No worker token is minted.
"""
from dataclasses import dataclass
from contextlib import contextmanager
import hashlib
import os
import tempfile

from . import canonical as c
from .admission import issue, read_record, require, _refs
from .registration import ReservationStore, Registrar
from .sealing import ImmutableSnapshot


@dataclass(frozen=True, kw_only=True)
class SourceReceipt(c.Value):
    run_ref: c.SealRef
    admission_ref: c.SealRef
    commitment_ref: c.SealRef
    scope_ref: c.SealRef
    pinned_object_id: c.IDRef
    artifact_id: str
    verified_size_bytes: int
    verified_fingerprint: str
    verified_encoding: str
    received_at: int
    verified_at: int
    observation_ref: c.SealRef
    outcome: str
    reason_ref: c.SealRef | None

    def __post_init__(self):
        super().__post_init__()
        _refs(self, run_ref="Run", admission_ref="AdmissionEvent", commitment_ref="SourceCommitment",
              scope_ref="Scope", pinned_object_id="PinnedObjectID", observation_ref="BindingObservation")
        c.hex32(self.verified_fingerprint)
        if self.verified_encoding != c.ENCODING or self.received_at > self.verified_at:
            raise ValueError("receipt encoding/time")
        if self.outcome not in ("verified", "rejected") or (self.outcome == "rejected") != (self.reason_ref is not None):
            raise ValueError("receipt outcome/cause")
        if self.reason_ref is not None:
            c.expect(self.reason_ref, "Reason")


class ReceiverStore(ReservationStore):
    """Local only; independent anchor is a REQUIRED injected port (Stage 3D).

    anchors.confirm(record): verify independently durable inclusion/readback.
    anchors.persist(record): persist and confirm independent event anchor.
    Both must return literal True. Failure never exposes a pin.
    """
    def __init__(self, path, anchors):
        super().__init__(path)
        self.anchors = anchors
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS receiver_claims(
                run_key BLOB PRIMARY KEY, admission_key BLOB UNIQUE NOT NULL,
                pin_key BLOB UNIQUE NOT NULL, receipt_id BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS receiver_receipts(
                pin_key BLOB PRIMARY KEY, encoded BLOB NOT NULL, outcome TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS receiver_objects(
                pin_key BLOB PRIMARY KEY, source BLOB NOT NULL, snapshot_id TEXT NOT NULL,
                commitment_key BLOB NOT NULL, fingerprint TEXT NOT NULL);
        """)

    def confirm(self, record):
        require(self.anchors.confirm(record), "independent anchor")

    def persist_anchor(self, record):
        require(self.anchors.persist(record), "durable independent anchor")
        self.confirm(record)


class _ReceiverAllocator(Registrar):
    """Reuse 3A serialized counters + IDAllocation; no Registration construction."""
    def __init__(self, store, context, signatures, dependencies):
        self.store, self.context, self.signatures, self.dependencies = store, context, signatures, dependencies

    def allocate_receipt(self, now):
        # Caller holds the serialized receiver transaction and scoped live grant.
        ids = {t: self._id(t) for t in ("PinnedObjectID", "SourceReceiptID", "IDAllocationID")}
        payload = c.IDAllocation(allocations=tuple(c.Allocation(allocated_id=v,
            purpose="Stage 3B protected receiver " + k, subject_namespace=self.namespace) for k, v in ids.items()))
        allocation = self._event(payload, ids["IDAllocationID"], now)
        return ids["PinnedObjectID"], ids["SourceReceiptID"], allocation

    def receipt_event(self, payload, event_id, now):
        row = self.store.db.execute("SELECT sequence,ref FROM heads WHERE ns=?", (self.namespace,)).fetchone()
        import json
        previous = c.decode_value(c.SealRef, json.loads(row[1]))
        record = issue(payload, self.context, self.signatures, event=dict(event_id=event_id,
            occurred_at=now, sequence=row[0] + 1, previous_head_ref=previous))
        self.store.db.execute("INSERT INTO events VALUES(?,?)", (record.ref.digest, record.encoded))
        self.store.db.execute("UPDATE heads SET sequence=?,ref=? WHERE ns=?",
                             (row[0] + 1, c.canonical_json(record.ref), self.namespace))
        return record


class Rejected(ValueError):
    """A post-intake rejection with its durable, unusable-ID receipt."""
    def __init__(self, cause, receipt):
        super().__init__(cause)
        self.receipt = receipt


class ProtectedReceiver:
    """Only entry point is receive; source is a binary read(n) capability.

    Required live port (no default):
      serialized(event): context manager shared with cancellation/withdrawal;
      validate(event, admission, observation_ref, receiver_context, now): checks
        current authority, consent for both stages, revocation/cancel/drift,
        fence/head, reservation and upload observation; returns literal True;
      envelope(admission, now): evidenced maximum source byte count (U);
      reason(cause, event, now): authenticated prior S[Reason];
      initial_head(namespace): authenticated prior sequence/head for allocator.
    The serialization context spans final validation, durable object/receipt and
    anchor confirmation. Ports must implement that contract; no production port
    or independent-anchor implementation is supplied in Stage 3B.
    """
    def __init__(self, store, verifier, context, signatures, live, clock):
        self.store, self.verifier, self.context = store, verifier, context
        self.signatures, self.live, self.clock = signatures, live, clock
        self.allocator = _ReceiverAllocator(store, context, signatures, live)
        self.processing = None

    def bind_processing(self, consents):
        if self.processing is not None and (self.processing.log.lock is not consents.log.lock
                or self.processing.run.ref != consents.run.ref):
            raise ValueError('receiver already bound to processing barrier')
        self.processing = consents

    def _running(self):
        if self.processing is not None:
            self.processing.require_running()

    @contextmanager
    def _serialized(self, event):
        if self.processing is None:
            with self.live.serialized(event):
                yield
        else:
            with self.processing.log.serialized(), self.live.serialized(event):
                self._running()
                yield

    def _validate(self, event, admission, observation, now):
        if self.processing is not None and admission.run.ref != self.processing.run.ref:
            raise ValueError('receiver processing Run mismatch')
        self.store.confirm(event)
        require(self.live.validate(event, admission, observation, self.context, now),
                "live consent/state/receiver authority/fence/observation")
        self._running()

    def receive(self, event, *, source, artifact_id, observation_ref):
        # STEP 1: source.read is never touched before ALL checks and durable claim.
        if type(artifact_id) is not str or not artifact_id:
            raise ValueError("nonempty artifact identity required before intake")
        artifact_id.encode("utf-8", "strict")
        now = self.clock()
        c.uint(now)
        if type(event) is not c.SignedRecord:
            raise ValueError("committed AdmissionEvent required")
        if type(observation_ref) is not c.SealRef:
            raise ValueError("typed upload observation required")
        c.expect(observation_ref, "BindingObservation")
        with self._serialized(event):
            a, e, cp, scope = self.verifier.verify(event, now=now)
            self._validate(event, a, observation_ref, now)
            limit = self.live.envelope(a, now)
            c.uint(limit)
            declared = scope.inventory[0]
            if declared.size_bytes > limit:
                raise ValueError("source exceeds evidenced envelope before intake")
            self._running()
            with self.store.transaction():
                run_key, admission_key = c.canonical_json(e.identity), c.canonical_json(event.ref)
                if self.store.db.execute("SELECT 1 FROM receiver_claims WHERE run_key=? OR admission_key=?",
                                         (run_key, admission_key)).fetchone():
                    raise ValueError("second intake refused")
                pin_id, receipt_id, allocation = self.allocator.allocate_receipt(now)
                pin_key = c.canonical_json(pin_id)
                self.store.db.execute("INSERT INTO receiver_claims VALUES(?,?,?,?)",
                                     (run_key, admission_key, pin_key, c.canonical_json(receipt_id)))
            self.store.persist_anchor(allocation)
            self._running()
        # The intake claim is durable and never silently retried, including on crash.
        count = 0
        digest = hashlib.sha256(c.PREFIX + b"source-bytes\0" + declared.size_bytes.to_bytes(8, "big"))
        cause = None
        observed_fingerprint = c.source_fingerprint(b"")
        snapshot = None
        # STEP 2: unlinked quarantine is not in any stage/pin table.
        try:
            with tempfile.TemporaryFile(mode="w+b") as quarantine:
                if artifact_id != declared.artifact_id:
                    cause = "wrong-artifact"
                else:
                    while True:
                        try:
                            with self._serialized(event):
                                self._running()
                            chunk = source.read(min(65536, declared.size_bytes - count + 1))
                        except Exception:
                            cause = "stream-or-quarantine-failure"
                            break
                        if type(chunk) is not bytes:
                            cause = "non-octet-stream"
                            break
                        if not chunk:
                            break
                        if count + len(chunk) > declared.size_bytes or count + len(chunk) > limit:
                            cause = "overflow"
                            break
                        quarantine.write(chunk)
                        digest.update(chunk)
                        count += len(chunk)
                    if cause is None and count != declared.size_bytes:
                        cause = "truncation"
                    if cause is None and digest.hexdigest() != declared.source_fingerprint:
                        cause = "fingerprint-mismatch"
                quarantine.seek(0)
                observed = hashlib.sha256(c.PREFIX + b"source-bytes\0" + count.to_bytes(8, "big"))
                while True:
                    block = quarantine.read(65536)
                    if not block:
                        break
                    observed.update(block)
                observed_fingerprint = observed.hexdigest()
                # STEP 3: byte equality is checked before strict lossless decoding.
                if cause is None:
                    quarantine.seek(0)
                    data = quarantine.read(declared.size_bytes + 1)
                    try:
                        text = data.decode("utf-8", "strict")
                        if data.startswith(b"\xef\xbb\xbf"):
                            cause = "bom"
                        elif text.encode("utf-8", "strict") != data:
                            cause = "encoding-roundtrip"
                    except UnicodeError:
                        cause = "malformed-utf8"
                    if cause is None:
                        snapshot = ImmutableSnapshot(data)
                    del data
                # TemporaryFile is closed/discarded before any receipt or return.
        except Exception:
            cause = "stream-or-quarantine-failure"
        # STEP 4: pin and receipt share one local transaction after live revalidation.
        try:
            verified_at = self.clock()
            with self._serialized(event):
                try:
                    self.verifier.verify(event, now=verified_at)
                    self._validate(event, a, observation_ref, verified_at)
                except Exception:
                    cause = "live-revalidation-failed"
                reason_ref = None
                if cause is not None:
                    reason_ref = self.live.reason(cause, event, verified_at)
                    self.verifier.read(self.verifier.resolve(reason_ref, verified_at), "Reason", verified_at)
                payload = SourceReceipt(run_ref=a.run.ref, admission_ref=event.ref,
                    commitment_ref=c.decode_value(c.Run, a.run.core["payload"]).source_commitment,
                    scope_ref=a.scope.ref, pinned_object_id=pin_id, artifact_id=artifact_id,
                    verified_size_bytes=count,
                    # Rejected receipts record the domain fingerprint of quarantined bytes;
                    # no assertion that verified_encoding was achieved follows from rejection.
                    verified_fingerprint=observed_fingerprint,
                    verified_encoding=c.ENCODING, received_at=now, verified_at=verified_at,
                    observation_ref=observation_ref, outcome="rejected" if cause else "verified", reason_ref=reason_ref)
                self._running()
                with self.store.transaction():
                    if cause is None:
                        snapshot.verify()
                        data = os.pread(snapshot._fd, count, 0)
                        if len(data) != count or c.source_fingerprint(data) != declared.source_fingerprint:
                            raise ValueError("immutable pin identity mismatch")
                        self.store.db.execute("INSERT INTO receiver_objects VALUES(?,?,?,?,?)",
                            (pin_key, data, snapshot.snapshot_id, c.canonical_json(payload.commitment_ref), declared.source_fingerprint))
                    receipt = self.allocator.receipt_event(payload, receipt_id, verified_at)
                    self.store.db.execute("INSERT INTO receiver_receipts VALUES(?,?,?)",
                        (pin_key, receipt.encoded, payload.outcome))
                # Local receipt/object are committed BEFORE independent anchor request.
                # Any failure leaves them inaccessible and the intake claim burned.
                self.store.persist_anchor(receipt)
                self._running()
                if cause:
                    raise Rejected(cause, receipt)
                return receipt
        finally:
            if snapshot is not None:
                snapshot.close()

    def pinned(self, receipt):
        if self.processing is not None:
            with self.processing.log.serialized():
                self._running()
                result = self._pinned(receipt)
                try:
                    self._running()
                except BaseException:
                    result.close()
                    raise
                return result
        return self._pinned(receipt)

    def _pinned(self, receipt):
        """Return only a fresh kernel-sealed pin, never a user path or worker token.

        This is object access, not stage dispatch authorization (Stage 3D).
        """
        payload = read_record(receipt, self.context, self.signatures)[1]
        if type(payload) is not SourceReceipt or payload.outcome != "verified":
            raise ValueError("unusable pinned ID")
        self.store.confirm(receipt)
        pin_key = c.canonical_json(payload.pinned_object_id)
        row = self.store.db.execute("SELECT encoded,outcome FROM receiver_receipts WHERE pin_key=?", (pin_key,)).fetchone()
        obj = self.store.db.execute("SELECT source,commitment_key,fingerprint FROM receiver_objects WHERE pin_key=?", (pin_key,)).fetchone()
        if row != (receipt.encoded, "verified") or obj is None:
            raise ValueError("receipt/object not durable and consistent")
        if (obj[1] != c.canonical_json(payload.commitment_ref) or obj[2] != payload.verified_fingerprint
                or len(obj[0]) != payload.verified_size_bytes or c.source_fingerprint(obj[0]) != obj[2]):
            raise ValueError("durable object identity mismatch")
        return ImmutableSnapshot(obj[0])
