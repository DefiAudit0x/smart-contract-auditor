"""Stage 3A registrar and local reservation store. No operational permits.

SQLite provides local transactions/durability, NOT independent anchoring or
anti-rollback. Signatures and dependency authentication are REQUIRED external
ports; no production adapter, keys, anchor, or service wiring is provided.
"""
from contextlib import contextmanager
import json
import secrets
import sqlite3

from . import canonical as c
from .sealing import SealingComponent


class ConstructionOrderError(ValueError):
    pass


class ReservationStore:
    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level=None, timeout=10)
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS counters(ns TEXT, type TEXT, n INTEGER,
                PRIMARY KEY(ns,type));
            CREATE TABLE IF NOT EXISTS heads(ns TEXT PRIMARY KEY, sequence INTEGER, ref BLOB);
            CREATE TABLE IF NOT EXISTS events(digest TEXT PRIMARY KEY, encoded BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS candidates(ns TEXT, registration_id TEXT,
                run_id TEXT NOT NULL, state TEXT NOT NULL, allocation BLOB NOT NULL,
                nonce_event BLOB, commitment BLOB, run BLOB, attestation BLOB, registration BLOB, pins BLOB, acquired BLOB,
                PRIMARY KEY(ns,registration_id), UNIQUE(ns,run_id));
            CREATE TABLE IF NOT EXISTS nonces(ns TEXT, nonce TEXT, registration_id TEXT,
                PRIMARY KEY(ns,nonce), UNIQUE(ns,registration_id));
        """)

    @contextmanager
    def transaction(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def close(self):
        self.db.close()


class Registrar:
    def __init__(self, store, context, signatures, dependencies):
        if context.issuer_namespace.split(":")[2] != "registration":
            raise ValueError("registrar requires registration namespace")
        self.store, self.context = store, context
        self.signatures, self.dependencies = signatures, dependencies

    @property
    def namespace(self):
        return self.context.issuer_namespace

    def _id(self, record_type):
        db = self.store.db
        row = db.execute("SELECT n FROM counters WHERE ns=? AND type=?", (self.namespace, record_type)).fetchone()
        n = (row[0] if row else 0) + 1
        db.execute("INSERT OR REPLACE INTO counters VALUES(?,?,?)", (self.namespace, record_type, n))
        return c.IDRef(record_type=record_type, issuer_namespace=self.namespace,
                       value=record_type.lower() + ":" + str(n))

    def _event(self, payload, event_id, now):
        db = self.store.db
        row = db.execute("SELECT sequence,ref FROM heads WHERE ns=?", (self.namespace,)).fetchone()
        # A prior head must be independently supplied/authenticated at bootstrap.
        if row is None:
            seq, previous = self.dependencies.initial_head(self.namespace)
        else:
            seq, previous = row[0], c.decode_value(c.SealRef, json.loads(row[1]))
        if type(previous) is not c.SealRef:
            raise ValueError("authenticated prior ledger head required; no genesis exception")
        record = self.context.issue(payload, self.signatures, event=dict(event_id=event_id,
            occurred_at=now, sequence=seq + 1, previous_head_ref=previous), _construction=c._CONSTRUCTION)
        db.execute("INSERT INTO events VALUES(?,?)", (record.ref.digest, record.encoded))
        db.execute("INSERT OR REPLACE INTO heads VALUES(?,?,?)",
                   (self.namespace, seq + 1, c.canonical_json(record.ref)))
        return record

    def _candidate(self, registration_id, state):
        if type(registration_id) is not c.IDRef:
            raise ConstructionOrderError("allocated RegistrationID required")
        c.expect(registration_id, "RegistrationID")
        if registration_id.issuer_namespace != self.namespace:
            raise ConstructionOrderError("foreign registration namespace")
        row = self.store.db.execute("SELECT * FROM candidates WHERE ns=? AND registration_id=?",
                                    (self.namespace, registration_id.value)).fetchone()
        if row is None or row[3] != state:
            raise ConstructionOrderError("expected construction state " + state)
        return row

    def _read(self, encoded, context=None):
        return c.read_record(encoded, context or self.context, self.signatures)

    def _identity(self, row):
        return c.RunIdentity(registration_authority=self.namespace,
            run_id=c.IDRef(record_type="RunID", issuer_namespace=self.namespace, value=row[2]))

    def allocate(self, *, now):
        """No run_id argument, including via **kwargs; only registrar counters."""
        with self.store.transaction():
            ids = {t: self._id(t) for t in ("RunID", "RegistrationID", "IDAllocationID", "NonceReservationID")}
            payload = c.IDAllocation(allocations=tuple(c.Allocation(allocated_id=v,
                purpose="Stage 3A " + k, subject_namespace=self.namespace) for k, v in ids.items()))
            allocation = self._event(payload, ids["IDAllocationID"], now)
            self.store.db.execute("INSERT INTO candidates(ns,registration_id,run_id,state,allocation) VALUES(?,?,?,?,?)",
                (self.namespace, ids["RegistrationID"].value, ids["RunID"].value, "allocated", allocation.encoded))
            return ids["RegistrationID"], allocation

    def reserve_nonce(self, registration_id, *, now):
        """Correlate signed allocation through the persisted candidate edge.

        Independent reader procedure (also at register): authenticate signatures,
        seals, namespaces and authority for IDAllocation, NonceReservation, Run
        and Registration. Walk previous_head_ref with contiguous sequence numbers
        from Registration through reservation to allocation and an authenticated
        prior head; intervening candidates are allowed. Check allocation entries
        for RunID, RegistrationID and NonceReservation event ID. Match reservation
        identity/registration ID/nonce to Run and commitment; match Registration's
        allocation_ref AND nonce_reservation_ref and its Run/commitment refs.
        Inspect persisted candidate allocation/nonce edge as local corroboration
        only, never an independent cryptographic anchor. Missing history or final
        Registration leaves correlation incomplete. No allocation_ref is added to
        the REV1 NonceReservation payload.
        """
        with self.store.transaction():
            row = self._candidate(registration_id, "allocated")
            allocation, ids = self._read(row[4])
            nonce = secrets.token_bytes(32).hex()
            # UNIQUE constraint, not probability or a retry loop, enforces reuse rejection.
            self.store.db.execute("INSERT INTO nonces VALUES(?,?,?)",
                                  (self.namespace, nonce, registration_id.value))
            payload = c.NonceReservation(identity=self._identity(row), registration_id_ref=registration_id,
                                         seal_nonce=nonce)
            eid = next(a.allocated_id for a in ids.allocations if a.allocated_id.record_type == "NonceReservationID")
            event = self._event(payload, eid, now)
            # Exact payload cannot grow an allocation_ref field. The persisted
            # candidate allocation edge references its prior IDAllocation; the
            # previous-head chain may also include other candidates' events.
            self.store.db.execute("UPDATE candidates SET state='nonce-reserved',nonce_event=? WHERE ns=? AND registration_id=?",
                                  (event.encoded, self.namespace, registration_id.value))
            return event

    def acquire_snapshot(self, registration_id, *, source, component, component_context, now):
        """Snapshot acquisition is ordered after the recorded nonce reservation."""
        with self.store.transaction():
            self._candidate(registration_id, "nonce-reserved")
            self.store.db.execute("UPDATE candidates SET state='acquiring' WHERE ns=? AND registration_id=?",
                                  (self.namespace, registration_id.value))
        component.validate(now)
        self.dependencies.authenticate_component(component_context, component.authorization, component.authority_ref, now)
        if self.dependencies.resolve(component.authority_ref, "SealingComponentAuthorization") != component.authorization:
            raise ValueError("component authorization mismatch")
        snapshot = component.acquire(source, now)
        try:
            with self.store.transaction():
                self._candidate(registration_id, "acquiring")
                self.store.db.execute("UPDATE candidates SET state='snapshot-acquired', acquired=? WHERE ns=? AND registration_id=?",
                    (c.canonical_json(dict(snapshot_id=snapshot.snapshot_id, acquired_at=now)), self.namespace, registration_id.value))
            return snapshot
        except BaseException:
            snapshot.close()
            raise

    def _scope(self, scope, scope_context, artifact):
        record, payload = self._read(scope.encoded, scope_context)
        if type(payload) is not c.Scope or payload.inventory != (artifact,):
            raise ValueError("Scope must declare exact snapshot artifact")
        prework = self.dependencies.resolve(payload.prework_ref, "PreworkTerms")
        if type(prework) is not c.PreworkTerms or (prework.requested_scope, prework.requested_plans) != (payload.original_scope, payload.plans):
            raise ValueError("PreworkTerms mismatch")
        for ref in payload.exclusion_reason_refs:
            if type(self.dependencies.resolve(ref, "Reason")) is not c.Reason:
                raise ValueError("prior Reason missing")
        for plan in payload.plans:
            for ref in (plan.duty_ref,) + tuple(o.obligation_ref for o in plan.obligations):
                if type(self.dependencies.resolve(ref, "DutyTerms")) is not c.DutyTerms:
                    raise ValueError("prior DutyTerms missing")
        return record, payload

    def commitment(self, registration_id, *, snapshot, artifact_id, scope, scope_context,
                   component, component_context, now):
        # Burn the candidate before fallible local work. Crash/error cannot change
        # candidate bytes under already allocated IDs/nonce.
        with self.store.transaction():
            row = self._candidate(registration_id, "snapshot-acquired")
            self.store.db.execute("UPDATE candidates SET state='sealing' WHERE ns=? AND registration_id=?",
                                  (self.namespace, registration_id.value))
        try:
            if type(component) is not SealingComponent:
                raise ValueError("pinned component required")
            component.validate(now)
            self.dependencies.authenticate_component(component_context, component.authorization, component.authority_ref, now)
            authority = self.dependencies.resolve(component.authority_ref, "SealingComponentAuthorization")
            if authority != component.authorization:
                raise ValueError("component authorization readback mismatch")
            if component_context.issuer_namespace == self.namespace:
                raise ValueError("separately authenticated sealing party required")
            acquired = json.loads(row[11])
            if snapshot.snapshot_id != acquired["snapshot_id"] or now < acquired["acquired_at"]:
                raise ValueError("snapshot identity/time differs from ordered acquisition")
            artifact = component.declare(snapshot, artifact_id, now)
            scope, _ = self._scope(scope, scope_context, artifact)
            _, nonce = self._read(row[5])
            payload = c.SourceCommitment(identity=self._identity(row), registration_id_ref=registration_id,
                snapshot_id=snapshot.snapshot_id, scope_ref=scope.ref, artifacts=(artifact,),
                total_size_bytes=artifact.size_bytes, encoding=c.ENCODING, fingerprint_algorithm="sha256",
                fingerprint_domain="LBS-CONSOLIDATED-DRAFT/v1/source-bytes\0", seal_nonce=nonce.seal_nonce)
            record = component_context.issue(payload, self.signatures, _construction=c._CONSTRUCTION)
            with self.store.transaction():
                self._candidate(registration_id, "sealing")
                self.store.db.execute("UPDATE candidates SET state='committed',commitment=?,pins=? WHERE ns=? AND registration_id=?",
                                      (record.encoded, c.canonical_json(dict(authorization=component.authorization, authority_ref=component.authority_ref, context=component_context)), self.namespace, registration_id.value))
            return record
        except BaseException:
            # 'sealing' is terminal/uncertain and cannot be retried.
            raise

    def seal_run(self, registration_id, *, scope, scope_context, component_context):
        with self.store.transaction():
            row = self._candidate(registration_id, "committed")
            commitment, cp = self._read(row[6], component_context)
            scope, sp = self._read(scope.encoded, scope_context)
            if type(sp) is not c.Scope or scope.ref != cp.scope_ref:
                raise ValueError("Run scope mismatch")
            payload = c.Run(run_id=cp.identity.run_id, registration_authority=self.namespace,
                registration_id_ref=registration_id, source_commitment=commitment.ref, scope_ref=scope.ref,
                stage_roster=tuple(p.stage_id for p in sp.plans), seal_nonce=cp.seal_nonce)
            record = component_context.issue(payload, self.signatures, _construction=c._CONSTRUCTION)
            self.store.db.execute("UPDATE candidates SET state='run-sealed',run=? WHERE ns=? AND registration_id=?",
                                  (record.encoded, self.namespace, registration_id.value))
            return record

    def attest(self, registration_id, *, snapshot, component, component_context, acquired_at, now):
        with self.store.transaction():
            row = self._candidate(registration_id, "run-sealed")
            component.validate(now)
            if acquired_at != json.loads(row[11])["acquired_at"]:
                raise ValueError("attestation acquisition time mismatch")
            self.dependencies.authenticate_component(component_context, component.authorization, component.authority_ref, now)
            if row[10] != c.canonical_json(dict(authorization=component.authorization, authority_ref=component.authority_ref, context=component_context)):
                raise ValueError("component/authority changed after commitment")
            if self.dependencies.resolve(component.authority_ref, "SealingComponentAuthorization") != component.authorization:
                raise ValueError("component authority mismatch")
            commitment, cp = self._read(row[6], component_context)
            run, _ = self._read(row[7], component_context)
            artifact = component.declare(snapshot, cp.artifacts[0].artifact_id, now)
            if snapshot.snapshot_id != cp.snapshot_id or (artifact,) != cp.artifacts:
                raise ValueError("attestation snapshot mismatch")
            a = component.authorization
            # Snapshot/isolation refs below are TYPED REFERENCES ONLY. This
            # stage does not resolve or authenticate their evidence contents;
            # later-stage schemas and provenance/runtime verification are OPEN.
            payload = c.IdentityAttestation(identity=cp.identity, registration_id_ref=registration_id,
                run_ref=run.ref, commitment_ref=commitment.ref, snapshot_id=cp.snapshot_id, scope_ref=cp.scope_ref,
                party_id=a.party_id, component_id=a.component_id, component_version=a.component_version,
                code_hash=a.code_hash, config_hash=a.config_hash, component_authority_ref=component.authority_ref,
                operations=c.OPERATIONS, acquired_at=acquired_at, sealed_at=now,
                local_snapshot_evidence_ref=component.snapshot_evidence_ref,
                isolation_evidence_refs=component.isolation_evidence_refs)
            record = component_context.issue(payload, self.signatures, _construction=c._CONSTRUCTION)
            self.store.db.execute("UPDATE candidates SET state='attested',attestation=? WHERE ns=? AND registration_id=?",
                                  (record.encoded, self.namespace, registration_id.value))
            return record

    def register(self, registration_id, *, source_holder_id, component_context, now):
        """Bind both signed candidate events; see reserve_nonce reader procedure.

        _read authenticates the stored records; the candidate edge selects them
        locally. Independent readers must verify chain/IDs/nonce/Run and both
        references, not trust the SQLite association as an independent anchor.
        """
        with self.store.transaction():
            row = self._candidate(registration_id, "attested")
            allocation, _ = self._read(row[4])
            nonce, _ = self._read(row[5])
            attestation, a = self._read(row[8], component_context)
            if now < a.sealed_at:
                raise ValueError("Registration precedes attestation")
            # This port authenticates source holder and sealing party separately.
            self.dependencies.authenticate_parties(source_holder_id, a.party_id, a.component_authority_ref, now)
            payload = c.Registration(registration_id=registration_id, identity=a.identity,
                allocation_ref=allocation.ref, nonce_reservation_ref=nonce.ref, run_ref=a.run_ref,
                commitment_ref=a.commitment_ref, scope_ref=a.scope_ref, source_holder_id=source_holder_id,
                sealing_party_id=a.party_id, component_id=a.component_id, component_version=a.component_version,
                code_hash=a.code_hash, config_hash=a.config_hash, component_authority_ref=a.component_authority_ref,
                attestation_ref=attestation.ref, registered_at=now)
            record = self._event(payload, registration_id, now)
            self.store.db.execute("UPDATE candidates SET state='registered',registration=? WHERE ns=? AND registration_id=?",
                                  (record.encoded, self.namespace, registration_id.value))
            return record

    def read_registration(self, registration_id):
        row = self._candidate(registration_id, "registered")
        return self._read(row[9])[0]

    def recompute(self, registration_id, *, snapshot, scope, scope_context, component, component_context, now):
        """Verify existing preimages, no randomness, allocation, new Run or signatures."""
        row = self.store.db.execute("SELECT * FROM candidates WHERE ns=? AND registration_id=?",
                                    (self.namespace, registration_id.value)).fetchone()
        if row is None or row[3] not in ("run-sealed", "attested", "registered"):
            raise ConstructionOrderError("recompute requires sealed Run")
        component.validate(now)
        self.dependencies.authenticate_component(component_context, component.authorization, component.authority_ref, now)
        if row[10] != c.canonical_json(dict(authorization=component.authorization, authority_ref=component.authority_ref, context=component_context)):
            raise ValueError("recompute component/authority mismatch")
        if self.dependencies.resolve(component.authority_ref, "SealingComponentAuthorization") != component.authorization:
            raise ValueError("component authorization mismatch")
        commitment, cp = self._read(row[6], component_context)
        run, rp = self._read(row[7], component_context)
        artifact = component.declare(snapshot, cp.artifacts[0].artifact_id, now)
        scope, sp = self._scope(scope, scope_context, artifact)
        _, nonce = self._read(row[5])
        rebuilt = c.SourceCommitment(identity=self._identity(row), registration_id_ref=registration_id,
            snapshot_id=snapshot.snapshot_id, scope_ref=scope.ref, artifacts=(artifact,), total_size_bytes=artifact.size_bytes,
            encoding=c.ENCODING, fingerprint_algorithm="sha256", fingerprint_domain=cp.fingerprint_domain,
            seal_nonce=nonce.seal_nonce)
        rebuilt_run = c.Run(run_id=rebuilt.identity.run_id, registration_authority=self.namespace,
            registration_id_ref=registration_id, source_commitment=commitment.ref, scope_ref=scope.ref,
            stage_roster=tuple(p.stage_id for p in sp.plans), seal_nonce=nonce.seal_nonce)
        if c.canonical_json(rebuilt) != c.canonical_json(cp) or c.canonical_json(rebuilt_run) != c.canonical_json(rp):
            raise ValueError("same-snapshot commitment/Run recomputation mismatch")
        # Verify ORIGINAL signatures/seals again; never re-sign under new bytes.
        return commitment, run
