"""REV1 G4 provenance with REQUIRED external capture method/freshness policy.

This does not close G4. Capture methods and actual machine evidence codecs are
OPEN and provided through an explicitly configured trusted method port. It must
validate prior evidence and independently derive both identities from captured
bytes; host/request values cannot replace bytes selected by the signed observation.
No observer/deployment successor schema, dispatch allocator or service is added.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import sqlite3
import threading
from . import canonical as c
from . import admission as a
from . import rolekeys as rk


@dataclass(frozen=True, kw_only=True)
class PreparationIdentity(c.Value):
    component_id: str
    version: str
    code_ref: c.BlobRef
    dependency_inventory_ref: c.BlobRef
    configuration_ref: c.SealRef
    serialization_policy_ref: c.BlobRef
    source_report_accounting_ref: c.BlobRef
    limits_policy_ref: c.BlobRef

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.configuration_ref,'ConfigurationIdentity')


@dataclass(frozen=True, kw_only=True)
class EndpointIdentity(c.Value):
    endpoint_id: str
    configured_url: str
    requested_destination: str
    listener_identity_ref: c.SealRef
    process_identity_ref: c.SealRef
    network_namespace_ref: c.SealRef
    isolation_rules_ref: c.SealRef

    def __post_init__(self):
        super().__post_init__()
        for name,kind in (('listener_identity_ref','ListenerEvidence'),('process_identity_ref','ProcessEvidence'),
            ('network_namespace_ref','NetworkNamespaceEvidence'),('isolation_rules_ref','RouteIsolationEvidence')):
            c.expect(getattr(self,name),kind)


@dataclass(frozen=True, kw_only=True)
class BindingObservation(c.Value):
    run_ref: c.SealRef
    commitment_ref: c.SealRef
    qualification_id: c.IDRef
    deployment_ref: c.SealRef
    observer_ref: c.SealRef
    stage_id: str | None
    attempt_id: c.IDRef | None
    boundary: str
    preparation_identity_ref: c.SealRef
    endpoint_identity_ref: c.SealRef
    configuration_ref: c.SealRef
    operating_envelope_ref: c.SealRef
    capture_method_ref: c.SealRef
    capture_evidence_refs: tuple[c.BlobRef, ...]
    observed_at: int
    expires_at: int
    checked_head: c.SealRef | None

    def __post_init__(self):
        super().__post_init__()
        for name,kind in (('run_ref','Run'),('commitment_ref','SourceCommitment'),('qualification_id','QualificationID'),
            ('deployment_ref','Deployment'),('observer_ref','ObserverAuthority'),('preparation_identity_ref','PreparationIdentity'),
            ('endpoint_identity_ref','EndpointIdentity'),('configuration_ref','ConfigurationIdentity'),
            ('operating_envelope_ref','OperatingEnvelope'),('capture_method_ref','CaptureMethod')):
            c.expect(getattr(self,name),kind)
        if self.checked_head is not None: c.expect(self.checked_head,'LedgerEvent')
        early=self.boundary in ('qualification','admission','upload')
        late=self.boundary in ('dispatch','preparation','invocation','acceptance','release')
        if not early and not late: raise ValueError('unknown observation boundary')
        if early and (self.stage_id is not None or self.attempt_id is not None): raise ValueError('early boundary has no stage/attempt')
        if late:
            if self.stage_id is None or self.attempt_id is None: raise ValueError('per-attempt observation required')
            c.expect(self.attempt_id,'AttemptID')
        if self.observed_at>=self.expires_at or not self.capture_evidence_refs or len(set(self.capture_evidence_refs))!=len(self.capture_evidence_refs):
            raise ValueError('observation interval/evidence')


TYPES=(PreparationIdentity,EndpointIdentity,BindingObservation)


def issue(payload,context,signatures,*,event=None):
    if type(payload) not in TYPES: raise ValueError('closed provenance registry')
    core=rk._core(payload,context,event,type(payload) is BindingObservation)
    if type(payload) is BindingObservation and core['occurred_at']!=payload.observed_at:
        raise ValueError('observed_at must equal occurred_at')
    raw=signatures.sign(context,c.signature_input(core))
    signatures.verify(context,c.signature_input(core),raw)
    return rk._envelope(core,raw)


def read_record(record,context,signatures):
    if record.core['record_type'] not in {t.__name__ for t in TYPES}:
        return a.read_record(record,context,signatures)
    payload,raw=rk._decode(record,context,TYPES,(BindingObservation,))
    if type(payload) is BindingObservation and record.core['occurred_at']!=payload.observed_at:
        raise ValueError('observed_at must equal occurred_at')
    signatures.verify(context,c.signature_input(record.core),raw)
    return record,payload


class ProvenanceStore:
    """SQLite exact immutable originals; anchoring remains a required external port.

    evidence.authenticate(record,now) authenticates exact grant/role scope;
    evidence.external(record,now) checks original OPEN envelope fields/signature.
    It must return literal True; no arbitrary OPEN payload codec is registered.
    """
    def __init__(self,path,anchors,signatures,evidence):
        self.db=sqlite3.connect(path,isolation_level=None)
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.executescript('''CREATE TABLE IF NOT EXISTS provenance_records(ref BLOB PRIMARY KEY,encoded BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS provenance_blobs(ref BLOB PRIMARY KEY,data BLOB NOT NULL);''')
        self.anchors,self.signatures,self.evidence=anchors,signatures,evidence

    def close(self): self.db.close()

    def put(self,record,*,now):
        self._verify(record,now)
        key=c.canonical_json(record.ref)
        row=self.db.execute('SELECT encoded FROM provenance_records WHERE ref=?',(key,)).fetchone()
        if row is not None and row[0]!=record.encoded: raise ValueError('conflicting provenance bytes')
        self.db.execute('INSERT OR IGNORE INTO provenance_records VALUES(?,?)',(key,record.encoded))
        rk.require(self.anchors.persist(record),'provenance persistence')
        rk.require(self.anchors.confirm(record),'provenance anchor')
        return record.ref

    def _verify(self,record,now):
        ctx=self.evidence.authenticate(record,now)
        known={t.__name__ for t in TYPES+a.TYPES+c.SIGNED_TYPES}
        if record.ref.record_type not in known:
            rk.require(self.evidence.external(record,now),'exact external evidence envelope')
            return None
        return read_record(record,ctx,self.signatures)[1]

    def get(self,ref,*,now):
        if type(ref) is not c.SealRef: raise ValueError('typed provenance seal required')
        row=self.db.execute('SELECT encoded FROM provenance_records WHERE ref=?',(c.canonical_json(ref),)).fetchone()
        if row is None: raise ValueError('missing durable provenance')
        record=c.SignedRecord(row[0])
        if record.ref!=ref: raise ValueError('provenance type/seal mismatch')
        value=self._verify(record,now)
        rk.require(self.anchors.confirm(record),'durable provenance anchor')
        return record,value

    def put_blob(self,ref,data):
        self._check_blob(ref,data)
        self.db.execute('INSERT INTO provenance_blobs VALUES(?,?)',(c.canonical_json(ref),data))
        rk.require(self.anchors.persist_blob(ref,data),'captured blob persistence')

    @staticmethod
    def _check_blob(ref,data):
        if type(ref) is not c.BlobRef or type(data) is not bytes or len(data)!=ref.size_bytes or c.blob_digest(ref.record_type,data)!=ref.digest:
            raise ValueError('captured byte digest/length mismatch')

    def blob(self,ref):
        row=self.db.execute('SELECT data FROM provenance_blobs WHERE ref=?',(c.canonical_json(ref),)).fetchone()
        if row is None: raise ValueError('missing captured bytes')
        self._check_blob(ref,row[0])
        rk.require(self.anchors.confirm_blob(ref,row[0]),'captured bytes anchor')
        return row[0]


class DriftError(ValueError):
    """Suspend work; changed closure requires requalification/new Run."""


@dataclass(frozen=True, kw_only=True)
class AuthorizationClosure:
    """Only accepted as the result of the trusted controls.closure port."""
    run_ref: c.SealRef
    qualification_record_ref: c.SealRef
    boundary: str
    head: c.SealRef
    fence: int
    stage_id: str | None
    attempt_id: c.IDRef | None


class MonotonicClockGuard:
    """In-process high-water mark against clock rollback (G4 slice).

    One scalar mark per guard instance (producer and gate keep separate
    marks; unrelated clock domains must not share one). Equal timestamps
    pass: ``now >= high_water``. This detects a backward clock only. It
    does not prove the clock is trusted, does not stop replay inside the
    freshness window, does not coordinate other processes/instances, and
    does not survive restart (a new guard starts empty). A far-future
    sample can poison the mark; no timestamp range policy is invented
    here. Capture method and trusted clock remain OPEN-G4; Q6 FAIL.
    """
    def __init__(self):
        self._lock=threading.Lock()
        self._high_water=None

    @property
    def high_water(self):
        with self._lock:
            return self._high_water

    def _check(self,now):
        c.uint(now)
        if self._high_water is not None and now<self._high_water:
            raise ValueError('clock rollback below high-water mark')

    def sample(self,now):
        """Gate semantics: a valid nondecreasing sample advances the mark
        immediately, even if the observation then fails freshness. The
        mark tracks clock progress, not gate success. Invalid values and
        rollback do not advance it."""
        with self._lock:
            self._check(now)
            self._high_water=now
            return now

    @contextmanager
    def transaction(self,now):
        """Producer semantics: reject rollback, hold the lock across the
        signing/store write, and advance the mark only after the body
        succeeds, so validation/signing/write failures leave it unchanged.
        Callbacks inside the body must not reenter the same producer."""
        c.uint(now)
        with self._lock:
            self._check(now)
            yield now
            self._high_water=now


class ProvenanceProducer:
    """method_ref and method are REQUIRED OPEN-G4 inputs, no policy default.

    method.prior(payload, store, now) validates actual PRIOR component/config/
    process evidence and its timestamps; method.authorized(observer, method_ref,
    now) validates capture scope. method.derive(blobs, prep, endpoint, store, now,
    head, fence) independently checks byte contents/derivation against evidence.
    Every validation must return literal True. No request blob selector exists.
    """
    def __init__(self,store,context,signatures,*,freshness_limit,method_ref,method):
        c.expect(method_ref,'CaptureMethod')
        self.store,self.context,self.signatures=store,context,signatures
        c.uint(freshness_limit)
        if freshness_limit==0: raise ValueError('positive freshness policy required')
        self.limit=freshness_limit
        self.method_ref,self.method=method_ref,method
        self.clock_guard=MonotonicClockGuard()

    def identity(self,payload,*,now):
        if type(payload) not in (PreparationIdentity,EndpointIdentity): raise ValueError('prior identity type required')
        with self.clock_guard.transaction(now):
            rk.require(self.method.prior(payload,self.store,now),'prior actual identity evidence')
            record=issue(payload,self.context,self.signatures)
            self.store.put(record,now=now)
            return record

    def observe(self,payload,*,event,now,fence):
        if type(payload) is not BindingObservation or payload.capture_method_ref!=self.method_ref:
            raise ValueError('configured capture method required')
        if not payload.observed_at<=now<payload.expires_at or now-payload.observed_at>self.limit: raise ValueError('capture freshness policy')
        with self.clock_guard.transaction(now):
            prep=self.store.get(payload.preparation_identity_ref,now=now)[1]
            endpoint=self.store.get(payload.endpoint_identity_ref,now=now)[1]
            rk.require(self.method.authorized(payload.observer_ref,self.method_ref,now),'observer/capture scope')
            blobs=tuple((ref,self.store.blob(ref)) for ref in payload.capture_evidence_refs)
            rk.require(self.method.derive(blobs,prep,endpoint,self.store,now,payload.checked_head,fence),'capture derivation')
            record=issue(payload,self.context,self.signatures,event=event)
            self.store.put(record,now=now)
            return record


class ProvenanceGate:
    """Required trusted controls port; no caller-supplied identity counterparts.

    clock() supplies trusted server time; callers cannot override it.
    controls.closure(authorization,now) authenticates the complete authorization
    and returns AuthorizationClosure, including the SAME current head/fence.
    allocated_attempt(attempt,stage,run,now), current(auth,head,fence,now), and
    record_observation(auth,observation_seal,head,fence) return literal True.
    freshness_limit is REQUIRED external policy, in UTC microseconds; capture
    method is likewise an explicitly required OPEN-G4 input, not a closed policy.
    """
    def __init__(self,store,controls,*,freshness_limit,method_ref,method,clock):
        c.uint(freshness_limit)
        if freshness_limit==0: raise ValueError('positive freshness policy required')
        c.expect(method_ref,'CaptureMethod')
        self.store,self.controls,self.limit=store,controls,freshness_limit
        self.clock=clock
        self.method_ref,self.method=method_ref,method
        self.clock_guard=MonotonicClockGuard()

    def bind(self,observation_ref,*,authorization):
        if type(observation_ref) is not c.SealRef: raise ValueError('typed observation seal required')
        c.expect(observation_ref,'BindingObservation')
        # Sample once; a valid nondecreasing sample advances the mark even
        # if this observation is then denied (freshness/drift/controls).
        now=self.clock_guard.sample(self.clock())
        closure=self.controls.closure(authorization,now)
        if type(closure) is not AuthorizationClosure: raise ValueError('authenticated authorization closure required')
        c.expect(closure.head,'LedgerEvent'); c.uint(closure.fence)
        _,run=self.store.get(closure.run_ref,now=now)
        _,q=self.store.get(closure.qualification_record_ref,now=now)
        if type(run) is not c.Run or type(q) is not a.QualificationRecord: raise ValueError('exact Run/Qualification closure required')
        record,o=self.store.get(observation_ref,now=now)
        if type(o) is not BindingObservation: raise ValueError('exact BindingObservation required')
        if not o.observed_at<=now<o.expires_at or now-o.observed_at>self.limit: raise ValueError('observation freshness policy')
        if not q.effective_from<=now<q.expires_at: raise ValueError('qualification interval')
        if o.capture_method_ref!=self.method_ref: raise ValueError('unapproved capture method')
        pairs=((o.run_ref,closure.run_ref),(q.run_ref,closure.run_ref),(o.commitment_ref,run.source_commitment),
            (o.qualification_id,q.qualification_id),(o.deployment_ref,q.deployment_ref),(o.observer_ref,q.observer_ref),
            (o.configuration_ref,q.configuration_digest),(o.operating_envelope_ref,q.operating_envelope_ref),
            (o.preparation_identity_ref,q.preparation_ref),(o.endpoint_identity_ref,q.endpoint_ref),
            (o.boundary,closure.boundary),(o.stage_id,closure.stage_id),(o.attempt_id,closure.attempt_id),(o.checked_head,closure.head))
        if any(x!=y for x,y in pairs): raise DriftError('binding closure/head drift; suspend and requalify/new Run if closure changed')
        if o.stage_id is not None:
            if o.stage_id not in run.stage_roster: raise ValueError('stage outside fixed Run roster')
            rk.require(self.controls.allocated_attempt(o.attempt_id,o.stage_id,o.run_ref,now),'allocated AttemptID')
        rk.require(self.method.authorized(o.observer_ref,self.method_ref,now),'observer/capture authorization')
        _,prep=self.store.get(o.preparation_identity_ref,now=now)
        _,endpoint=self.store.get(o.endpoint_identity_ref,now=now)
        if type(prep) is not PreparationIdentity or type(endpoint) is not EndpointIdentity: raise ValueError('exact prior identities')
        if prep.configuration_ref!=o.configuration_ref: raise DriftError('preparation configuration drift')
        # Only refs in the authenticated durable observation select captured bytes.
        blobs=tuple((ref,self.store.blob(ref)) for ref in o.capture_evidence_refs)
        if self.method.derive(blobs,prep,endpoint,self.store,now,closure.head,closure.fence) is not True:
            raise DriftError('captured identity derivation drift; suspend work')
        rk.require(self.controls.current(authorization,closure.head,closure.fence,now),'same current authorization fence/head')
        rk.require(self.controls.record_observation(authorization,record.ref,closure.head,closure.fence),'observation recorded in authorization')
        return o.preparation_identity_ref,o.endpoint_identity_ref
