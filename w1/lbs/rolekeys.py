"""Additive REV1 role trust and real signature port. No root is provisioned.

Required external ports: anchors.persist(record), confirm(record),
confirm_history(tuple_of_role_events), allocated_event(record); grants.authorize
(context, core, created_at, use_at, archival) and creation_time(core). All check
ports return literal True. Grants validate original OPEN AuthorityGrant envelopes,
party scope, exact action and revocation; namespaces alone never grant scope.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import json
import re
import threading
from . import canonical as c
from . import admission as a
from . import ed25519 as ed


def require(result, what):
    if result is not True:
        raise ValueError('missing/unauthenticated ' + what)


class RoleClockGuard:
    """In-process high-water mark against role-clock rollback (G5 slice).

    One mark per RoleHistory, shared by every RealSignatures adapter using
    that history. Equal timestamps pass. Current sign/verify samples below
    the mark fail closed, so a rolled-back host clock cannot resurrect an
    expired/revoked role key for current use within this history/process.
    Archival verification neither reads nor advances the mark.

    This does not prove a trusted clock, detect an initially wrong or
    forward-jumped clock, coordinate other histories/processes, or survive
    restart. A far-future authenticated current sample can poison the mark.
    Root custody, grants and trusted time remain OPEN-G5; Q6 FAIL.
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
            raise ValueError('role clock rollback below high-water mark')

    def check(self,now):
        with self._lock:
            self._check(now)

    def commit(self,now):
        """Advance after authentication; recheck under lock for concurrency."""
        with self._lock:
            self._check(now)
            self._high_water=now

    @contextmanager
    def transaction(self,now):
        """Hold the lock across signing; advance only if the body succeeds."""
        c.uint(now)
        with self._lock:
            self._check(now)
            yield now
            self._high_water=now


@dataclass(frozen=True, kw_only=True)
class RoleKeyEvent(c.Value):
    role: str
    role_key_id: str
    public_key_ed25519: str
    valid_from: int
    valid_until: int
    overlap_until: int
    action: str
    prior_role_event_ref: c.SealRef | None
    reason_ref: c.SealRef | None

    def __post_init__(self):
        super().__post_init__()
        c.hex32(self.public_key_ed25519)
        ed._decode(bytes.fromhex(self.public_key_ed25519))
        if self.role not in ('registration','qualification','admission') or self.action not in ('activate','revoke'):
            raise ValueError('role/action')
        if not self.valid_from <= self.overlap_until <= self.valid_until or self.valid_from == self.valid_until:
            raise ValueError('role interval')
        if self.prior_role_event_ref is not None: c.expect(self.prior_role_event_ref,'RoleKeyEvent')
        if self.reason_ref is not None: c.expect(self.reason_ref,'Reason')


@dataclass(frozen=True, kw_only=True)
class RootContext:
    issuer_namespace: str
    role_key_id: str
    authority_ref: c.SealRef | None
    policy_digest: str

    def __post_init__(self):
        c.namespace(self.issuer_namespace)
        c.hex32(self.policy_digest)
        if self.authority_ref is not None: c.expect(self.authority_ref,'RoleKeyEvent')


def _core(payload, context, event, is_event):
    core = a._base_core(context)
    core.update(record_type=type(payload).__name__, payload=c.primitive(payload))
    if is_event != (event is not None): raise ValueError('incorrect B/E envelope')
    if event is not None:
        if set(event) != {'event_id','occurred_at','sequence','previous_head_ref'}:
            raise ValueError('exact E fields')
        c.decode_value(c.IDRef,c.primitive(event['event_id']))
        c.uint(event['occurred_at']); c.uint(event['sequence'])
        if event['previous_head_ref'] is not None:
            c.decode_value(c.SealRef,c.primitive(event['previous_head_ref']))
        core.update(c.primitive(event))
    if type(payload) is RoleKeyEvent:
        if context.authority_ref != payload.prior_role_event_ref:
            raise ValueError('role authority/prior mismatch')
    else:
        if context.authority_ref is None: raise ValueError('null authority only for genesis RoleKeyEvent')
        c.expect(context.authority_ref,'AuthorityGrant')
        if is_event and event['previous_head_ref'] is None: raise ValueError('prior head required')
    return core


def _envelope(core, raw):
    if type(raw) is not bytes or len(raw)!=64: raise ValueError('64-byte signature required')
    sig = dict(algorithm='Ed25519',value=raw.hex())
    return c.SignedRecord(c.canonical_json(dict(codec=c.CODEC,core=core,signature=sig,
        seal=dict(algorithm='sha256',digest=c.seal_digest(core,sig)))))


def issue_role(payload, context, root_seed, *, event):
    """Root signs this exact type only; caller must persist through RoleHistory."""
    if type(payload) is not RoleKeyEvent: raise ValueError('root signs RoleKeyEvent only')
    if context.issuer_namespace.split(':')[1] != ed.root_fingerprint(ed.public_key(root_seed)):
        raise ValueError('root namespace fingerprint')
    core = _core(payload,context,event,True)
    return _envelope(core,ed.sign(root_seed,c.signature_input(core)))


def _decode(record, context, registry, events):
    def unique(pairs):
        out={}
        for key,value in pairs:
            if key in out: raise ValueError('duplicate key')
            out[key]=value
        return out
    env=json.loads(record.encoded,object_pairs_hook=unique)
    if set(env)!={'codec','core','signature','seal'} or env['codec']!=c.CODEC or c.canonical_json(env)!=record.encoded:
        raise ValueError('exact canonical envelope')
    core=env['core']; cls=next((t for t in registry if t.__name__==core.get('record_type')),None)
    if cls is None: raise ValueError('unknown record type')
    payload=c.decode_value(cls,core['payload'])
    event={k:core[k] for k in ('event_id','occurred_at','sequence','previous_head_ref')} if cls in events else None
    if core!=_core(payload,context,event,cls in events): raise ValueError('exact markers/context')
    sig=env['signature']
    if set(sig)!={'algorithm','value'} or sig['algorithm']!='Ed25519' or type(sig['value']) is not str or not re.fullmatch('[0-9a-f]{128}',sig['value']):
        raise ValueError('signature encoding')
    if env['seal']!=dict(algorithm='sha256',digest=c.seal_digest(core,sig)): raise ValueError('seal mismatch')
    return payload,bytes.fromhex(sig['value'])


class RoleHistory:
    def __init__(self, root_public_key, pinned_fingerprint, policy_digest, anchors):
        if ed.root_fingerprint(root_public_key)!=pinned_fingerprint: raise ValueError('independent root pin mismatch')
        c.hex32(policy_digest)
        self.root,self.pin,self.policy,self.anchors=root_public_key,pinned_fingerprint,policy_digest,anchors
        self.records=()
        self.clock_guard=RoleClockGuard()

    def replay(self, records):
        records=tuple(records)
        heads={}; ids=set(); parsed=[]
        for record in records:
            core=record.core
            ctx=RootContext(issuer_namespace=core['issuer_namespace'],role_key_id=core['role_key_id'],
                authority_ref=c.decode_value(c.SealRef,core['authority_ref']) if core['authority_ref'] is not None else None,
                policy_digest=self.policy)
            payload,sig=_decode(record,ctx,(RoleKeyEvent,),(RoleKeyEvent,))
            if ctx.issuer_namespace.split(':')[1]!=self.pin: raise ValueError('foreign root')
            if ctx.issuer_namespace.split(':')[2]!=payload.role: raise ValueError('role namespace mismatch')
            ed.verify(self.root,c.signature_input(core),sig)
            if bytes.fromhex(payload.public_key_ed25519)==self.root:
                raise ValueError('root cannot be a lifecycle role key')
            prior=heads.get((ctx.issuer_namespace,payload.role))
            if prior is None:
                if ctx.authority_ref is not None or core['previous_head_ref'] is not None or core['sequence']!=1 or payload.action!='activate':
                    raise ValueError('invalid role genesis')
            else:
                old,op=prior
                if (ctx.authority_ref!=old.ref or core['previous_head_ref']!=c.primitive(old.ref)
                    or core['sequence']!=old.core['sequence']+1 or core['occurred_at']<old.core['occurred_at']):
                    raise ValueError('role chain/head discontinuity')
                require(self.anchors.allocated_event(record),'role event allocation')
            if core['occurred_at']>payload.valid_until: raise ValueError('expired role issuance')
            key=(ctx.issuer_namespace,payload.role,payload.role_key_id)
            if payload.action=='activate':
                if payload.overlap_until<core['occurred_at']:
                    raise ValueError('rotation cannot retroactively end authorized issuance')
                if key in ids: raise ValueError('role key id reuse')
                if any(p.public_key_ed25519==payload.public_key_ed25519 and p.role!=payload.role for r,p in parsed):
                    raise ValueError('separate role keys required')
                ids.add(key)
            else:
                matches=[p for r,p in parsed if r.core['issuer_namespace']==ctx.issuer_namespace and p.role==payload.role and p.role_key_id==payload.role_key_id and p.action=='activate']
                if len(matches)!=1 or matches[0].public_key_ed25519!=payload.public_key_ed25519:
                    raise ValueError('revocation of unknown key')
            require(self.anchors.confirm(record),'role event anchor')
            heads[(ctx.issuer_namespace,payload.role)]=(record,payload)
            parsed.append((record,payload))
        require(self.anchors.confirm_history(tuple(records)),'current role history/head anchor')
        self.records=tuple(records)
        return tuple(parsed)

    def append(self, record):
        # Publish only after the external durability port succeeds. Replay always
        # rechecks the independently current complete head (rollback fails closed).
        require(self.anchors.persist(record),'role event persistence')
        return self.replay(self.records+(record,))

    def _authorized_interval(self, namespace, role, key_id):
        parsed=self.replay(self.records)
        matching=[(r,p) for r,p in parsed if r.core['issuer_namespace']==namespace and p.role==role]
        activations=[(r,p) for r,p in matching if p.role_key_id==key_id and p.action=='activate']
        if len(activations)!=1: raise ValueError('unknown role key')
        record,p=activations[0]
        start=max(p.valid_from,record.core['occurred_at']); end=p.valid_until
        for r,q in matching:
            if r.core['sequence']<=record.core['sequence']: continue
            if q.action=='activate': end=min(end,q.overlap_until)
            if q.action=='revoke' and q.role_key_id==key_id: end=min(end,r.core['occurred_at'])
        return bytes.fromhex(p.public_key_ed25519),start,end

    def authorized_key(self, namespace, role, key_id, created_at, now, *, archival=False):
        public,start,end=self._authorized_interval(namespace,role,key_id)
        if not start<=created_at<end or (not archival and not start<=now<end):
            raise ValueError('revoked/expired/outside authorized issuance interval')
        return public


class RealSignatures:
    """Existing sign(ctx,message)/verify(ctx,message,sig), exact bytes retained.

    secrets is an in-memory TEST seed mapping. The required grant port checks
    OPEN grants, scope, historical issuance times and current revocation.
    """
    def __init__(self, history, secrets, grants, clock, *, archival=False):
        self.history,self.secrets,self.grants,self.clock=history,dict(secrets),grants,clock
        self.archival=archival

    def _authorize(self,ctx,message):
        prefix=c.PREFIX+b'signature/'
        if not message.startswith(prefix): raise ValueError('signature domain')
        kind,raw=message[len(prefix):].split(b'\0',1)
        core=json.loads(raw)
        if c.signature_input(core)!=message or kind.decode()!=core['record_type'] or core['record_type']=='RoleKeyEvent':
            raise ValueError('ordinary role signature domain/type')
        if core['issuer_namespace']!=ctx.issuer_namespace or core['role_key_id']!=ctx.role_key_id or core['authority_ref']!=c.primitive(ctx.authority_ref):
            raise ValueError('signing context mismatch')
        if ctx.authority_ref is None: raise ValueError('ordinary authority required')
        c.expect(ctx.authority_ref,'AuthorityGrant')
        role=ctx.issuer_namespace.split(':')[2]
        required={'Qualification':'qualification','QualificationRecord':'qualification','QualificationDecisionEvent':'qualification',
                  'Admission':'admission','AdmissionEvent':'admission','SourceReceipt':'admission','Registration':'registration','NonceReservation':'registration'}
        if core['record_type'] in required and role!=required[core['record_type']]: raise ValueError('wrong lifecycle role')
        created=core.get('occurred_at')
        if created is None: created=self.grants.creation_time(core)
        c.uint(created); now=self.clock(); c.uint(now)
        if not self.archival: self.history.clock_guard.check(now)
        if created>now: raise ValueError('future signature creation')
        require(self.grants.authorize(ctx,core,created,now,self.archival),'exact role/action/grant scope')
        public,start,end=self.history._authorized_interval(ctx.issuer_namespace,role,ctx.role_key_id)
        if not start<=created<end:
            raise ValueError('revoked/expired/outside authorized issuance interval')
        return public,created,now,start,end

    def sign(self,ctx,message):
        if self.archival: raise ValueError('archival verifier cannot sign')
        public,created,now,start,end=self._authorize(ctx,message)
        if not start<=now<end:
            raise ValueError('revoked/expired/outside authorized issuance interval')
        seed=self.secrets.get(ctx.role_key_id)
        if seed is None or ed.public_key(seed)!=public: raise ValueError('missing/mismatched role secret')
        if public==self.history.root: raise ValueError('root cannot sign lifecycle')
        with self.history.clock_guard.transaction(now):
            return ed.sign(seed,message)

    def verify(self,ctx,message,signature):
        public,created,now,start,end=self._authorize(ctx,message)
        ed.verify(public,message,signature)
        if self.archival: return
        # Authenticated current sample: advance even when the key has since
        # expired/been revoked, so rollback cannot resurrect it later.
        # Grant, creation-interval and bad-signature failures above do not.
        self.history.clock_guard.commit(now)
        if not start<=now<end:
            raise ValueError('revoked/expired/outside authorized issuance interval')

    def verify_historical(self,ctx,message,signature):
        """Read old ledger evidence without granting permission for current use."""
        historical=RealSignatures(self.history,{},self.grants,self.clock,archival=True)
        historical.verify(ctx,message,signature)
