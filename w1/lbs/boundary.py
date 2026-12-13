"""Immutable runtime pins and change-1 durable LOCAL inbox handoff.

No network, model, listener, provider send or provider outcome. Transfer means
acceptance of exact request bytes into this identified local durable inbox,
atomically with the signed event in the existing SQLite transaction. The inbox
is exposed as accepted ONLY after independent anchoring. It is never a promise
to later send. Unanchored rows remain inaccessible, IDs burned, no replay/send.
A production transport and its evidence remain external §13.2 blockers.
"""
from . import canonical as c
from .service_spec import verify_deployed, sha


class RuntimeBoundary:
    def __init__(self, log, spec):
        self.log, self.spec = log, spec

    def check(self, supplied, *, now):
        verify_deployed(self.spec, supplied)
        bindings = dict(spec_digest=self.spec.spec_digest, handler=c.primitive(self.spec.handler),
            listener=supplied.listener, process=supplied.process, namespace=supplied.namespace)
        return self.log.append('runtime-boundary',bindings,now=now,expected_head=self.log.replay()[0]).ref

    def recompute(self, record, supplied):
        verify_deployed(self.spec,supplied)
        expected = dict(spec_digest=self.spec.spec_digest,handler=c.primitive(self.spec.handler),
            listener=supplied.listener,process=supplied.process,namespace=supplied.namespace)
        matches = [(r,b) for r,b in self.log.events('runtime-boundary') if r == record]
        if len(matches)!=1 or matches[0][1] != expected:
            raise ValueError('immutable runtime boundary commitment mismatch')
        return record.ref


class TransportHandoff:
    """One serialized, atomic event + actual local inbox acceptance operation.

    Stop first prevents inbox transfer. Handoff first preserves an evidenced
    local transfer, without claiming provider acceptance/completion/cancellation.
    The required independent anchor is confirmed before acceptance is visible.
    """
    def __init__(self, gates, boundary_id):
        if type(boundary_id) is not str or not boundary_id:
            raise ValueError('identified local transport boundary required')
        self.gates, self.log, self.boundary_id = gates, gates.log, boundary_id
        self.log.store.db.execute('''CREATE TABLE IF NOT EXISTS stage3d_inbox(
            permit BLOB PRIMARY KEY, event BLOB UNIQUE NOT NULL, request BLOB NOT NULL,
            boundary TEXT NOT NULL)''')

    def transfer(self, permit, endpoint, request, *, now):
        with self.log.serialized():
            b = self.gates._current(permit,endpoint,now,boundary='invocation')
            if sha(request) != b['envelope']['request_digest'] or len(request) != b['envelope']['request_bytes']:
                raise ValueError('handoff exact request mismatch')
            use = self.gates.consume_invocation(permit,endpoint,now=now)
            bindings = dict(run=b['run'],admission=b['admission'],stage=b['stage'],attempt=b['attempt'],
                dispatch=b['dispatch'],fence=b['fence'],permit=c.primitive(permit.ref),
                invocation_use=c.primitive(use),serialized_head=c.primitive(self.log.replay()[0]),
                boundary=self.boundary_id,request_digest=sha(request),request_bytes=len(request),handoff_at=now)
            def actual_local_transfer(record):
                # Exact bytes change custody into the named durable local inbox
                # in the SAME commit as the event, before any exposed acceptance.
                self.log.store.db.execute('INSERT INTO stage3d_inbox VALUES(?,?,?,?)',
                    (c.canonical_json(permit.ref),record.encoded,request,self.boundary_id))
            record = self.log.append('transport-handoff',bindings,now=now,
                expected_head=self.log.replay()[0],effect=actual_local_transfer,
                guard=self.gates.consents.require_running)
            return self.confirm(record)

    def confirm(self, record):
        matches = [(r,b) for r,b in self.log.events('transport-handoff') if r == record]
        if len(matches)!=1:
            raise ValueError('bare intention is not durable handoff')
        b=matches[0][1]
        row=self.log.store.db.execute('SELECT event,request,boundary FROM stage3d_inbox WHERE permit=?',
            (c.canonical_json(b['permit']),)).fetchone()
        if (row is None or row[0]!=record.encoded or row[2]!=self.boundary_id
                or b['boundary']!=self.boundary_id or sha(row[1])!=b['request_digest'] or len(row[1])!=b['request_bytes']):
            raise ValueError('completed local transfer evidence required')
        return record.ref
