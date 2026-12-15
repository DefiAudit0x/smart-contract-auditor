"""Append-only Stage 3D events in the existing canonical E envelope/3A ledger.

SQLite is a local durable index, not an independent anchor. All public mutations
serialize on the same store lock. Failed/uncertain anchors leave burned IDs and
block subsequent operations; replay never repairs, reissues, or executes work.
The required owner port checks root authority/exact reconciliation scope against
the 3C pinned RoleHistory. No owner identity/key is provisioned here.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import json
import threading
from . import canonical as c, rolekeys as rk, ed25519 as ed
from .registration import Registrar
from .anchors import AnchorVerifier


@dataclass(frozen=True, kw_only=True)
class ProcessingEvent(c.Value):
    action: str
    bindings_json: str

    def __post_init__(self):
        super().__post_init__()
        if c.canonical_json(json.loads(self.bindings_json)).decode() != self.bindings_json:
            raise ValueError('noncanonical event bindings')

    @property
    def bindings(self):
        return json.loads(self.bindings_json)


@dataclass(frozen=True, kw_only=True)
class ReconciliationEvent(c.Value):
    from_head: c.SealRef
    new_head: c.SealRef
    evidence_refs: tuple[c.SealRef, ...]
    # Owner-declared recovered projection, bound into this signed payload:
    # exactly these processing events were published (and these gate permits
    # issued) before the incident. Empty declares nothing (fail closed).
    published_refs: tuple[c.SealRef, ...] = ()
    issued_refs: tuple[c.SealRef, ...] = ()

    def __post_init__(self):
        super().__post_init__()
        if not self.evidence_refs:
            raise ValueError('reconciliation evidence required')
        if len(set(self.published_refs)) != len(self.published_refs) \
                or len(set(self.issued_refs)) != len(self.issued_refs):
            raise ValueError('duplicate declared published/issued refs')
        if not set(self.issued_refs) <= set(self.published_refs):
            raise ValueError('declared issued permits must be declared published')


class EventLog(Registrar):
    def __init__(self, store, context, signatures, anchors, *, owner=None):
        if type(signatures) is not rk.RealSignatures:
            raise ValueError('3C RealSignatures required')
        self.store, self.context, self.signatures = store, context, signatures
        self.dependencies = self.ports = anchors
        self.anchor = AnchorVerifier(anchors)
        self.owner = owner
        self._verified = {}
        store.db.execute('CREATE TABLE IF NOT EXISTS stage3d_published(event BLOB PRIMARY KEY)')
        # Same DDL as gates.ProcessingGates; created here too so the replay
        # publication invariant can always inspect issued-permit state.
        store.db.execute('CREATE TABLE IF NOT EXISTS stage3d_issued(permit BLOB PRIMARY KEY)')
        store.db.execute('CREATE TABLE IF NOT EXISTS stage3d_health(ns TEXT PRIMARY KEY, uncertain INTEGER NOT NULL)')
        store.db.execute('CREATE TABLE IF NOT EXISTS stage3d_stops(run BLOB PRIMARY KEY)')
        store.db.execute('INSERT OR IGNORE INTO stage3d_health VALUES(?,0)', (self.namespace,))
        # Shared even when separate facades use the same local store.
        if not hasattr(store, '_stage3d_lock'):
            store._stage3d_lock = threading.RLock()
        self.lock = store._stage3d_lock

    @contextmanager
    def serialized(self):
        with self.lock:
            yield

    def enable_service_anchor(self, anchor):
        with self.lock:
            if hasattr(self.store, '_service_anchor'):
                raise ValueError('service anchor already configured')
            head, history = self.replay()
            _, base = self.ports.initial_head(self.namespace)
            if base.issuer_namespace != self.namespace:
                raise ValueError('service anchor base namespace mismatch')
            self.store._service_anchor = anchor
            anchor.reconcile(base, head, history, cache=self.store)

    def _context(self, record):
        core = record.core
        return c.SigningContext(issuer_namespace=core['issuer_namespace'],
            role_key_id=core['role_key_id'], authority_ref=c.decode_value(c.SealRef, core['authority_ref']),
            policy_digest=self.context.policy_digest)

    def read(self, record, *, _history_checked=False):
        history = self.signatures.history
        if not _history_checked:
            history.replay(history.records)
        key = (record.encoded, history.records, history.root, history.pin, history.policy)
        ctx = self._context(record)
        if key in self._verified:
            # Cache immutable cryptographic verification only. Current external
            # grant and root-history/anchor checks are NEVER cached.
            created = record.core['occurred_at']
            now = self.signatures.clock()
            if created > now:
                raise ValueError('future signature creation')
            rk.require(self.signatures.grants.authorize(ctx, record.core, created, now, True),
                'historical exact role/action/grant scope')
            return self._verified[key]
        if ctx.issuer_namespace != self.namespace:
            raise ValueError('foreign ledger namespace')
        if record.ref.record_type == 'IDAllocation':
            class Historical:
                def verify(_, context, message, signature):
                    self.signatures.verify_historical(context, message, signature)
            payload = c.read_record(record.encoded, ctx, Historical())[1]
            self._verified[key] = payload
            return payload
        payload, signature = rk._decode(record, ctx,
            (ProcessingEvent, ReconciliationEvent), (ProcessingEvent, ReconciliationEvent))
        if type(payload) is ReconciliationEvent:
            if self.owner is None:
                raise ValueError('owner reconciliation authority required')
            history = self.signatures.history
            history.replay(history.records)
            rk.require(self.owner.authorize(history, ctx, payload, record.core), 'owner root/exact reconciliation scope')
            ed.verify(history.root, c.signature_input(record.core), signature)
        else:
            self.signatures.verify_historical(ctx, c.signature_input(record.core), signature)
            self._verified[key] = payload
        return payload

    def _uncertain(self):
        return self.store.db.execute('SELECT uncertain FROM stage3d_health WHERE ns=?', (self.namespace,)).fetchone()[0] != 0

    def _mark(self, uncertain):
        self.store.db.execute('UPDATE stage3d_health SET uncertain=? WHERE ns=?', (int(uncertain), self.namespace))

    def _anchor_record(self, record):
        try:
            self.anchor.persist(record)
            self.anchor.verify(record, self.namespace, record.ref)
        except Exception:
            self._mark(True)
            raise
        # A B2-only outage leaves the verified local history replayable on
        # restart. Never clear or bypass the independent local incident flag.
        if hasattr(self.store, '_service_anchor'):
            self.store._service_anchor.persist(record)

    def replay(self):
        with self.lock:
            if hasattr(self.store, '_service_anchor'):
                self.store._service_anchor.check()
            if self._uncertain():
                raise ValueError('uncertain history requires owner reconciliation')
            try:
                return self._replay()
            except ValueError:
                self._mark(True)
                raise

    def _replay(self, *, reconciling=False):
        """Read durable history only. No permit is returned or restored for use."""
        with self.lock:
            seq, head = self.ports.initial_head(self.namespace)
            if seq != 0 or type(head) is not c.SealRef:
                raise ValueError('authenticated sequence-zero base required')
            records = [c.SignedRecord(row[0]) for row in self.store.db.execute('SELECT encoded FROM events ORDER BY rowid')]
            records = [r for r in records if r.core['issuer_namespace'] == self.namespace]
            self.signatures.history.replay(self.signatures.history.records)
            last_time = 0
            allocated, used, counters = set(), set(), {}
            result = []
            for record in records:
                core = record.core
                if core['sequence'] != seq + 1 or core['previous_head_ref'] != c.primitive(head):
                    raise ValueError('ledger sequence/head discontinuity')
                if core['occurred_at'] < last_time:
                    raise ValueError('ledger time reversal')
                payload = self.read(record, _history_checked=True)
                eid = c.decode_value(c.IDRef, core['event_id'])
                if type(payload) is c.IDAllocation:
                    if sum(x.allocated_id == eid for x in payload.allocations) != 1:
                        raise ValueError('allocation must include own event ID')
                    for item in payload.allocations:
                        ident = item.allocated_id
                        n = int(ident.value.split(':')[1])
                        if (ident.issuer_namespace != self.namespace or item.subject_namespace != self.namespace
                                or ident in allocated or n <= counters.get(ident.record_type, 0)):
                            raise ValueError('nonmonotone/duplicate allocation')
                        allocated.add(ident)
                        counters[ident.record_type] = n
                if eid not in allocated or eid in used:
                    raise ValueError('unallocated/reused event ID')
                used.add(eid)
                if not reconciling:
                    rk.require(self.ports.confirm(record), 'durable exact event anchor')
                result.append((record, payload))
                seq, head, last_time = core['sequence'], record.ref, core['occurred_at']
            row = self.store.db.execute('SELECT sequence,ref FROM heads WHERE ns=?', (self.namespace,)).fetchone()
            if (row is None and seq != 0) or (row is not None and row != (seq, c.canonical_json(head))):
                raise ValueError('local ledger head/index mismatch')
            if not reconciling:
                self.anchor.current(self.namespace, seq, head)
            # A rolled-back counter must never allocate a prior ID again.
            for kind, n in counters.items():
                row = self.store.db.execute('SELECT n FROM counters WHERE ns=? AND type=?', (self.namespace, kind)).fetchone()
                if row is None or row[0] < n:
                    raise ValueError('counter rollback')
            if not reconciling:
                self._publication_invariant(result)
            return head, tuple(result)

    def _publication_invariant(self, result):
        """Publication/issued projection must never diverge from history.

        Legitimate states: an anchored processing event may be unpublished
        (crash after anchoring, before publication) and then stays invisible
        and unusable; a published event is visible through events(); an
        issued permit is a published gate-permit event. Anything else —
        orphan publication/issued rows, or an issued permit that is not a
        published gate permit — is divergence: replay fails and the caller
        marks the ledger uncertain for owner reconciliation. Ordinary replay
        never fabricates publication.
        """
        published = {row[0] for row in self.store.db.execute('SELECT event FROM stage3d_published')}
        issued = {row[0] for row in self.store.db.execute('SELECT permit FROM stage3d_issued')}
        processing = {r.encoded for r, p in result if type(p) is ProcessingEvent}
        permits = {r.encoded for r, p in result
                   if type(p) is ProcessingEvent and p.action == 'gate-permit'}
        if not published <= processing or not issued <= permits or not issued <= published:
            raise ValueError('publication state divergence requires owner reconciliation')

    def events(self, action=None):
        return tuple((r, p.bindings) for r, p in self.replay()[1]
            if type(p) is ProcessingEvent and (action is None or p.action == action)
            and self.store.db.execute('SELECT 1 FROM stage3d_published WHERE event=?', (r.encoded,)).fetchone() is not None)

    def allocate(self, kinds, *, now):
        with self.lock:
            _, history = self.replay()
            c.uint(now)
            if history and now < history[-1][0].core['occurred_at']:
                raise ValueError('allocation time reversal')
            if len(set(kinds)) != len(kinds) or 'IDAllocationID' in kinds:
                raise ValueError('distinct allocation kinds required')
            with self.store.transaction():
                ids = {kind: self._id(kind) for kind in tuple(kinds) + ('IDAllocationID',)}
                payload = c.IDAllocation(allocations=tuple(c.Allocation(allocated_id=i,
                    purpose='Stage 3D ' + k, subject_namespace=self.namespace) for k, i in ids.items()))
                record = self._event(payload, ids['IDAllocationID'], now)
            self._anchor_record(record)
            return ids, record

    def append(self, action, bindings, *, now, expected_head, effect=None, guard=None):
        """effect is a LOCAL SQL mutation in the same transaction, never I/O."""
        with self.lock:
            head, history = self.replay()
            if head != expected_head:
                raise ValueError('stale expected head')
            if history and now < history[-1][0].core['occurred_at']:
                raise ValueError('event time reversal')
            ids, allocation = self.allocate(('ProcessingEventID',), now=now)
            payload = ProcessingEvent(action=action, bindings_json=c.canonical_json(bindings).decode())
            if guard is not None:
                guard()
            with self.store.transaction():
                event = dict(event_id=ids['ProcessingEventID'], occurred_at=now,
                    sequence=allocation.core['sequence'] + 1, previous_head_ref=allocation.ref)
                core = rk._core(payload, self.context, event, True)
                record = rk._envelope(core, self.signatures.sign(self.context, c.signature_input(core)))
                self.store.db.execute('INSERT INTO events VALUES(?,?)', (record.ref.digest, record.encoded))
                self.store.db.execute('UPDATE heads SET sequence=?,ref=? WHERE ns=?',
                    (core['sequence'], c.canonical_json(record.ref), self.namespace))
                if effect is not None:
                    effect(record)
            self._anchor_record(record)
            # A crash before publication is fail closed. Reconciliation never
            # fabricates publication of a previously unissued decision.
            if guard is not None:
                self.replay()
                guard()
            with self.store.transaction():
                self.store.db.execute('INSERT INTO stage3d_published VALUES(?)', (record.encoded,))
            return record

    def reconcile(self, record, *, expected_head):
        """Append an externally owner-signed record; never replace missing bytes.

        Owner must first supply ALL original event copies and anchor evidence.
        new_head names that exact fully verified recovered head (not this event's
        own seal, which would be a circular reference). No repair is automatic.
        The signed payload's published_refs/issued_refs declare the exact
        recovered projection: only those publication/issued rows are restored,
        inside the uncertainty barrier. Undeclared recovered events stay
        unpublished and invisible. The owner declaration replaces surviving
        local projection rows, including orphan rows, exactly.
        """
        with self.lock:
            self._mark(True)
            payload = self.read(record)
            if type(payload) is not ReconciliationEvent:
                raise ValueError('owner reconciliation event required')
            head, history = self._replay(reconciling=True)
            rk.require(self.owner.confirm_reconciliation(self.signatures.history, payload,
                tuple(r for r, _ in history)), 'owner comparison of original copies and independent anchors')
            if type(payload) is not ReconciliationEvent or payload.from_head != expected_head or payload.new_head != head:
                raise ValueError('reconciliation exact old/new head mismatch')
            core = record.core
            if (core['previous_head_ref'] != c.primitive(head) or core['sequence'] != len(history) + 1
                    or (history and core['occurred_at'] < history[-1][0].core['occurred_at'])):
                raise ValueError('reconciliation position/time mismatch')
            eid = c.decode_value(c.IDRef, core['event_id'])
            allocated = {a.allocated_id for _, p in history if type(p) is c.IDAllocation for a in p.allocations}
            used = {c.decode_value(c.IDRef, r.core['event_id']) for r, _ in history}
            if eid not in allocated or eid in used:
                raise ValueError('reconciliation event ID not reserved')
            # The exact signed projection must name recovered records only.
            # Surviving local rows are replaced after independent confirmation.
            processing = {r.ref: r for r, p in history if type(p) is ProcessingEvent}
            permits = {r.ref for r, p in history
                       if type(p) is ProcessingEvent and p.action == 'gate-permit'}
            declared_published = {processing[ref].encoded for ref in payload.published_refs
                                  if ref in processing}
            declared_issued = {processing[ref].encoded for ref in payload.issued_refs
                               if ref in permits}
            if len(declared_published) != len(payload.published_refs) \
                    or len(declared_issued) != len(payload.issued_refs):
                self._mark(True)
                raise ValueError('declared published/issued projection mismatch')
            with self.store.transaction():
                self.store.db.execute('INSERT INTO events VALUES(?,?)', (record.ref.digest, record.encoded))
                self.store.db.execute('UPDATE heads SET sequence=?,ref=? WHERE ns=?',
                    (core['sequence'], c.canonical_json(record.ref), self.namespace))
            # The explicit owner-signed event is appended BEFORE repair of any
            # missing anchor. Keep the local uncertainty barrier until ALL event
            # copies and the new reconciliation head have been independently pinned.
            self._mark(True)
            for prior, _ in history:
                self.anchor.persist(prior)
            self.anchor.persist(record)
            self.anchor.verify(record, self.namespace, record.ref)
            # Individual record anchoring is not independent confirmation of
            # the complete new ledger head; require both before clearing.
            rk.require(self.ports.confirm_ledger(self.namespace, record.ref),
                'independent reconciled ledger head')
            if hasattr(self.store, '_service_anchor'):
                _, base = self.ports.initial_head(self.namespace)
                self.store._service_anchor.reconcile(base, record.ref, self._replay(reconciling=True)[1], cache=self.store)
            # Restore exactly the owner-declared projection, still inside the
            # barrier; nothing undeclared becomes visible or usable.
            with self.store.transaction():
                self.store.db.execute('DELETE FROM stage3d_published')
                self.store.db.execute('DELETE FROM stage3d_issued')
                for encoded in declared_published:
                    self.store.db.execute('INSERT OR IGNORE INTO stage3d_published VALUES(?)', (encoded,))
                for encoded in declared_issued:
                    self.store.db.execute('INSERT OR IGNORE INTO stage3d_issued VALUES(?)', (encoded,))
                self._mark(False)
            return record.ref
