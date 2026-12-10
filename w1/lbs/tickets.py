"""Qualification-role reservations and durable unique decision lookup.

Reuses Registrar._id/_event and ReservationStore transactions/counters/heads;
rotation changes signing context, never allocator namespace. External ports:
anchors.persist/confirm(record), confirm_ledger(namespace, head), and
initial_head(namespace)->(sequence, SealRef). evidence.authenticate(record, now)
returns its exact SigningContext; evidence.validate(record, decision, now) checks
supporting evidence, registration/Run/Deployment closure, revocation and drift;
evidence.deployment_after_allocation(deployment_ref, allocation) checks ordering.
Check ports must return literal True. No OPEN evidence schemas are invented.
"""
import json
from . import canonical as c
from . import admission as a
from .registration import ReservationStore, Registrar
from .rolekeys import require


class TicketStore(ReservationStore):
    def __init__(self,path):
        super().__init__(path)
        self.db.execute('''CREATE TABLE IF NOT EXISTS ticket_pairs(
            ns TEXT, qid TEXT, ticket TEXT, allocation BLOB NOT NULL,
            state TEXT NOT NULL, record BLOB, decision BLOB,
            PRIMARY KEY(ns,qid,ticket), UNIQUE(ns,qid), UNIQUE(ns,ticket))''')


class TicketAuthority(Registrar):
    def __init__(self,store,context,signatures,anchors,evidence):
        if context.issuer_namespace.split(':')[2]!='qualification': raise ValueError('qualification role required')
        self.store,self.context,self.signatures=store,context,signatures
        self.dependencies=self.anchors=anchors
        self.evidence=evidence

    def _anchor(self,record):
        require(self.anchors.persist(record),'ticket persistence')
        require(self.anchors.confirm(record),'ticket anchor')

    def _ledger(self):
        """Replay every persisted E edge to the externally authenticated base.

        The final head confirmation also rejects database rollback and truncation.
        """
        rows=self.store.db.execute('SELECT encoded FROM events').fetchall()
        records=[c.SignedRecord(row[0]) for row in rows]
        records=[r for r in records if r.core['issuer_namespace']==self.namespace]
        records.sort(key=lambda r:r.core['sequence'])
        seq,previous=self.anchors.initial_head(self.namespace)
        allocated=set(); closed=set(); closed_qids=set(); closed_tickets=set(); counters={}; last_time=0
        for record in records:
            core=record.core
            if core['sequence']!=seq+1 or core['previous_head_ref']!=c.primitive(previous):
                raise ValueError('ticket ledger discontinuity')
            payload=self._read_any(record,historical=True)
            if core['occurred_at']<last_time: raise ValueError('ticket event time reversal')
            last_time=core['occurred_at']
            if type(payload) is c.IDAllocation:
                own=c.decode_value(c.IDRef,core['event_id'])
                if sum(x.allocated_id==own for x in payload.allocations)!=1:
                    raise ValueError('allocation must reserve own event ID')
                for item in payload.allocations:
                    ident=item.allocated_id
                    if ident.issuer_namespace!=self.namespace or item.subject_namespace!=self.namespace:
                        raise ValueError('allocation namespace/scope')
                    key=c.canonical_json(ident)
                    n=int(ident.value.split(':')[1])
                    if key in allocated or n<=counters.get(ident.record_type,0):
                        raise ValueError('duplicate/nonmonotone ID allocation')
                    allocated.add(key); counters[ident.record_type]=n
            elif type(payload) is a.QualificationDecisionEvent:
                for ident in (payload.qualification_id,payload.decision_ticket,c.decode_value(c.IDRef,core['event_id'])):
                    if c.canonical_json(ident) not in allocated: raise ValueError('unallocated decision ID')
                pair=(c.canonical_json(payload.qualification_id),c.canonical_json(payload.decision_ticket))
                if pair in closed or pair[0] in closed_qids or pair[1] in closed_tickets:
                    raise ValueError('ambiguous/conflicting decision history')
                closed.add(pair)
                closed_qids.add(pair[0]); closed_tickets.add(pair[1])
            else: raise ValueError('unknown qualification ledger event')
            require(self.anchors.confirm(record),'ticket history anchor')
            seq,previous=core['sequence'],record.ref
        require(self.anchors.confirm_ledger(self.namespace,previous),'current ticket ledger head')

    def _read_any(self,record,now=None,*,historical=False):
        if now is None: now=record.core.get('occurred_at')
        ctx=self.evidence.authenticate(record,now)
        if ctx.issuer_namespace!=self.namespace: raise ValueError('foreign qualification issuer')
        signatures=self.signatures
        if historical:
            class Historical:
                def verify(inner,context,message,signature):
                    signatures.verify_historical(context,message,signature)
            return a.read_record(record,ctx,Historical())[1]
        return a.read_record(record,ctx,signatures)[1]

    def reserve(self,*,now):
        # Transaction commits before fallible anchoring: uncertain IDs stay burned.
        with self.store.transaction():
            ids={t:self._id(t) for t in ('QualificationID','DecisionTicket','QualificationDecisionEventID','IDAllocationID')}
            allocation=self._event(c.IDAllocation(allocations=tuple(c.Allocation(allocated_id=v,
                purpose='Stage 3C '+k,subject_namespace=self.namespace) for k,v in ids.items())),ids['IDAllocationID'],now)
            self.store.db.execute('INSERT INTO ticket_pairs VALUES(?,?,?,?,?,?,?)',
                (self.namespace,ids['QualificationID'].value,ids['DecisionTicket'].value,allocation.encoded,'allocated',None,None))
        self._anchor(allocation)
        self._ledger()
        return ids['QualificationID'],ids['DecisionTicket'],allocation

    def _pair(self,qid,ticket):
        if type(qid) is not c.IDRef or type(ticket) is not c.IDRef: raise ValueError('allocated typed IDs required')
        c.expect(qid,'QualificationID'); c.expect(ticket,'DecisionTicket')
        if qid.issuer_namespace!=self.namespace or ticket.issuer_namespace!=self.namespace: raise ValueError('foreign ID pair')
        row=self.store.db.execute('SELECT allocation,state,record,decision FROM ticket_pairs WHERE ns=? AND qid=? AND ticket=?',
            (self.namespace,qid.value,ticket.value)).fetchone()
        if row is None: raise ValueError('missing allocated ID pair')
        allocation=c.SignedRecord(row[0]); payload=self._read_any(allocation,historical=True)
        require(self.anchors.confirm(allocation),'allocation anchor')
        included=self.store.db.execute('SELECT encoded FROM events WHERE digest=?',(allocation.ref.digest,)).fetchone()
        if included is None or included[0]!=allocation.encoded:
            raise ValueError('allocation absent from authenticated ledger')
        for ident in (qid,ticket):
            matches=[x for x in payload.allocations if x.allocated_id==ident and x.subject_namespace==self.namespace]
            if len(matches)!=1: raise ValueError('allocation ID/scope mismatch')
        return row,allocation,payload

    def prepare(self,record_payload,*,now):
        if type(record_payload) is not a.QualificationRecord: raise ValueError('QualificationRecord required')
        r=record_payload
        self._ledger()
        row,allocation,_=self._pair(r.qualification_id,r.issuer_decision_ref)
        if row[1]!='allocated': raise ValueError('duplicate/conflicting record closure')
        require(self.evidence.deployment_after_allocation(r.deployment_ref,allocation),'prior allocation before Deployment')
        if allocation.core['occurred_at']>now: raise ValueError('record precedes allocation')
        record=a.issue(r,self.context,self.signatures)
        with self.store.transaction():
            changed=self.store.db.execute("UPDATE ticket_pairs SET state='prepared',record=? WHERE ns=? AND qid=? AND ticket=? AND state='allocated'",
                (record.encoded,self.namespace,r.qualification_id.value,r.issuer_decision_ref.value)).rowcount
            if changed!=1: raise ValueError('duplicate/conflicting record closure')
        self._anchor(record)
        return record

    def decide(self,qid,ticket,*,registration_ref,decision,now):
        self._ledger()
        row,allocation,alloc=self._pair(qid,ticket)
        if row[1]!='prepared': raise ValueError('duplicate/conflicting decision closure')
        record=c.SignedRecord(row[2]); r=self._read_any(record,now)
        require(self.anchors.confirm(record),'record anchor')
        payload=a.QualificationDecisionEvent(qualification_id=qid,decision_ticket=ticket,record_ref=record.ref,
            registration_ref=registration_ref,run_ref=r.run_ref,deployment_ref=r.deployment_ref,decision=decision,
            decision_at=now,effective_from=r.effective_from,expires_at=r.expires_at,supporting_evidence_refs=r.supporting_evidence_refs)
        require(self.evidence.validate(record,payload,now),'decision supporting evidence/closure')
        event_id=next(x.allocated_id for x in alloc.allocations if x.allocated_id.record_type=='QualificationDecisionEventID')
        with self.store.transaction():
            changed=self.store.db.execute("UPDATE ticket_pairs SET state='closing' WHERE ns=? AND qid=? AND ticket=? AND state='prepared'",
                (self.namespace,qid.value,ticket.value)).rowcount
            if changed!=1: raise ValueError('duplicate/conflicting decision closure')
        with self.store.transaction():
            head=self.store.db.execute('SELECT sequence,ref FROM heads WHERE ns=?',(self.namespace,)).fetchone()
            previous=c.decode_value(c.SealRef,json.loads(head[1]))
            event=a.issue(payload,self.context,self.signatures,event=dict(event_id=event_id,occurred_at=now,
                sequence=head[0]+1,previous_head_ref=previous))
            self.store.db.execute('INSERT INTO events VALUES(?,?)',(event.ref.digest,event.encoded))
            self.store.db.execute('UPDATE heads SET sequence=?,ref=? WHERE ns=?',
                (head[0]+1,c.canonical_json(event.ref),self.namespace))
            self.store.db.execute("UPDATE ticket_pairs SET state='closed',decision=? WHERE ns=? AND qid=? AND ticket=?",
                (event.encoded,self.namespace,qid.value,ticket.value))
        self._anchor(event)
        return event

    def lookup(self,q,*,now):
        if type(q) is not a.Qualification: raise ValueError('exact Qualification required')
        self._ledger()
        row,allocation,alloc=self._pair(q.qualification_id,q.owner_approval_ref)
        if row[1]!='closed' or row[3] is None: raise ValueError('missing completed decision')
        record,event=c.SignedRecord(row[2]),c.SignedRecord(row[3])
        r,d=self._read_any(record,now),self._read_any(event,now)
        require(self.anchors.confirm(record),'record anchor'); require(self.anchors.confirm(event),'decision anchor')
        # Verify indexed exact event is included in the replayed ledger, not merely
        # another anchored object with the same ID pair.
        found=self.store.db.execute('SELECT encoded FROM events WHERE digest=?',(event.ref.digest,)).fetchone()
        if found is None or found[0]!=event.encoded: raise ValueError('decision absent from allocation history')
        expected_event_id=next(x.allocated_id for x in alloc.allocations if x.allocated_id.record_type=='QualificationDecisionEventID')
        if event.core['event_id']!=c.primitive(expected_event_id): raise ValueError('decision event allocation mismatch')
        pairs=((q.qualification_record_ref,record.ref),(q.decision_event_ref,event.ref),
            (r.qualification_id,q.qualification_id),(r.issuer_decision_ref,q.owner_approval_ref),
            (d.qualification_id,q.qualification_id),(d.decision_ticket,q.owner_approval_ref),(d.record_ref,record.ref),
            (d.run_ref,r.run_ref),(d.deployment_ref,r.deployment_ref),(d.effective_from,r.effective_from),
            (d.expires_at,r.expires_at),(d.supporting_evidence_refs,r.supporting_evidence_refs),
            (q.issuer_id,r.issuer_id),(q.variant,r.variant),(q.run_ref,r.run_ref),(q.deployment_ref,r.deployment_ref),
            (q.observer_ref,r.observer_ref),(q.scope_ref,r.service_scope_ref),
            (q.effective_from,r.effective_from),(q.expires_at,r.expires_at))
        if any(x!=y for x,y in pairs): raise ValueError('ticket/record/Run/Deployment binding mismatch')
        if d.decision!='approve': raise ValueError('decision denied')
        if not d.effective_from<=now<d.expires_at or not allocation.core['occurred_at']<=d.decision_at<=now:
            raise ValueError('stale/future decision')
        require(self.evidence.validate(record,d,now),'current evidence/revocation/drift')
        return record,event
