"""Six mandatory, explicitly chained, single-use processing boundaries.

The W1 adapter wires these gates without model I/O here. Upload calls the 3B
ProtectedReceiver (including its durable single-intake claim); all later paths
must present this facade's exact anchored predecessor. No model/network I/O.
A stopped/ended Run is refused explicitly at EVERY boundary and at invocation
consumption. Required live.validate authenticates fence/revocation/drift at EVERY boundary;
envelopes.confirm authenticates measured limits/accounting for the exact input.
The 3B StructuralVerifier performs the thirteen QualificationRecord bindings;
3C TicketAuthority.lookup additionally proves the allocated current decision.
"""
from dataclasses import dataclass
import io
import json
from . import canonical as c, admission as a, isolation
from .rolekeys import require
from .service_spec import GATES, VARIANT, sha, verify_deployed


@dataclass(frozen=True, kw_only=True)
class Envelope:
    source: bytes
    first_report: bytes
    request: bytes
    source_offset: int
    report_offset: int

    def measure(self, spec, scope, stage):
        if any(type(x) is not bytes for x in (self.source, self.first_report, self.request)):
            raise ValueError('full envelope bytes required')
        c.uint(self.source_offset); c.uint(self.report_offset)
        source = scope.inventory[0]
        if (len(self.source) != source.size_bytes or c.source_fingerprint(self.source) != source.source_fingerprint
                or len(self.source) > spec.source_limit or len(self.first_report) > spec.report_limit
                or len(self.request) > spec.request_limit):
            raise ValueError('source/report/request envelope mismatch/limit')
        if (stage == spec.stages[0] and self.first_report) or (stage == spec.stages[1] and not self.first_report):
            raise ValueError('mandatory first-report accounting')
        s, r = self.source_offset, self.report_offset
        content = self.request
        # Measure the exact HTTP entity; offsets refer to its decoded prompt.
        try:
            payload = json.loads(self.request)
        except (ValueError, UnicodeError):
            payload = None
        if isinstance(payload, dict):
            if isinstance(payload.get('prompt'), str) and 'messages' not in payload:
                content = payload['prompt'].encode('utf-8')
            elif ('prompt' not in payload and isinstance(payload.get('messages'), list)
                    and len(payload['messages']) == 1 and isinstance(payload['messages'][0], dict)
                    and payload['messages'][0].get('role') == 'user'
                    and isinstance(payload['messages'][0].get('content'), str)):
                content = payload['messages'][0]['content'].encode('utf-8')
            else:
                raise ValueError('single model prompt required')
        if content[s:s+len(self.source)] != self.source or content[r:r+len(self.first_report)] != self.first_report:
            raise ValueError('request omits full source/first report')
        if self.first_report and not (s+len(self.source) <= r or r+len(self.first_report) <= s):
            raise ValueError('source/report overlap')
        return dict(source_digest=sha(self.source), source_bytes=len(self.source),
            first_report_digest=sha(self.first_report), first_report_bytes=len(self.first_report),
            request_digest=sha(self.request), request_bytes=len(self.request), source_offset=s, report_offset=r)


def validate_upload(variant, qualified_variant, inventory, plans, source):
    """Fixed candidate check, before claiming any Admission or reading intake."""
    if variant != VARIANT or qualified_variant != VARIANT or len(inventory) != 1 or len(plans) != 2:
        raise ValueError('fixed single-upload/two-stage variant required')
    if type(source) is not bytes:
        raise ValueError('strict lossless UTF-8 bytes required')
    try:
        text = source.decode('utf-8', 'strict')
        if text.encode('utf-8', 'strict') != source or source.startswith(b'\xef\xbb\xbf'):
            raise ValueError('strict lossless UTF-8 required')
    except UnicodeError as exc:
        raise ValueError('strict lossless UTF-8 required') from exc
    if not inventory[0].artifact_id.endswith('.sol'):
        raise ValueError('Solidity .sol only')


class ProcessingGates:
    def __init__(self, log, verifier, receiver, tickets, consents, spec, registry,
                 *, deployed, attestations, envelopes, live, permit_lifetime):
        self.log, self.verifier, self.receiver, self.tickets = log, verifier, receiver, tickets
        self.consents, self.spec, self.registry = consents, spec, registry
        self.deployed, self.attestations, self.envelopes, self.live = deployed, attestations, envelopes, live
        c.uint(permit_lifetime)
        if not permit_lifetime:
            raise ValueError('positive permit lifetime required')
        self.lifetime = permit_lifetime
        if consents.log is not log:
            raise ValueError('one processing/consent barrier required')
        receiver.bind_processing(consents)
        log.store.db.execute('CREATE TABLE IF NOT EXISTS stage3d_issued(permit BLOB PRIMARY KEY)')

    def _permit(self, permit):
        if type(permit) is not c.SignedRecord:
            raise ValueError('exact chained gate permit required')
        matches = [(r,b) for r,b in self.log.events('gate-permit') if r == permit]
        if len(matches) != 1 or self.log.store.db.execute(
                'SELECT 1 FROM stage3d_issued WHERE permit=?', (permit.encoded,)).fetchone() is None:
            raise ValueError('unknown/non-durable/unissued gate permit')
        return matches[0][1]

    def _current(self, permit, endpoint, now, *, boundary=None, check_consent=True):
        # Explicit stop enforcement at every boundary and at invocation
        # consumption; never delegated to live.validate or consent currency.
        if self.consents.stopped():
            raise ValueError('stopped/ended Run')
        b = self._permit(permit)
        if not permit.core['occurred_at'] <= now < b['expires_at']:
            raise ValueError('expired/future gate permit')
        verify_deployed(self.spec, self.deployed)
        event = self.verifier.resolve(c.decode_value(c.SealRef, b['admission']), now)
        ap, _, _, _ = self.verifier.verify(event, now=now)
        q = self.verifier.read(ap.qualification, 'Qualification', now)
        rr, dr = self.tickets.lookup(q, now=now)
        if (c.primitive(rr.ref), c.primitive(dr.ref)) != (b['qualification_record'], b['decision']):
            raise ValueError('current invocation qualification mismatch')
        if boundary is not None and b['boundary'] != boundary:
            raise ValueError('wrong gate permit boundary')
        if not permit.core['occurred_at'] <= now < b['expires_at']:
            raise ValueError('expired/future gate permit')
        if self.consents.run.ref != c.decode_value(c.SealRef,b['run']):
            raise ValueError('permit Run mismatch')
        if b['spec_digest'] != self.registry.current_digest() or b['endpoint_digest'] != isolation.verify_endpoint(endpoint,self.spec,self.attestations):
            raise ValueError('permit spec/endpoint mismatch')
        if check_consent:
            current = self.consents.current(stage=b['stage'],scope=c.decode_value(c.SealRef,b['scope']),
                profile=b['profile'],phase='release' if b['boundary']=='release' else 'work',now=now)
            if b['consent'] != c.primitive(current):
                raise ValueError('superseded gate consent')
        require(self.live.validate(b,now), 'current gate fence/lease/revocation/drift')
        self.consents.require_running()
        return b

    def gate(self, boundary, *, admission, stage, scope, profile, envelope, endpoint,
             now, previous=None, observation_ref=None, variant=VARIANT):
        with self.log.serialized():
            try:
                if boundary not in GATES:
                    raise ValueError('unknown processing boundary')
                if self.consents.stopped():
                    raise ValueError('stopped/ended Run')
                if self.registry.current_digest() != self.spec.spec_digest:
                    raise ValueError('superseded installed spec')
                verify_deployed(self.spec,self.deployed)
                ap, ep, cp, declared = self.verifier.verify(admission,now=now)
                q = self.verifier.read(ap.qualification,'Qualification',now)
                rr, decision = self.tickets.lookup(q,now=now)
                if (rr.ref,decision.ref) != (ap.qualification_record_ref,ap.qualification_decision_ref):
                    raise ValueError('exact current ticket decision mismatch')
                if ap.run.ref != self.consents.run.ref or ap.scope.ref != scope or tuple(p.stage_id for p in declared.plans) != self.spec.stages:
                    raise ValueError('stage/scope change requires NEW Run')
                phase = 'release' if boundary == 'release' else 'work'
                consent_ref = self.consents.current(stage=stage,scope=scope,profile=profile,phase=phase,now=now)
                endpoint_digest = isolation.verify_endpoint(endpoint,self.spec,self.attestations)
                qr = self.verifier.read(rr,'QualificationRecord',now)
                if qr.endpoint_ref != endpoint.ref:
                    raise ValueError('qualification endpoint identity mismatch')
                measured = envelope.measure(self.spec,declared,stage)
                require(self.envelopes.confirm(measured,qr.operating_envelope_ref,now), 'authenticated measured envelope')
                b = dict(boundary=boundary,run=c.primitive(ap.run.ref),admission=c.primitive(admission.ref),
                    stage=stage,scope=c.primitive(scope),profile=profile,consent=c.primitive(consent_ref),
                    qualification_record=c.primitive(rr.ref),decision=c.primitive(decision.ref),
                    spec_digest=self.spec.spec_digest,endpoint_digest=endpoint_digest,endpoint=c.primitive(endpoint.ref),
                    envelope=measured,expected_head=c.primitive(self.log.replay()[0]),fence=ep.fence_generation,
                    expires_at=min(now+self.lifetime,q.expires_at),previous=c.primitive(previous.ref) if type(previous) is c.SignedRecord else None,
                    attempt=None,dispatch=None)
                require(self.live.validate(b,now), 'current gate fence/lease/revocation/drift')
                if boundary == 'upload':
                    if stage != self.spec.stages[0]:
                        raise ValueError('upload requires first stage')
                    if previous is not None:
                        raise ValueError('upload cannot reuse predecessor')
                    validate_upload(variant, q.variant, declared.inventory, declared.plans, envelope.source)
                    artifact = declared.inventory[0]
                    self.consents.before_admission(now=now)
                    receipt = self.receiver.receive(admission,source=io.BytesIO(envelope.source),
                        artifact_id=artifact.artifact_id,observation_ref=observation_ref)
                    b['receipt'] = c.primitive(receipt.ref)
                else:
                    prior = self._permit(previous)
                    next_stage = (boundary == 'dispatch' and prior['boundary'] == 'release'
                        and prior['stage'] == self.spec.stages[0] and stage == self.spec.stages[1])
                    if boundary == 'dispatch' and not next_stage and not (
                            prior['boundary'] == 'upload' and prior['stage'] == stage == self.spec.stages[0]):
                        raise ValueError('dispatch stage-boundary mapping mismatch')
                    if not next_stage and prior['boundary'] != GATES[GATES.index(boundary)-1]:
                        raise ValueError('gate skipped/reordered')
                    seeded = [p for _,p in self.log.events('gate-permit')
                        if p.get('previous') == c.primitive(previous.ref)]
                    continuation = boundary == 'dispatch' and bool(seeded)
                    # Upload can seed fresh retries. A first-stage release can
                    # seed exactly one second-stage dispatch; all other
                    # predecessors remain single-use.
                    if seeded and (boundary != 'dispatch' or next_stage):
                        raise ValueError('single-use predecessor already consumed')
                    # A continuation's own fresh stage grant is its authority;
                    # the original upload grant may have been superseded.
                    self._current(previous,endpoint,now,check_consent=not continuation)
                    for key in ('run','admission','scope','profile','spec_digest','endpoint_digest','endpoint'):
                        if prior[key] != b[key]:
                            raise ValueError('chained permit input mismatch: '+key)
                    if boundary != 'dispatch':
                        if prior['stage'] != stage or prior['envelope'] != measured:
                            raise ValueError('chained stage/envelope mismatch')
                        b['attempt'],b['dispatch'] = prior['attempt'],prior['dispatch']
                        b['chain_index'] = prior['chain_index']
                        if 'continuation_of' in prior:
                            b['continuation_of'],b['chain_index'] = prior['continuation_of'],prior['chain_index']
                    else:
                        self.consents.fresh_retry(consent_ref)
                        ids,_ = self.log.allocate(('AttemptID','DispatchID'),now=now)
                        b['attempt'],b['dispatch'] = c.primitive(ids['AttemptID']),c.primitive(ids['DispatchID'])
                        b['chain_index'] = len(seeded) if continuation else 0
                        if continuation:
                            b['continuation_of'] = c.primitive(previous.ref)
                    if boundary == 'acceptance' and not any(p.get('permit') == c.primitive(previous.ref) for _,p in self.log.events('invocation-use')):
                        raise ValueError('invocation not consumed')
                self.consents.require_running()
                permit = self.log.append('gate-permit',b,now=now,expected_head=self.log.replay()[0],
                    guard=self.consents.require_running)
                # Publication is durable AFTER anchor confirmation. If a crash
                # precedes this index commit the event is retained but unusable;
                # owner reconciliation never silently publishes it later.
                self.log.replay()
                self.consents.require_running()
                with self.log.store.transaction():
                    self.log.store.db.execute('INSERT INTO stage3d_issued VALUES(?)', (permit.encoded,))
                return permit
            except ValueError as exc:
                # If history/anchor itself is uncertain, appending a refusal is
                # impossible: fail closed and leave the burned records untouched.
                self.log.append('gate-refusal',dict(boundary=boundary,reason=str(exc),
                    run=c.primitive(self.consents.run.ref)),now=now,expected_head=self.log.replay()[0])
                raise

    def consume_invocation(self, permit, endpoint, *, now):
        with self.log.serialized():
            b = self._current(permit,endpoint,now,boundary='invocation')
            if any(p.get('permit') == c.primitive(permit.ref) for _,p in self.log.events('invocation-use')):
                raise ValueError('invocation permit already consumed')
            self.consents.require_running()
            return self.log.append('invocation-use',dict(permit=c.primitive(permit.ref),run=b['run'],
                attempt=b['attempt'],dispatch=b['dispatch'],endpoint_digest=b['endpoint_digest']),
                now=now,expected_head=self.log.replay()[0],guard=self.consents.require_running).ref
