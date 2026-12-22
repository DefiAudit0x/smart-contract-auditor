"""Synthetic TEST keys and allowlisted ports only; no live service/evidence."""
import unittest
from unittest.mock import patch
from w1.lbs import anchors


class AnchorTests(unittest.TestCase):
    def test_independent_persistence_requires_literal_true(self):
        class Port:
            def persist(self, record): return 1
        with self.assertRaisesRegex(ValueError, 'persistence'):
            anchors.AnchorVerifier(Port()).persist(None)

import tempfile
from dataclasses import replace
from tests import test_lbs_stage3c as f3c
from w1.lbs import canonical as c, recovery as rec, receiver


class Grants(f3c.Grants):
    """TEST allowlist adds only the closed Stage 3D envelope."""
    def authorize(self, ctx, core, created, now, archival):
        if core['record_type'] == 'ProcessingEvent': return self.ok
        return super().authorize(ctx, core, created, now, archival)


class LogAnchors(f3c.TicketAnchors):
    """Exact byte readback and current head; NOT independent storage."""
    def __init__(self, base):
        super().__init__(base)
        self.bytes = {}
    def persist(self, record):
        self.bytes[record.ref] = record.encoded
        self.records.add(record.ref)
        self.head = record.ref
        return self.ok
    def confirm(self, record):
        return self.ok if self.bytes.get(record.ref) == record.encoded else False
    def current_head(self, namespace):
        records = [c.SignedRecord(raw) for raw in self.bytes.values()
                   if c.SignedRecord(raw).core['issuer_namespace'] == namespace]
        if not records:
            return 0, self.base
        record = max(records, key=lambda r: r.core['sequence'])
        return record.core['sequence'], record.ref


class Fixture(f3c.RoleFixture):
    def setUp(self):
        super().setUp()
        self.grants = Grants()
        self.signatures.grants = self.grants
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.la = LogAnchors(self.ref('LedgerEvent'))
        self.store = receiver.ReceiverStore(self.tmp.name + '/local.sqlite', self.la)
        self.addCleanup(self.store.close)
        self.log = rec.EventLog(self.store, self.ctx, self.signatures, self.la)

    def append(self, action='test', data=None):
        return self.log.append(action, data or {'exact': 'bytes'}, now=self.clock,
            expected_head=self.log.replay()[0])


class RecoveryTests(Fixture, unittest.TestCase):
    def test_replay_reopen_preserves_exact_head_and_permit_history(self):
        record = self.append('gate-permit')
        reopened = rec.EventLog(self.store, self.ctx, self.signatures, self.la)
        self.assertEqual(reopened.replay()[0], record.ref)
        self.assertEqual(reopened.events('gate-permit'), ((record, {'exact': 'bytes'}),))

    def test_expected_head_time_and_truncation_fail_closed(self):
        old = self.log.replay()[0]; record = self.append()
        with self.assertRaisesRegex(ValueError, 'stale expected'):
            self.log.append('test', {}, now=20, expected_head=old)
        with self.assertRaisesRegex(ValueError, 'time reversal'):
            self.log.append('test', {}, now=19, expected_head=record.ref)
        self.store.db.execute('DELETE FROM events WHERE digest=?', (record.ref.digest,))
        with self.assertRaisesRegex(ValueError, 'head/index'):
            self.log.replay()

    def test_uncertain_anchor_burns_ids_and_never_automatically_repairs(self):
        with patch.object(self.la, 'persist', return_value=None):
            with self.assertRaisesRegex(ValueError, 'persistence'): self.append()
        self.assertEqual(self.store.db.execute("SELECT n FROM counters WHERE type='ProcessingEventID'").fetchone()[0], 1)
        with self.assertRaisesRegex(ValueError, 'owner reconciliation'): self.log.replay()
        with self.assertRaises(ValueError): self.append()

from w1.lbs import stage_consent as sc


from w1.lbs import service_spec as ss

class SpecTests(Fixture, unittest.TestCase):
    def spec(self):
        component = ss.Component(module='synthetic.handler', version='1', code_digest=ss.sha(b'code'),
            config_hash=ss.sha(b'config'), authority_ref=self.ctx.authority_ref)
        return ss.InstalledServiceSpec(spec_version='lbs-installed-service/v1', intake_route='/test/lbs',
            variant='single-sol', encoding='utf-8-strict-lossless', suffix='.sol', upload_count=1,
            stages=('s1','s2'), handler=component, preparer=component, package=component, configuration=component,
            source_limit=1000, report_limit=1000, request_limit=3000,
            endpoint_urls=('http://127.0.0.1:11434/api/generate','http://127.0.0.1:11434/api/chat'),
            listener='listener-test', process='process-test', namespace='namespace-test', gates=ss.GATES)

    def deployed(self, spec):
        return ss.DeployedIdentity(spec_bytes=spec.spec_bytes, spec_version=spec.spec_version,
            route=spec.intake_route, handler_module=spec.handler.module, handler_version=spec.handler.version,
            handler_bytes=b'code', config_bytes=b'config',
            preparer_bytes=b'code', preparer_config_bytes=b'config',
            package_bytes=b'code', package_config_bytes=b'config',
            configuration_bytes=b'code', configuration_config_bytes=b'config',
            listener=spec.listener, process=spec.process, namespace=spec.namespace)

    def test_deployed_readback_rejects_each_identity_and_byte_mismatch(self):
        spec = self.spec(); deployed = self.deployed(spec)
        self.assertEqual(ss.verify_deployed(spec, deployed), spec.spec_digest)
        for field in deployed.__dataclass_fields__:
            with self.subTest(field=field):
                value = getattr(deployed, field)
                with self.assertRaisesRegex(ValueError, 'differs'):
                    ss.verify_deployed(spec, replace(deployed, **{field: value + (b'x' if type(value) is bytes else 'x')}))
        with self.assertRaisesRegex(ValueError, 'actual deployed'): ss.verify_deployed(spec, '1')

    def test_supersession_is_signed_explicit_and_preserves_old_bytes(self):
        old = self.spec(); original = old.spec_bytes; new = replace(old, spec_version='lbs-installed-service/v2')
        registry = ss.SpecRegistry(self.log, old)
        with self.assertRaisesRegex(ValueError, 'NEW spec'): registry.supersede(old, old, now=20)
        record = registry.supersede(old, new, now=20)
        self.assertEqual(registry.current_digest(), new.spec_digest)
        self.assertEqual(old.spec_bytes, original)
        self.assertEqual(self.log.read(record).bindings['old_digest'], old.spec_digest)
        with self.assertRaises(ValueError): registry.supersede(old, new, now=20)

from w1.lbs import isolation as iso

class Attestations:
    """Synthetic allowlist, not a machine probe."""
    def listener(self, ep, spec): return True
    def process(self, ep, spec): return True
    def namespace(self, ep, spec): return True

class IsolationTests(Fixture, unittest.TestCase):
    spec = SpecTests.spec
    def endpoint(self):
        return iso.Endpoint(ref=self.ref('EndpointIdentity'), configured_url='http://127.0.0.1:11434/api/generate',
            requested_destination='127.0.0.1:11434', actual_peer='127.0.0.1:11434',
            proxy_enabled=False, redirect_enabled=False, listener='listener-test', process='process-test', namespace='namespace-test')

    def test_each_nonloopback_proxy_redirect_and_identity_fails_closed(self):
        spec = self.spec(); endpoint = self.endpoint()
        self.assertEqual(iso.verify_endpoint(endpoint, spec, Attestations()), endpoint.digest)
        changes = [('configured_url', v) for v in ('http://localhost:11434/api/generate',
            'https://127.0.0.1:11434/api/generate', 'http://127.0.0.1:1/api/generate',
            'http://127.0.0.2:11434/api/generate', 'http://127.0.0.1:11434/api/generate?x=1',
            'http://user@127.0.0.1:11434/api/generate')]
        changes += [('requested_destination','localhost:11434'), ('actual_peer','10.0.0.1:11434'),
            ('proxy_enabled',True), ('redirect_enabled',True), ('listener','other'), ('process','other'), ('namespace','other')]
        for field, value in changes:
            with self.subTest(field=field, value=value):
                with self.assertRaisesRegex(ValueError, 'numeric loopback'):
                    iso.verify_endpoint(replace(endpoint, **{field:value}), spec, Attestations())

    def test_listener_process_namespace_ports_require_literal_true(self):
        for method in ('listener','process','namespace'):
            for value in (False, None, 1):
                with self.subTest(port=method, value=value):
                    port = Attestations()
                    with patch.object(port, method, return_value=value):
                        with self.assertRaisesRegex(ValueError, 'attestation'):
                            iso.verify_endpoint(self.endpoint(), self.spec(), port)

from w1.lbs import gates
class EnvelopeTests(unittest.TestCase):
    def test_full_source_request_bytes_are_required(self):
        from types import SimpleNamespace
        spec=SimpleNamespace(source_limit=10, report_limit=10, request_limit=20, stages=('s1','s2'))
        scope=SimpleNamespace(inventory=(SimpleNamespace(size_bytes=3,source_fingerprint=c.source_fingerprint(b'abc')),))
        good=gates.Envelope(source=b'abc', first_report=b'def', request=b'abc|def',source_offset=0,report_offset=4)
        self.assertEqual(good.measure(spec,scope,'s2')['request_bytes'],7)
        for field,value in (('source',b'ab'),('first_report',b''),('request',b'abc'),('report_offset',0),('source_offset',2)):
            with self.subTest(field=field):
                with self.assertRaises(ValueError): replace(good,**{field:value}).measure(spec,scope,'s2')

from w1.lbs import boundary
class BoundaryTests(Fixture, unittest.TestCase):
    def test_runtime_boundary_recomputes_commitment_and_never_returns_text(self):
        spec=SpecTests.spec(self); deployed=SpecTests.deployed(self,spec)
        checker=boundary.RuntimeBoundary(self.log,spec)
        ref=checker.check(deployed,now=20)
        record=self.log.events('runtime-boundary')[0][0]
        self.assertEqual(checker.recompute(record,deployed),ref)
        self.assertIs(type(ref),c.SealRef)
        with self.assertRaises(ValueError): checker.recompute(record,replace(deployed,handler_bytes=b'changed'))

from tests import test_lbs_stage3b as f3b
from tests import test_lbs_stage2c as f2c
from w1.lbs import admission as adm, rolekeys as rk, ed25519 as ed

class Owner:
    """Explicit TEST owner allowlist. No authority is provisioned."""
    ok=True
    def authorize(self, ctx, actor, run, action):
        return self.ok if actor == 'TEST-owner' else False

class DisclosureBridge:
    """Allowlist exact Phase 2 fixture seals to this synthetic Stage 3 Run.

    The schemas use distinct Run representations. This TEST port explicitly
    supplies their authenticated mapping; production mapping remains external.
    """
    def __init__(self, work, release): self.allowed={work.integrity_digest,release.integrity_digest}
    def validate(self, disclosure, run, scope, terms, profile, now):
        return disclosure.integrity_digest in self.allowed and profile == 'limited-test'

class Outcomes:
    def confirm(self, run, outcome, evidence, now):
        return evidence == 'TEST-evidence:'+outcome

class Envelopes:
    ok=True
    def confirm(self, measured, ref, now): return self.ok

class GateLive:
    ok=True
    def validate(self, bindings, now): return self.ok

class GateFixture(Fixture):
    spec=SpecTests.spec
    deployed=SpecTests.deployed
    endpoint=IsolationTests.endpoint

    def setUp(self):
        super().setUp()
        self.b=f3b.Stage3BTests(); self.b.setUp(); self.addCleanup(self.b.doCleanups)
        self.tc=f3c.TicketTests(); self.tc.setUp(); self.addCleanup(self.tc.doCleanups)
        # Separate root-authenticated Admission role; q counter namespace is not
        # duplicated into the processing ledger.
        self.ns_a='lbs:'+self.pin+':admission:test'
        seed=b'A'*32
        role=rk.RoleKeyEvent(role='admission',role_key_id='a',public_key_ed25519=ed.public_key(seed).hex(),
            valid_from=10,valid_until=100,overlap_until=90,action='activate',prior_role_event_ref=None,reason_ref=None)
        rootctx=rk.RootContext(issuer_namespace=self.ns_a,role_key_id='TEST-root',authority_ref=None,policy_digest='a'*64)
        re=rk.issue_role(role,rootctx,self.root,event=dict(event_id=c.IDRef(record_type='RoleKeyEventID',issuer_namespace=self.ns_a,
            value='rolekeyeventid:1'),occurred_at=10,sequence=1,previous_head_ref=None))
        self.history.append(re)
        self.ctx_a=c.SigningContext(issuer_namespace=self.ns_a,role_key_id='a',authority_ref=replace(self.ctx.authority_ref,issuer_namespace=self.ns_a),policy_digest='a'*64)
        self.signatures.secrets['a']=seed
        self.log=rec.EventLog(self.store,self.ctx_a,self.signatures,self.la)
        # Use actual 3C reservation, record, and decision APIs with the 3B Run.
        qid,ticket,_=self.tc.authority.reserve(now=20)
        old=self.b.verifier.read(self.b.ap.qualification,'Qualification',20)
        oldqr=self.b.verifier.read(self.b.ev.resolve(self.b.ap.qualification_record_ref,20),'QualificationRecord',20)
        qr=replace(oldqr,qualification_id=qid,qualification_ref=qid,issuer_decision_ref=ticket,effective_from=20,expires_at=70)
        rr=self.tc.authority.prepare(qr,now=20)
        dr=self.tc.authority.decide(qid,ticket,registration_ref=self.b.registration.ref,decision='approve',now=20)
        q=replace(old,qualification_id=qid,qualification_ref=qid,owner_approval_ref=ticket,
            qualification_record_ref=rr.ref,decision_event_ref=dr.ref,effective_from=20,expires_at=70)
        qrec=adm.issue(q,self.tc.ctx,self.tc.signatures)
        for r in (rr,dr,qrec): self.b.add_record(r)
        # Existing source-free fixture bytes keep their original signatures.
        mixed=f3c.MixedTestSignatures(self.tc.signatures)
        self.b.verifier.signatures=mixed
        original_auth=self.b.ev.authenticate
        self.b.ev.authenticate=lambda r,now: self.tc.ctx if r.ref.issuer_namespace==self.tc.ns else original_auth(r,now)
        self.b.ap=replace(self.b.ap,qualification=qrec,qualification_record_ref=rr.ref,qualification_decision_ref=dr.ref)
        self.b.admission=self.b.add(self.b.ap)
        self.b.set_event(replace(self.b.ep,admission_ref=self.b.admission.ref,qualification_record_ref=rr.ref,qualification_decision_ref=dr.ref))
        self.specification=replace(self.spec(),stages=tuple(p.stage_id for p in self.b.scope_payload().plans))
        self.epoint=replace(self.endpoint(),ref=oldqr.endpoint_ref)
        self.terms=self.b.ev.resolve(self.b.scope_payload().prework_ref,20)
        phase2=f2c.Fixture()
        self.work,self.release=phase2.work,phase2.final
        self.owner=Owner()
        self.consents=sc.StageConsent(self.log,self.b.run,self.b.scope,self.terms,profile='limited-test',
            owner=self.owner,disclosures=DisclosureBridge(self.work,self.release),outcomes=Outcomes())
        self.registry=ss.SpecRegistry(self.log,self.specification)
        self.envelopes=Envelopes(); self.live=GateLive()
        self.gates=gates.ProcessingGates(self.log,self.b.verifier,self.b.receiver,self.tc.authority,
            self.consents,self.specification,self.registry,deployed=self.deployed(self.specification),
            attestations=Attestations(),envelopes=self.envelopes,live=self.live,permit_lifetime=10)
        self.stage=self.specification.stages[0]
        self.env=gates.Envelope(source=self.b.data,first_report=b'',request=self.b.data,source_offset=0,report_offset=0)
        self.grant_all()

    def grant(self, stage=None, phase='work', decision='grant', **changes):
        args=dict(stage=stage or self.stage,scope=self.b.scope.ref,profile='limited-test',phase=phase,decision=decision,
            disclosure=self.work if phase=='work' else self.release,actor='TEST-owner',expires_at=60,now=20)
        args.update(changes)
        return self.consents.decide(**args)

    def grant_all(self):
        for stage in self.specification.stages: self.grant(stage)

    def gate(self, name, previous=None, **changes):
        args=dict(admission=self.b.event,stage=self.stage,scope=self.b.scope.ref,profile='limited-test',envelope=self.env,
            endpoint=self.epoint,now=20,previous=previous,observation_ref=self.b.live.expected_observation)
        args.update(changes)
        return self.gates.gate(name,**args)

    def invocation(self):
        p=None
        for name in ('upload','dispatch','preparation','invocation'): p=self.gate(name,p)
        return p

class GateTests(GateFixture,unittest.TestCase):
    def test_all_six_boundaries_chain_and_release_requires_separate_consent(self):
        p=self.invocation()
        with self.assertRaisesRegex(ValueError,'exact chained'):
            iso.model_access(self.gates,None,self.epoint,now=20)
        iso.model_access(self.gates,p,self.epoint,now=20)
        with self.assertRaisesRegex(ValueError,'already consumed'):
            iso.model_access(self.gates,p,self.epoint,now=20)
        accepted=self.gate('acceptance',p)
        with self.assertRaisesRegex(ValueError,'missing stage consent'): self.gate('release',accepted)
        self.grant(phase='release')
        released=self.gate('release',accepted)
        self.assertEqual(self.log.read(released).bindings['spec_digest'],self.specification.spec_digest)
        self.assertEqual([b['boundary'] for _,b in self.log.events('gate-permit')],list(ss.GATES))
        with self.assertRaisesRegex(ValueError,'second intake'): self.gate('upload')

    def test_missing_or_reordered_predecessors_fail_every_boundary(self):
        for name in ss.GATES[1:]:
            with self.subTest(boundary=name):
                with self.assertRaises(ValueError): self.gate(name)
        upload=self.gate('upload')
        with self.assertRaisesRegex(ValueError,'skipped/reordered'): self.gate('invocation',upload)
        self.gate('dispatch',upload)
        with self.assertRaisesRegex(ValueError,'FRESH'): self.gate('dispatch',upload)

    def test_stop_first_prevents_handoff_and_records_all_local_controls(self):
        p=self.invocation(); transport=boundary.TransportHandoff(self.gates,'TEST-inbox')
        stop=self.consents.emergency_stop(actor='TEST-owner',now=20)
        bindings=self.log.read(stop).bindings
        for field in ('pending_cancel_required','worker_lease_revoke_required',
                'model_access_block_required','inflight_stop_requested'):
            self.assertIs(bindings[field],True)
        for field in ('pending_cancelled','worker_lease_revoked','model_access_blocked'):
            self.assertNotIn(field,bindings)
        self.assertEqual(bindings['outcome'],'indeterminate')
        with self.assertRaisesRegex(ValueError,'stopped/ended'):
            transport.transfer(p,self.epoint,self.env.request,now=20)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM stage3d_inbox').fetchone()[0],0)

    def test_handoff_first_is_actual_durable_local_transfer_and_stop_does_not_rewrite_it(self):
        p=self.invocation(); transport=boundary.TransportHandoff(self.gates,'TEST-inbox')
        ref=transport.transfer(p,self.epoint,self.env.request,now=20)
        record=self.log.events('transport-handoff')[0][0]
        self.consents.emergency_stop(actor='TEST-owner',now=20)
        self.assertEqual(transport.confirm(record),ref)
        self.assertEqual(self.store.db.execute('SELECT request FROM stage3d_inbox').fetchone()[0],self.env.request)
        with self.assertRaises(ValueError): transport.transfer(p,self.epoint,self.env.request,now=20)

class ConsentTests(GateFixture,unittest.TestCase):
    def test_withdrawal_deny_fresh_grant_and_run_end_are_append_only(self):
        granted=self.grant()
        withdrawn=self.grant(decision='withdraw',withdrawal_of=granted.ref)
        with self.assertRaisesRegex(ValueError,'withdrawn'): self.consents.before_admission(now=20)
        self.grant(decision='deny')
        with self.assertRaisesRegex(ValueError,'denied'): self.gate('upload')
        fresh=self.grant()
        self.assertNotEqual(fresh.ref,granted.ref)
        self.assertEqual(self.consents.current(stage=self.stage,scope=self.b.scope.ref,profile='limited-test',phase='work',now=20),fresh.ref)
        self.assertEqual(self.log.read(withdrawn).bindings['withdrawal_of'],c.primitive(granted.ref))
        self.consents.end(actor='TEST-owner',now=20)
        with self.assertRaisesRegex(ValueError,'ended'): self.gate('upload')
        with self.assertRaisesRegex(ValueError,'ended'): self.grant()

    def test_expired_future_wrong_stage_scope_profile_actor_and_disclosure_are_refused(self):
        for changes,reason in (({'stage':'extra'},'NEW Run'),({'scope':self.ref('Scope')},'NEW Run'),
            ({'profile':'other'},'NEW Run'),({'actor':'other'},'owner'),({'expires_at':20},'expiry'),
            ({'disclosure':self.release},'Disclosure'),({'dimensions':('source-submission-scope',)},'scope AND profile')):
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(ValueError,reason): self.grant(**changes)
        with self.assertRaisesRegex(ValueError,'exact prior grant'):
            self.grant(decision='withdraw',withdrawal_of=self.ref('ConsentDecision'))
        self.owner.ok=False
        with self.assertRaisesRegex(ValueError,'current owner'): self.consents.before_admission(now=20)
        self.owner.ok=True
        with self.assertRaisesRegex(ValueError,'expired'): self.consents.before_admission(now=60)
        with self.assertRaisesRegex(ValueError,'clock rollback'): self.consents.before_admission(now=19)

    def test_stop_never_claims_cancelled_without_correlated_evidence(self):
        for outcome in ('cancelled','confirmed cancelled','confirmed completed'):
            with self.subTest(outcome=outcome):
                with self.assertRaises(ValueError): self.consents.emergency_stop(actor='TEST-owner',now=20,outcome=outcome)
        stop=self.consents.emergency_stop(actor='TEST-owner',now=20,outcome='confirmed completed',
            evidence='TEST-evidence:confirmed completed')
        self.assertEqual(self.log.read(stop).bindings['outcome'],'confirmed completed')
        self.assertTrue(self.consents.stopped())
        with self.assertRaisesRegex(ValueError,'stopped'): self.grant()

    def test_retry_authorization_must_be_fresh_and_allocated_attempts_never_repeat(self):
        upload=self.gate('upload'); dispatched=self.gate('dispatch',upload)
        old=self.log.read(dispatched).bindings
        with self.assertRaisesRegex(ValueError,'FRESH'):
            self.consents.fresh_retry(c.decode_value(c.SealRef,old['consent']))
        fresh=self.grant()
        self.consents.fresh_retry(fresh.ref)
        ids,_=self.log.allocate(('AttemptID','DispatchID'),now=20)
        self.assertNotEqual(c.primitive(ids['AttemptID']),old['attempt'])
        self.assertNotEqual(c.primitive(ids['DispatchID']),old['dispatch'])
        retried=self.gate('dispatch',upload)
        retry=self.log.read(retried).bindings
        self.assertEqual(retry['consent'],c.primitive(fresh.ref))
        self.assertNotEqual(retry['attempt'],old['attempt'])
        self.assertNotEqual(retry['dispatch'],old['dispatch'])
        self.assertEqual(retry['chain_index'],1)
        with self.assertRaisesRegex(ValueError,'second intake'): self.gate('upload')

class ContinuationTests(GateFixture,unittest.TestCase):
    def finish_chain(self, dispatch, **changes):
        permits=[dispatch]
        for name in ('preparation','invocation','acceptance','release'):
            if name=='acceptance':
                iso.model_access(self.gates,permits[-1],self.epoint,now=20)
            if name=='release': self.grant(stage=changes.get('stage'),phase='release')
            permits.append(self.gate(name,permits[-1],**changes))
        return permits

    def initial_chain(self):
        upload=self.gate('upload')
        return upload,self.finish_chain(self.gate('dispatch',upload))

    def assert_chain(self, permits, upload, index, stage):
        dispatch=self.log.read(permits[0]).bindings
        for i,permit in enumerate(permits):
            with self.subTest(boundary=ss.GATES[i+1],chain=index):
                b=self.log.read(permit).bindings
                self.assertEqual(b['boundary'],ss.GATES[i+1])
                self.assertEqual(b['stage'],stage)
                self.assertEqual(b['chain_index'],index)
                if index:
                    self.assertEqual(b['continuation_of'],c.primitive(upload.ref))
                else:
                    self.assertNotIn('continuation_of',b)
                self.assertEqual(b['attempt'],dispatch['attempt'])
                self.assertEqual(b['dispatch'],dispatch['dispatch'])
                self.assertEqual(b['previous'],c.primitive((upload if i==0 else permits[i-1]).ref))

    def test_second_stage_completes_under_one_admission_with_fresh_ids_and_chain_index(self):
        upload,initial=self.initial_chain()
        stage=self.specification.stages[1]
        env=replace(self.env,first_report=b'TEST-stage-zero-report',
            request=self.b.data+b'TEST-stage-zero-report',report_offset=len(self.b.data))
        consent=self.consents.current(stage=stage,scope=self.b.scope.ref,profile='limited-test',phase='work',now=20)
        with patch.object(self.b.receiver,'receive',wraps=self.b.receiver.receive) as intake:
            chain=self.finish_chain(self.gate('dispatch',initial[-1],stage=stage,envelope=env),stage=stage,envelope=env)
        intake.assert_not_called()
        self.assert_chain(chain,initial[-1],0,stage)
        old=self.log.read(initial[0]).bindings; new=self.log.read(chain[0]).bindings
        self.assertEqual(old['chain_index'],0)
        self.assertEqual(new['consent'],c.primitive(consent))
        for key in ('attempt','dispatch'): self.assertNotEqual(old[key],new[key])
        self.assertEqual(len(self.log.events('gate-permit')),11)
        self.assertEqual(sum(b['boundary']=='upload' for _,b in self.log.events('gate-permit')),1)
        with self.assertRaisesRegex(ValueError,'second intake'): self.gate('upload')

    def test_same_run_retry_completes_with_new_signed_grant_and_never_reuses_ids(self):
        upload,initial=self.initial_chain()
        original=self.log.read(initial[0]).bindings
        for index in (1,2):
            grant=self.grant()
            chain=self.finish_chain(self.gate('dispatch',upload))
            self.assert_chain(chain,upload,index,self.stage)
            self.assertEqual(self.log.read(chain[0]).bindings['consent'],c.primitive(grant.ref))
        dispatches=[b for _,b in self.log.events('gate-permit') if b['boundary']=='dispatch']
        for key in ('attempt','dispatch'):
            self.assertEqual(len({c.canonical_json(b[key]) for b in dispatches}),3)
            self.assertEqual(dispatches[0][key],original[key])

    def test_continuation_rejects_used_consent_via_fresh_retry(self):
        upload,_=self.initial_chain()
        count=len(self.log.events('gate-permit'))
        with patch.object(self.consents,'fresh_retry',wraps=self.consents.fresh_retry) as fresh:
            with self.assertRaisesRegex(ValueError,'FRESH signed authorization'): self.gate('dispatch',upload)
        fresh.assert_called_once()
        self.assertEqual(len(self.log.events('gate-permit')),count)
        self.assertIn('FRESH',self.log.events('gate-refusal')[-1][1]['reason'])

    def test_continuation_rejects_stage_without_current_fresh_consent(self):
        upload,_=self.initial_chain()
        self.grant(self.specification.stages[1],decision='deny')
        with self.assertRaisesRegex(ValueError,'denied/withdrawn/expired consent'):
            self.gate('dispatch',upload,stage=self.specification.stages[1])

    def test_dispatch_and_preparation_predecessors_remain_single_use(self):
        upload,_=self.initial_chain(); self.grant()
        dispatch=self.gate('dispatch',upload)
        preparation=self.gate('preparation',dispatch)
        with self.assertRaisesRegex(ValueError,'single-use predecessor'): self.gate('preparation',dispatch)
        self.gate('invocation',preparation)
        with self.assertRaisesRegex(ValueError,'single-use predecessor'): self.gate('invocation',preparation)

    def test_continuation_rejects_stage_scope_or_profile_change_requiring_new_run(self):
        upload,_=self.initial_chain(); self.grant()
        for changes in ({'stage':'outside-roster'},{'scope':self.ref('Scope')},{'profile':'different'}):
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(ValueError,'NEW Run'): self.gate('dispatch',upload,**changes)

    def test_emergency_stop_blocks_continuation_dispatch_and_active_chain(self):
        upload,_=self.initial_chain(); self.grant()
        dispatch=self.gate('dispatch',upload)
        self.consents.emergency_stop(actor='TEST-owner',now=20)
        for name,previous in (('dispatch',upload),('preparation',dispatch)):
            with self.subTest(boundary=name):
                with self.assertRaisesRegex(ValueError,'stopped/ended'): self.gate(name,previous)

    def test_continuation_uses_own_consent_after_original_upload_grant_withdrawal(self):
        upload,initial=self.initial_chain()
        old=self.log.read(upload).bindings
        self.grant(decision='withdraw',withdrawal_of=c.decode_value(c.SealRef,old['consent']))
        stage=self.specification.stages[1]
        env=replace(self.env,first_report=b'report',request=self.b.data+b'report',report_offset=len(self.b.data))
        chain=self.finish_chain(self.gate('dispatch',initial[-1],stage=stage,envelope=env),stage=stage,envelope=env)
        self.assert_chain(chain,initial[-1],0,stage)

    def test_initial_dispatch_still_requires_original_upload_consent_current(self):
        upload=self.gate('upload'); self.grant()
        with self.assertRaisesRegex(ValueError,'superseded gate consent'): self.gate('dispatch',upload)

    def test_continuation_rechecks_upload_durability_and_live_fence(self):
        upload,_=self.initial_chain(); self.grant()
        count=len(self.log.events('gate-permit'))
        original=self.live.validate
        def reject_upload(bindings,now):
            return False if bindings['boundary']=='upload' else original(bindings,now)
        with patch.object(self.live,'validate',side_effect=reject_upload):
            with self.assertRaisesRegex(ValueError,'fence/lease/revocation/drift'): self.gate('dispatch',upload)
        self.store.db.execute('DELETE FROM stage3d_issued WHERE permit=?',(upload.encoded,))
        with self.assertRaisesRegex(ValueError,'unissued'): self.gate('dispatch',upload)
        self.assertEqual(len(self.log.events('gate-permit')),count)

    def test_continuation_requires_its_own_exact_stage_envelope_and_consumed_invocation(self):
        upload,_=self.initial_chain(); self.grant()
        dispatch=self.gate('dispatch',upload)
        with self.assertRaisesRegex(ValueError,'chained stage/envelope mismatch'):
            self.gate('preparation',dispatch,envelope=replace(self.env,request=self.b.data+b'changed'))
        preparation=self.gate('preparation',dispatch)
        invocation=self.gate('invocation',preparation)
        with self.assertRaisesRegex(ValueError,'invocation not consumed'): self.gate('acceptance',invocation)
        iso.model_access(self.gates,invocation,self.epoint,now=20)
        with self.assertRaisesRegex(ValueError,'already consumed'):
            iso.model_access(self.gates,invocation,self.epoint,now=20)
        acceptance=self.gate('acceptance',invocation)
        self.grant(phase='release',decision='deny')
        with self.assertRaisesRegex(ValueError,'denied'): self.gate('release',acceptance)
        self.grant(phase='release'); self.gate('release',acceptance)

class GateFailureTests(GateFixture,unittest.TestCase):
    def test_each_gate_rechecks_committed_admission_qualification_consent_envelope_and_live_state(self):
        # Reach each predecessor with valid authenticated inputs, then break one
        # dependency at a time. Every failure must leave gate-permit count fixed.
        previous=None
        for name in ss.GATES:
            if name=='release': self.grant(phase='release')
            if name=='acceptance': iso.model_access(self.gates,previous,self.epoint,now=20)
            for target,attribute,value,reason in (
                (self.b.ev,'committed_result',False,'committed Admission'),
                (self.tc.te,'ok',False,'current evidence'),
                (self.owner,'ok',False,'current owner'),
                (self.envelopes,'ok',1,'measured envelope'),
                (self.live,'ok',False,'fence/lease')):
                with self.subTest(boundary=name,dependency=attribute,reason=reason):
                    count=len(self.log.events('gate-permit'))
                    with patch.object(target,attribute,value):
                        with self.assertRaisesRegex(ValueError,reason): self.gate(name,previous)
                    self.assertEqual(len(self.log.events('gate-permit')),count)
                    self.assertIn(reason,self.log.events('gate-refusal')[-1][1]['reason'])
            previous=self.gate(name,previous)

    def test_fixed_upload_variant_suffix_utf8_and_stage_count_fail_closed(self):
        with self.assertRaisesRegex(ValueError,'fixed single-upload'): self.gate('upload',variant='multi-upload')
        scope=self.b.scope_payload()
        cases = (
            ('multi', 'single-sol', scope.inventory, scope.plans, self.b.data, 'fixed'),
            ('single-sol', 'other', scope.inventory, scope.plans, self.b.data, 'fixed'),
            ('single-sol', 'single-sol', scope.inventory*2, scope.plans, self.b.data, 'fixed'),
            ('single-sol', 'single-sol', scope.inventory, scope.plans[:1], self.b.data, 'two-stage'),
            ('single-sol', 'single-sol', (replace(scope.inventory[0],artifact_id='Fixture.txt'),), scope.plans, self.b.data, 'Solidity'),
            ('single-sol', 'single-sol', scope.inventory, scope.plans, b'\xff', 'UTF-8'),
            ('single-sol', 'single-sol', scope.inventory, scope.plans, b'\xef\xbb\xbfcontract X {}', 'UTF-8'))
        for variant, qualified, inventory, plans, source, reason in cases:
            with self.subTest(reason=reason,variant=variant,source=source):
                with self.assertRaisesRegex(ValueError,reason):
                    gates.validate_upload(variant,qualified,inventory,plans,source)

    def test_invocation_expiry_endpoint_drift_and_revocation_fail_closed(self):
        permit=self.invocation()
        for now in (19,30):
            with self.subTest(now=now):
                with self.assertRaisesRegex(ValueError,'expired/future'):
                    iso.model_access(self.gates,permit,self.epoint,now=now)
        with self.assertRaisesRegex(ValueError,'loopback'):
            iso.model_access(self.gates,permit,replace(self.epoint,actual_peer='10.0.0.1:11434'),now=20)
        self.grant(decision='deny')
        with self.assertRaisesRegex(ValueError,'denied'):
            iso.model_access(self.gates,permit,self.epoint,now=20)

    def test_handoff_requires_actual_transfer_and_anchor_before_exposing_acceptance(self):
        permit=self.invocation(); transport=boundary.TransportHandoff(self.gates,'TEST-inbox')
        with self.assertRaisesRegex(ValueError,'exact request'): transport.transfer(permit,self.epoint,b'wrong',now=20)
        original=self.la.persist
        def fail_handoff(record):
            if record.ref.record_type=='ProcessingEvent' and self.log.read(record).action=='transport-handoff':
                return None
            return original(record)
        with patch.object(self.la,'persist',side_effect=fail_handoff):
            with self.assertRaisesRegex(ValueError,'persistence'):
                transport.transfer(permit,self.epoint,self.env.request,now=20)
        row=self.store.db.execute('SELECT event FROM stage3d_inbox').fetchone()
        self.assertIsNotNone(row)  # locally durable, NEVER exposed as accepted
        with self.assertRaisesRegex(ValueError,'owner reconciliation'): transport.confirm(c.SignedRecord(row[0]))

class RecoveryFailureTests(Fixture,unittest.TestCase):
    def test_every_anchor_port_rejects_false_none_and_integer_one(self):
        record=self.append()
        for method in ('confirm','confirm_ledger'):
            for value in (False,None,1):
                with self.subTest(port=method,value=value):
                    with patch.object(self.la,method,return_value=value):
                        with self.assertRaises(ValueError):
                            self.log._replay()
        verifier=anchors.AnchorVerifier(self.la)
        with self.assertRaisesRegex(ValueError,'head mismatch'): verifier.verify(record,self.ns,self.ref('LedgerEvent','e'))
        self.la.head=self.ref('LedgerEvent','e')
        with self.assertRaisesRegex(ValueError,'current independent'): verifier.verify(record,self.ns,record.ref)

    def test_blob_anchor_binds_exact_bytes_digest_size_and_literal_true(self):
        data=b'blob'; ref=c.BlobRef(record_type='TestBlob',issuer_namespace=self.ns,digest=c.blob_digest('TestBlob',data),size_bytes=4)
        class Port:
            def confirm_blob(self, reference, raw): return True if (reference,raw)==(ref,data) else False
        port=Port(); verifier=anchors.AnchorVerifier(port)
        verifier.blob(ref,data)
        for reference,raw in ((ref,b'other'),(replace(ref,digest='0'*64),data),(replace(ref,size_bytes=5),data)):
            with self.subTest(reference=reference,raw=raw):
                with self.assertRaisesRegex(ValueError,'digest/size'): verifier.blob(reference,raw)
        for value in (False,None,1):
            with self.subTest(value=value):
                with patch.object(port,'confirm_blob',return_value=value):
                    with self.assertRaisesRegex(ValueError,'blob readback'): verifier.blob(ref,data)

    def test_signature_seal_sequence_time_and_counter_rollback_are_detected(self):
        record=self.append()
        env=record.envelope; env['signature']['value']='0'*128
        env['seal']['digest']=c.seal_digest(env['core'],env['signature'])
        with self.assertRaisesRegex(ValueError,'Ed25519 verification'):
            self.log.read(c.SignedRecord(c.canonical_json(env)))
        env=record.envelope; env['seal']['digest']='0'*64
        with self.assertRaisesRegex(ValueError,'seal mismatch'): self.log.read(c.SignedRecord(c.canonical_json(env)))
        self.store.db.execute("UPDATE counters SET n=0 WHERE type='ProcessingEventID'")
        with self.assertRaisesRegex(ValueError,'counter rollback'): self.log.replay()

    def test_owner_root_reconciliation_is_explicit_signed_scoped_and_append_only(self):
        ids,allocation=self.log.allocate(('ReconciliationEventID',),now=20)
        before=self.log.replay()[0]
        payload=rec.ReconciliationEvent(from_head=before,new_head=before,evidence_refs=(self.ref('AnchorEvidence'),))
        core=rk._core(payload,self.ctx,dict(event_id=ids['ReconciliationEventID'],occurred_at=20,
            sequence=allocation.core['sequence']+1,previous_head_ref=before),True)
        record=rk._envelope(core,ed.sign(self.root,c.signature_input(core)))
        class OwnerPort:
            def authorize(_,history,ctx,p,co):
                return history.pin==self.pin and ctx==self.ctx and p==payload
            def confirm_reconciliation(_,history,p,records):
                return p.new_head==records[-1].ref and records[-1]==allocation
        with self.assertRaisesRegex(ValueError,'owner reconciliation authority'): self.log.reconcile(record,expected_head=before)
        self.log.owner=OwnerPort()
        bad=rk._envelope(core,ed.sign(self.seed,c.signature_input(core)))
        with self.assertRaisesRegex(ValueError,'Ed25519 verification'): self.log.reconcile(bad,expected_head=before)
        with self.assertRaisesRegex(ValueError,'old/new head'): self.log.reconcile(record,expected_head=self.ref('LedgerEvent','e'))
        result=self.log.reconcile(record,expected_head=before)
        self.assertEqual(result,record.ref)
        self.assertEqual(self.log.replay()[0],record.ref)
        self.assertEqual(self.log.replay()[1][-2][0],allocation)
        with self.assertRaises(ValueError): self.log.reconcile(record,expected_head=before)

class AdditionalRecoveryTests(Fixture,unittest.TestCase):
    def test_signed_gap_time_reversal_wrong_previous_and_reordering_are_rejected(self):
        first=self.append()
        second=self.append()
        original=second.encoded
        for field,value,reason in (('sequence',99,'sequence/head'),
            ('previous_head_ref',c.primitive(self.ref('LedgerEvent','e')),'sequence/head'),
            ('occurred_at',19,'time reversal')):
            with self.subTest(field=field):
                core=second.core; core[field]=value
                # Construct a correctly signed adversarial historical event,
                # avoiding a signature failure that would hide the chain rule.
                if field=='occurred_at':
                    raw=ed.sign(self.seed,c.signature_input(core))
                else:
                    raw=self.signatures.sign(self.ctx,c.signature_input(core))
                corrupt=rk._envelope(core,raw)
                self.store.db.execute('UPDATE events SET encoded=? WHERE digest=?',(corrupt.encoded,second.ref.digest))
                with self.assertRaisesRegex(ValueError,reason): self.log._replay()
                self.store.db.execute('UPDATE events SET encoded=? WHERE digest=?',(original,second.ref.digest))
        rows=self.store.db.execute('SELECT digest,encoded FROM events ORDER BY rowid').fetchall()
        self.store.db.execute('DELETE FROM events')
        for row in reversed(rows): self.store.db.execute('INSERT INTO events VALUES(?,?)',row)
        with self.assertRaisesRegex(ValueError,'sequence/head'): self.log.replay()

    def test_anchor_repair_alone_never_clears_uncertainty_after_restart(self):
        ids,allocation=self.log.allocate(('ReconciliationEventID',),now=20)
        with patch.object(self.la,'persist',return_value=None):
            with self.assertRaises(ValueError): self.append()
        rows=[c.SignedRecord(row[0]) for row in self.store.db.execute('SELECT encoded FROM events ORDER BY rowid')]
        for record in rows: self.la.persist(record)
        reopened=rec.EventLog(self.store,self.ctx,self.signatures,self.la)
        with self.assertRaisesRegex(ValueError,'owner reconciliation'): reopened.replay()
        head=rows[-1].ref
        payload=rec.ReconciliationEvent(from_head=allocation.ref,new_head=head,evidence_refs=(self.ref('AnchorEvidence'),))
        core=rk._core(payload,self.ctx,dict(event_id=ids['ReconciliationEventID'],occurred_at=20,
            sequence=rows[-1].core['sequence']+1,previous_head_ref=head),True)
        signed=rk._envelope(core,ed.sign(self.root,c.signature_input(core)))
        class OwnerPort:
            def authorize(_,history,ctx,p,co): return ctx==self.ctx and p==payload and history.pin==self.pin
            def confirm_reconciliation(_,history,p,records): return tuple(records)==tuple(rows)
        reopened.owner=OwnerPort()
        self.assertEqual(reopened.reconcile(signed,expected_head=allocation.ref),signed.ref)
        self.assertEqual(reopened.replay()[0],signed.ref)

class AdditionalHandoffTests(GateFixture,unittest.TestCase):
    def test_bare_handoff_event_without_completed_transfer_is_rejected(self):
        transport=boundary.TransportHandoff(self.gates,'TEST-inbox')
        record=self.append('transport-handoff',dict(run=c.primitive(self.b.run.ref),permit=c.primitive(self.ref('ProcessingEvent')),
            boundary='TEST-inbox',request_digest=ss.sha(b'not transferred'),request_bytes=15))
        with self.assertRaisesRegex(ValueError,'completed local transfer'): transport.confirm(record)

    def test_restart_does_not_reissue_or_reconsume_invocation_permit(self):
        permit=self.invocation()
        self.gates.consume_invocation(permit,self.epoint,now=20)
        reopened=rec.EventLog(self.store,self.ctx_a,self.signatures,self.la)
        self.gates.log=reopened
        with self.assertRaisesRegex(ValueError,'already consumed'):
            self.gates.consume_invocation(permit,self.epoint,now=20)
        self.assertEqual(len(reopened.events('invocation-use')),1)
        # Loss of publication after a crash is fail closed, never reissued.
        self.store.db.execute('DELETE FROM stage3d_issued WHERE permit=?',(permit.encoded,))
        with self.assertRaisesRegex(ValueError,'unissued'): self.gates._permit(permit)

class AdditionalSpecTests(Fixture,unittest.TestCase):
    def test_fixed_service_spec_rejects_variant_encoding_suffix_counts_gates_and_policy_changes(self):
        spec=SpecTests.spec(self)
        changes=(('variant','multi-sol'),('encoding','utf-8'),('suffix','.txt'),('upload_count',2),
            ('stages',('one',)),('stages',('one','one')),('stages',('one','')),('stages',('one',2)),
            ('gates',tuple(reversed(ss.GATES))),
            ('source_limit',0),('report_limit',0),('request_limit',0),
            ('source_limit',-1),('report_limit',True),('request_limit',1.5),('endpoint_urls',('http://localhost:11434/api/chat',)))
        for field,value in changes:
            with self.subTest(field=field,value=value):
                with self.assertRaisesRegex(ValueError,'fixed candidate'): replace(spec,**{field:value})

    def test_publication_missing_after_crash_is_never_recreated_by_replay(self):
        record=self.append('stage-consent',{'synthetic':'grant'})
        self.store.db.execute('DELETE FROM stage3d_published WHERE event=?',(record.encoded,))
        reopened=rec.EventLog(self.store,self.ctx,self.signatures,self.la)
        self.assertEqual(reopened.replay()[0],record.ref)
        self.assertEqual(reopened.events('stage-consent'),())
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM stage3d_published').fetchone()[0],0)

class StopEnforcementTests(GateFixture,unittest.TestCase):
    """Part A1 corrections F1/F4: explicit stop enforcement, truthful record."""
    def test_stop_refuses_every_boundary_and_invocation_consumption(self):
        upload=self.gate('upload'); dispatch=self.gate('dispatch',upload)
        preparation=self.gate('preparation',dispatch); invocation=self.gate('invocation',preparation)
        self.consents.emergency_stop(actor='TEST-owner',now=20)
        for name,previous in (('upload',None),('dispatch',upload),('preparation',dispatch),
                ('invocation',preparation),('acceptance',invocation),('release',invocation)):
            with self.subTest(boundary=name):
                with self.assertRaisesRegex(ValueError,'stopped/ended'): self.gate(name,previous)
        with self.assertRaisesRegex(ValueError,'stopped/ended'):
            self.gates.consume_invocation(invocation,self.epoint,now=20)
        with self.assertRaisesRegex(ValueError,'stopped/ended'):
            iso.model_access(self.gates,invocation,self.epoint,now=20)
        self.assertEqual(len(self.log.events('gate-permit')),4)

    def test_stop_recording_never_blocked_by_external_enforcement(self):
        self.live.ok=False; self.envelopes.ok=False
        stop=self.consents.emergency_stop(actor='TEST-owner',now=20)
        self.assertTrue(self.consents.stopped())
        bindings=self.log.read(stop).bindings
        self.assertEqual(bindings['outcome'],'indeterminate')
        self.assertIs(bindings['inflight_stop_requested'],True)

class ReconciliationHelper:
    """Owner-signed reconciliation construction shared by correction tests."""
    def prepare_reconciliation(self):
        return self.log.allocate(('ReconciliationEventID',),now=20)

    def incident(self):
        # Anchor failure burns an allocation and raises the uncertainty barrier;
        # anchor repair alone never clears it.
        with patch.object(self.la,'persist',return_value=None):
            with self.assertRaises(ValueError):
                self.log.append('incident',{},now=20,expected_head=self.log.replay()[0])
        for row in self.store.db.execute('SELECT encoded FROM events ORDER BY rowid'):
            self.la.persist(c.SignedRecord(row[0]))
        with self.assertRaisesRegex(ValueError,'owner reconciliation'): self.log.replay()

    def finish_reconciliation(self,ids,allocation,published=(),issued=()):
        rows=[c.SignedRecord(row[0]) for row in
              self.store.db.execute('SELECT encoded FROM events ORDER BY rowid')]
        rows=[r for r in rows if r.core['issuer_namespace']==self.log.namespace]
        head=rows[-1].ref
        payload=rec.ReconciliationEvent(from_head=allocation.ref,new_head=head,
            evidence_refs=(self.ref('AnchorEvidence'),),
            published_refs=tuple(published),issued_refs=tuple(issued))
        core=rk._core(payload,self.log.context,dict(event_id=ids['ReconciliationEventID'],
            occurred_at=20,sequence=rows[-1].core['sequence']+1,previous_head_ref=head),True)
        record=rk._envelope(core,ed.sign(self.root,c.signature_input(core)))
        fixture=self
        class OwnerPort:
            # Historical reconciliation events are re-read on every replay;
            # their root Ed25519 signature is verified by read() itself.
            def authorize(_,history,ctx,p,co):
                return ctx==fixture.log.context and history.pin==fixture.pin
            def confirm_reconciliation(_,history,p,records):
                return tuple(records)==tuple(rows)
        self.log.owner=OwnerPort()
        return self.log.reconcile(record,expected_head=allocation.ref)

class PublicationConsistencyTests(ReconciliationHelper,Fixture,unittest.TestCase):
    """Part A1 corrections F2/F3/F5: owner-declared projection restoration."""
    def test_reconcile_restores_only_owner_declared_publication(self):
        declared=self.append('stage-consent',{'synthetic':'grant'})
        self.append('gate-permit',{'synthetic':'permit'})
        ids,allocation=self.prepare_reconciliation()
        self.incident()
        self.store.db.execute('DELETE FROM stage3d_published')
        self.finish_reconciliation(ids,allocation,published=(declared.ref,))
        self.assertEqual([r for r,_ in self.log.events('stage-consent')],[declared])
        self.assertEqual(self.log.events('gate-permit'),())
        self.log.replay()  # ordinary replay never republishes the undeclared event
        self.assertEqual(self.log.events('gate-permit'),())

    def test_reconcile_rejects_declared_record_outside_history_and_holds_barrier(self):
        record=self.append('stage-consent')
        ids,allocation=self.prepare_reconciliation()
        self.incident()
        with self.assertRaisesRegex(ValueError,'declared published/issued'):
            self.finish_reconciliation(ids,allocation,
                published=(record.ref,self.ref('ProcessingEvent')))
        with self.assertRaisesRegex(ValueError,'owner reconciliation'): self.log.replay()

    def test_reconcile_replaces_existing_publication_with_exact_declared_set(self):
        first=self.append('stage-consent'); self.append('stage-consent')
        ids,allocation=self.prepare_reconciliation()
        self.incident()
        self.finish_reconciliation(ids,allocation,published=(first.ref,))
        self.assertEqual([r for r,_ in self.log.events('stage-consent')], [first])

    def test_reconcile_requires_independent_head_confirmation(self):
        declared=self.append('stage-consent',{'synthetic':'grant'})
        ids,allocation=self.prepare_reconciliation()
        self.incident()
        # anchor.verify already confirms the head once; fail the explicit
        # second confirmation in reconcile() itself.
        with patch.object(self.la,'confirm_ledger',side_effect=[True,False]):
            with self.assertRaisesRegex(ValueError,'independent reconciled ledger head'):
                self.finish_reconciliation(ids,allocation,published=(declared.ref,))
        # Barrier stays raised: uncertainty is not cleared on failed confirm.
        with self.assertRaisesRegex(ValueError,'owner reconciliation'): self.log.replay()

    def test_orphan_publication_row_marks_uncertainty(self):
        self.append('stage-consent')
        self.store.db.execute('INSERT INTO stage3d_published VALUES(?)',(b'orphan',))
        with self.assertRaisesRegex(ValueError,'publication state divergence'): self.log.replay()
        with self.assertRaisesRegex(ValueError,'owner reconciliation'): self.log.replay()

    def test_issued_row_for_non_permit_event_is_divergence(self):
        consent=self.append('stage-consent'); self.append('gate-permit')
        self.store.db.execute('INSERT INTO stage3d_issued VALUES(?)',(consent.encoded,))
        with self.assertRaisesRegex(ValueError,'publication state divergence'): self.log.replay()

    def test_issued_row_for_unpublished_permit_is_divergence(self):
        permit=self.append('gate-permit')
        self.store.db.execute('DELETE FROM stage3d_published WHERE event=?',(permit.encoded,))
        self.store.db.execute('INSERT INTO stage3d_issued VALUES(?)',(permit.encoded,))
        with self.assertRaisesRegex(ValueError,'publication state divergence'): self.log.replay()

class IssuedRestorationTests(ReconciliationHelper,GateFixture,unittest.TestCase):
    def test_recovered_permit_usable_only_when_owner_declares_issued(self):
        upload=self.gate('upload')
        ids,allocation=self.prepare_reconciliation()
        self.incident()
        # Total local projection loss: publication and issued rows are gone.
        self.store.db.execute('DELETE FROM stage3d_published')
        self.store.db.execute('DELETE FROM stage3d_issued')
        rows=[c.SignedRecord(row[0]) for row in
              self.store.db.execute('SELECT encoded FROM events ORDER BY rowid')]
        published=tuple(r.ref for r in rows if r.ref.record_type=='ProcessingEvent')
        self.finish_reconciliation(ids,allocation,published=published)
        with self.assertRaisesRegex(ValueError,'unissued'): self.gates._permit(upload)
        ids,allocation=self.prepare_reconciliation()
        rows=[c.SignedRecord(row[0]) for row in
              self.store.db.execute('SELECT encoded FROM events ORDER BY rowid')]
        published=tuple(r.ref for r in rows if r.ref.record_type=='ProcessingEvent')
        self.finish_reconciliation(ids,allocation,published=published,issued=(upload.ref,))
        self.assertEqual(self.gates._permit(upload)['boundary'],'upload')
