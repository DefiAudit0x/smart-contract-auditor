"""Stage 3C: synthetic test keys and allowlisted external-port doubles only."""
import unittest
from w1.lbs import ed25519 as ed


class Ed25519Tests(unittest.TestCase):
    def test_rfc8032_vectors_1_to_3(self):
        vectors = (
            ('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
             'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', '',
             'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'),
            ('4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
             '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c', '72',
             '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00'),
            ('c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7',
             'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025', 'af82',
             '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a'))
        for seed, public, msg, sig in vectors:
            with self.subTest(message=msg):
                seed,public,msg,sig = map(bytes.fromhex, (seed,public,msg,sig))
                self.assertEqual(ed.public_key(seed), public)
                self.assertEqual(ed.sign(seed,msg), sig)
                ed.verify(public,msg,sig)

    def test_tampering_wrong_key_noncanonical_s_and_lengths_rejected(self):
        seed = bytes(range(32)); public = ed.public_key(seed)
        sig = ed.sign(seed,b'message')
        cases = ((public,b'changed',sig), (ed.public_key(b'x'*32),b'message',sig),
                 (public,b'message',bytes([sig[0]^1])+sig[1:]),
                 (public,b'message',sig[:32]+ed.L.to_bytes(32,'little')),
                 (public,b'message',sig[:-1]), (public,b'message',sig+b'x'),
                 (public[:-1],b'message',sig))
        for args in cases:
            with self.subTest(case=args):
                with self.assertRaises(ValueError): ed.verify(*args)

    def test_rfc8032_1023_byte_and_sha_abc_vectors(self):
        vectors = [['f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5', '278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e', '08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d879de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4feba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbefefd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed185ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f27088d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b0707e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128bab27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51addd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429ec96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb751fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34dff7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e488acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a32ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5fb93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b50d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380db2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00a0b9d0', '0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03'], ['833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42', 'ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf', 'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f', 'dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704']]
        for seed, public, message, signature in vectors:
            with self.subTest(length=len(message)//2):
                seed, public, message, signature = map(bytes.fromhex, (seed,public,message,signature))
                self.assertIn(len(message), (1023,64))
                self.assertEqual(ed.public_key(seed), public)
                self.assertEqual(ed.sign(seed,message), signature)
                ed.verify(public,message,signature)

import hashlib
import tempfile
from dataclasses import replace
from unittest.mock import patch
from w1.lbs import canonical as c, rolekeys as rk, admission as a


class Anchors:
    """Synthetic exact-record membership/current-history port; not independent storage."""
    def __init__(self): self.records=set(); self.history=(); self.ok=True
    def persist(self,record):
        self.records.add(record.ref)
        if record.ref.record_type=='RoleKeyEvent': self.history += (record,)
        return self.ok
    def confirm(self,record): return self.ok and record.ref in self.records
    def confirm_history(self,records): return self.ok and records==self.history
    def allocated_event(self,record): return self.ok


class Grants:
    """Synthetic allowlisted OPEN grant port; never a production grant codec."""
    def __init__(self): self.ok=True
    def creation_time(self,core): return 20
    def authorize(self,ctx,core,created,now,archival):
        allowed={t.__name__ for t in c.SIGNED_TYPES+a.TYPES}
        allowed.update(('PreparationIdentity','EndpointIdentity','BindingObservation','ConfigurationIdentity',
            'ObserverAuthority','CaptureMethod','ListenerEvidence','ProcessEvidence','NetworkNamespaceEvidence','RouteIsolationEvidence'))
        return self.ok if core['record_type'] in allowed else False


class RoleFixture:
    def setUp(self):
        self.root=b'r'*32; self.seed=b'q'*32; self.clock=20
        self.pin=ed.root_fingerprint(ed.public_key(self.root))
        self.ns='lbs:'+self.pin+':qualification:test'
        self.anchors=Anchors(); self.grants=Grants()
        self.history=rk.RoleHistory(ed.public_key(self.root),self.pin,'a'*64,self.anchors)
        self.add_role('q',self.seed,10)
        self.ctx=c.SigningContext(issuer_namespace=self.ns,role_key_id='q',
            authority_ref=self.ref('AuthorityGrant'),policy_digest='a'*64)
        self.signatures=rk.RealSignatures(self.history,{'q':self.seed},self.grants,lambda:self.clock)

    def ref(self,kind,letter='b'):
        return c.SealRef(record_type=kind,issuer_namespace=self.ns,digest=letter*64)

    def add_role(self,key,seed,at,*,action='activate',overlap=80,prior=None):
        prior=self.history.records[-1] if prior is None and self.history.records else prior
        p=rk.RoleKeyEvent(role='qualification',role_key_id=key,public_key_ed25519=ed.public_key(seed).hex(),
            valid_from=10,valid_until=100,overlap_until=overlap,action=action,
            prior_role_event_ref=prior.ref if prior else None,reason_ref=None)
        ctx=rk.RootContext(issuer_namespace=self.ns,role_key_id='test-root',
            authority_ref=p.prior_role_event_ref,policy_digest='a'*64)
        ev=dict(event_id=c.IDRef(record_type='RoleKeyEventID',issuer_namespace=self.ns,
            value='rolekeyeventid:'+str(len(self.history.records)+1)),occurred_at=at,
            sequence=len(self.history.records)+1,previous_head_ref=p.prior_role_event_ref)
        rec=rk.issue_role(p,ctx,self.root,event=ev)
        self.history.append(rec)
        return rec

class RoleTests(RoleFixture, unittest.TestCase):
    def test_root_spki_fingerprint_exact_bytes_and_pin(self):
        public=ed.public_key(self.root)
        der=bytes.fromhex('302a300506032b6570032100')+public
        self.assertEqual(ed.subject_public_key_info(public),der)
        self.assertEqual(self.pin,hashlib.sha256(b'LBS-CONSOLIDATED-DRAFT/v1/root-key\0'+der).hexdigest())
        with self.assertRaisesRegex(ValueError,'pin mismatch'):
            rk.RoleHistory(public,'0'*64,'a'*64,self.anchors)

    def test_real_adapter_existing_codec_and_signature_tampering(self):
        rec=a.issue(a.QualificationDecisionEvent(qualification_id=c.IDRef(record_type='QualificationID',issuer_namespace=self.ns,value='qualificationid:1'),
            decision_ticket=c.IDRef(record_type='DecisionTicket',issuer_namespace=self.ns,value='decisionticket:1'),
            record_ref=self.ref('QualificationRecord'),registration_ref=self.ref('Registration'),run_ref=self.ref('Run'),
            deployment_ref=self.ref('Deployment'),decision='approve',decision_at=20,effective_from=20,expires_at=70,
            supporting_evidence_refs=()),self.ctx,self.signatures,event=dict(event_id=c.IDRef(record_type='DecisionEventID',issuer_namespace=self.ns,value='decisioneventid:1'),
                occurred_at=20,sequence=2,previous_head_ref=self.history.records[-1].ref))
        self.assertEqual(a.read_record(rec,self.ctx,self.signatures)[0],rec)
        env=rec.envelope; env['signature']['value']='0'*128
        env['seal']['digest']=c.seal_digest(env['core'],env['signature'])
        with self.assertRaises(ValueError): a.read_record(c.SignedRecord(c.canonical_json(env)),self.ctx,self.signatures)

    def test_rotation_overlap_revocation_and_archival(self):
        self.add_role('new',b'n'*32,30,overlap=40)
        public=self.history.authorized_key(self.ns,'qualification','q',20,35)
        self.assertEqual(public,ed.public_key(self.seed))
        with self.assertRaisesRegex(ValueError,'issuance interval'): self.history.authorized_key(self.ns,'qualification','q',20,40)
        self.add_role('q',self.seed,36,action='revoke')
        self.assertEqual(self.history.authorized_key(self.ns,'qualification','q',20,90,archival=True),public)
        with self.assertRaises(ValueError): self.history.authorized_key(self.ns,'qualification','q',36,90,archival=True)
        with self.assertRaises(ValueError): self.history.authorized_key(self.ns,'qualification','q',20,36)

    def test_chain_rollback_unknown_key_and_anchor_fail_closed(self):
        first=self.history.records
        self.add_role('new',b'n'*32,30)
        with self.assertRaisesRegex(ValueError,'history/head'): self.history.replay(first)
        with self.assertRaisesRegex(ValueError,'unknown role'): self.history.authorized_key(self.ns,'qualification','missing',20,20)
        self.anchors.ok=1
        with self.assertRaisesRegex(ValueError,'missing/unauthenticated'): self.history.replay(self.history.records)

    def test_grant_scope_root_and_null_authority_fail_closed(self):
        self.grants.ok=False
        with self.assertRaisesRegex(ValueError,'grant scope'):
            self.ctx.issue(c.Reason(reason_code='test',explanation='synthetic'),self.signatures)
        p=c.Reason(reason_code='test',explanation='synthetic')
        with self.assertRaisesRegex(ValueError,'root signs'):
            rk.issue_role(p,rk.RootContext(issuer_namespace=self.ns,role_key_id='root',authority_ref=None,policy_digest='a'*64),self.root,event={})
        with self.assertRaisesRegex(ValueError,'null authority'):
            rk._core(p,rk.RootContext(issuer_namespace=self.ns,role_key_id='root',authority_ref=None,policy_digest='a'*64),None,False)


    def test_root_signed_lifecycle_and_wrong_role_rejected(self):
        record=self.ctx.issue(c.Reason(reason_code='test',explanation='synthetic'),self.signatures)
        root_signed=rk._envelope(record.core,ed.sign(self.root,c.signature_input(record.core)))
        with self.assertRaisesRegex(ValueError,'Ed25519 verification'):
            c.read_record(root_signed.encoded,self.ctx,self.signatures)
        core=a._base_core(self.ctx); core.update(record_type='AdmissionEvent',payload={})
        with self.assertRaisesRegex(ValueError,'wrong lifecycle role'):
            self.signatures.sign(self.ctx,c.signature_input(core))

    def test_valid_root_signature_does_not_bypass_immediate_prior_chain(self):
        first=self.history.records[0]
        payload=c.decode_value(rk.RoleKeyEvent,first.core['payload'])
        wrong=self.ref('RoleKeyEvent','d')
        payload=replace(payload,role_key_id='new',public_key_ed25519=ed.public_key(b'n'*32).hex(),prior_role_event_ref=wrong)
        ctx=rk.RootContext(issuer_namespace=self.ns,role_key_id='test-root',authority_ref=wrong,policy_digest='a'*64)
        record=rk.issue_role(payload,ctx,self.root,event=dict(event_id=c.IDRef(record_type='RoleKeyEventID',issuer_namespace=self.ns,
            value='rolekeyeventid:2'),occurred_at=30,sequence=2,previous_head_ref=wrong))
        self.anchors.persist(record)
        with self.assertRaisesRegex(ValueError,'chain/head discontinuity'):
            self.history.replay((first,record))

    def test_role_anchor_and_grant_ports_require_literal_true(self):
        for method in ('confirm','confirm_history'):
            for result in (None,1):
                with self.subTest(port=method,result=result):
                    with patch.object(self.anchors,method,return_value=result):
                        with self.assertRaisesRegex(ValueError,'missing/unauthenticated'): self.history.replay(self.history.records)
        for result in (None,1):
            with self.subTest(port='authorize',result=result):
                self.grants.ok=result
                with self.assertRaisesRegex(ValueError,'grant scope'):
                    self.ctx.issue(c.Reason(reason_code='test',explanation='synthetic'),self.signatures)


from w1.lbs import tickets as t


class TicketAnchors(Anchors):
    def __init__(self,base): super().__init__(); self.base=base; self.head=base; self.result=True
    def initial_head(self,namespace): return 0,self.base
    def persist(self,record):
        result=super().persist(record)
        if record.ref.record_type in ('IDAllocation','QualificationDecisionEvent'): self.head=record.ref
        return result
    def confirm_ledger(self,namespace,head): return self.result if head==self.head else False


class TicketEvidence:
    """Synthetic allowlisted external envelopes and exact grant contexts."""
    def __init__(self,ctx): self.ctx=ctx; self.ok=True; self.order=True
    def authenticate(self,record,now):
        return replace(self.ctx,role_key_id=record.core['role_key_id'])
    def deployment_after_allocation(self,ref,allocation): return self.order
    def validate(self,record,decision,now): return self.ok


class TicketTests(RoleFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=self.tmp.name+'/tickets.sqlite'
        self.store=t.TicketStore(self.path); self.addCleanup(self.store.close)
        self.ta=TicketAnchors(self.ref('Registration','e')); self.te=TicketEvidence(self.ctx)
        self.authority=t.TicketAuthority(self.store,self.ctx,self.signatures,self.ta,self.te)

    def proposal(self,qid,ticket):
        return a.QualificationRecord(qualification_id=qid,qualification_ref=qid,issuer_id='synthetic',issuer_decision_ref=ticket,
            supporting_evidence_refs=(self.ref('QualificationEvidence'),),deployment_ref=self.ref('Deployment'),observer_ref=self.ref('ObserverAuthority'),
            preparation_ref=self.ref('PreparationIdentity'),configuration_digest=self.ref('ConfigurationIdentity'),service_scope_ref=self.ref('Scope'),
            operating_envelope_ref=self.ref('OperatingEnvelope'),endpoint_ref=self.ref('EndpointIdentity'),run_ref=self.ref('Run'),variant='test',
            effective_from=20,expires_at=70,revocation_rules_ref=self.ref('RevocationRules'))

    def closure(self,decision='approve'):
        qid,ticket,allocation=self.authority.reserve(now=20)
        proposal=self.proposal(qid,ticket)
        rr=self.authority.prepare(proposal,now=20)
        dr=self.authority.decide(qid,ticket,registration_ref=self.ref('Registration'),decision=decision,now=20)
        q=a.Qualification(qualification_id=qid,qualification_ref=qid,owner_approval_ref=ticket,issuer_id=proposal.issuer_id,
            qualification_record_ref=rr.ref,decision_event_ref=dr.ref,variant=proposal.variant,run_ref=proposal.run_ref,
            deployment_ref=proposal.deployment_ref,observer_ref=proposal.observer_ref,scope_ref=proposal.service_scope_ref,effective_from=20,expires_at=70)
        return q,rr,dr

    def test_allocated_unique_ticket_resolution_survives_reopen(self):
        q,rr,dr=self.closure()
        self.assertEqual(self.authority.lookup(q,now=20),(rr,dr))
        store=t.TicketStore(self.path); self.addCleanup(store.close)
        reopened=t.TicketAuthority(store,self.ctx,self.signatures,self.ta,self.te)
        self.assertEqual(reopened.lookup(q,now=20),(rr,dr))
        qid,ticket,_=reopened.reserve(now=20)
        self.assertNotEqual(qid,q.qualification_id); self.assertNotEqual(ticket,q.owner_approval_ref)
        self.assertEqual(qid.value,'qualificationid:2')

    def test_denial_retained_and_duplicate_closure_rejected(self):
        q,rr,dr=self.closure('deny')
        with self.assertRaisesRegex(ValueError,'denied'): self.authority.lookup(q,now=20)
        with self.assertRaisesRegex(ValueError,'duplicate/conflicting'):
            self.authority.decide(q.qualification_id,q.owner_approval_ref,registration_ref=self.ref('Registration'),decision='approve',now=20)
        self.assertEqual(self.store.db.execute('SELECT decision FROM ticket_pairs').fetchone()[0],dr.encoded)

    def test_unallocated_ids_and_deployment_before_allocation_rejected(self):
        qid,ticket,_=self.authority.reserve(now=20)
        with self.assertRaisesRegex(ValueError,'missing allocated'):
            self.authority.prepare(self.proposal(replace(qid,value='qualificationid:99'),ticket),now=20)
        self.te.order=False
        with self.assertRaisesRegex(ValueError,'before Deployment'): self.authority.prepare(self.proposal(qid,ticket),now=20)
        self.assertIsNone(self.store.db.execute('SELECT record FROM ticket_pairs').fetchone()[0])

    def test_lookup_bindings_anchor_expiry_and_evidence_fail_closed(self):
        q,rr,dr=self.closure()
        for field in ('owner_approval_ref','qualification_record_ref','decision_event_ref','run_ref','deployment_ref','observer_ref','scope_ref','variant','expires_at'):
            value=getattr(q,field)
            if type(value) is c.IDRef: value=replace(value,value='decisionticket:999')
            elif type(value) is c.SealRef: value=replace(value,digest='0'*64)
            elif type(value) is int: value+=1
            else: value+='-other'
            with self.subTest(field=field):
                with self.assertRaises(ValueError): self.authority.lookup(replace(q,**{field:value}),now=20)
        with self.assertRaisesRegex(ValueError,'stale'): self.authority.lookup(q,now=70)
        self.te.ok=False
        with self.assertRaisesRegex(ValueError,'revocation/drift'): self.authority.lookup(q,now=20)
        self.te.ok=True; self.ta.records.remove(dr.ref)
        with self.assertRaisesRegex(ValueError,'anchor'): self.authority.lookup(q,now=20)

    def test_anchor_failure_burns_reservation_and_counter(self):
        self.ta.ok=False
        with self.assertRaisesRegex(ValueError,'persistence'): self.authority.reserve(now=20)
        self.assertEqual(self.store.db.execute("SELECT n FROM counters WHERE type='QualificationID'").fetchone()[0],1)
        self.ta.ok=True
        qid,_,_=self.authority.reserve(now=20)
        self.assertEqual(qid.value,'qualificationid:2')

    def test_rotation_keeps_allocator_namespace_and_counters(self):
        first,_,_=self.authority.reserve(now=20)
        self.add_role('new',b'n'*32,20)
        self.signatures.secrets['new']=b'n'*32
        self.authority.context=replace(self.ctx,role_key_id='new')
        second,_,allocation=self.authority.reserve(now=20)
        self.assertEqual(second.issuer_namespace,first.issuer_namespace)
        self.assertEqual(second.value,'qualificationid:2')
        self.assertEqual(allocation.core['role_key_id'],'new')
        self.clock=85
        third,_,_=self.authority.reserve(now=85)
        self.assertEqual(third.value,'qualificationid:3')

    def test_local_ledger_truncation_rejected_by_external_head(self):
        q,rr,dr=self.closure()
        self.store.db.execute('DELETE FROM events WHERE digest=?',(dr.ref.digest,))
        with self.assertRaisesRegex(ValueError,'ledger head'): self.authority.lookup(q,now=20)


    def test_ambiguous_signed_history_never_uses_last_writer(self):
        q,rr,dr=self.closure('deny')
        _,_,allocation=self.authority.reserve(now=20)
        alloc=c.read_record(allocation.encoded,self.ctx,self.signatures)[1]
        eid=next(x.allocated_id for x in alloc.allocations if x.allocated_id.record_type=='QualificationDecisionEventID')
        denied=a.read_record(dr,self.ctx,self.signatures)[1]
        approval=a.issue(replace(denied,decision='approve'),self.ctx,self.signatures,event=dict(event_id=eid,
            occurred_at=20,sequence=allocation.core['sequence']+1,previous_head_ref=allocation.ref))
        self.store.db.execute('INSERT INTO events VALUES(?,?)',(approval.ref.digest,approval.encoded))
        self.ta.persist(approval)
        with self.assertRaisesRegex(ValueError,'ambiguous/conflicting decision history'):
            self.authority.lookup(q,now=20)
        self.assertEqual(self.store.db.execute('SELECT decision FROM ticket_pairs WHERE qid=?',(q.qualification_id.value,)).fetchone()[0],dr.encoded)

    def _assert_conflicting_identifier_history_rejected(self,reused_field):
        q,rr,dr=self.closure()
        qid,ticket,allocation=self.authority.reserve(now=20)
        # The original closure and a distinct reservation replay successfully.
        self.authority._ledger()
        alloc=c.read_record(allocation.encoded,self.ctx,self.signatures)[1]
        eid=next(x.allocated_id for x in alloc.allocations if x.allocated_id.record_type=='QualificationDecisionEventID')
        original=a.read_record(dr,self.ctx,self.signatures)[1]
        ids=dict(qualification_id=qid,decision_ticket=ticket)
        ids[reused_field]=getattr(original,reused_field)
        conflicting=a.issue(replace(original,**ids),self.ctx,self.signatures,event=dict(event_id=eid,
            occurred_at=20,sequence=allocation.core['sequence']+1,previous_head_ref=allocation.ref))
        # All IDs are allocated, signatures are real, and the complete chain is
        # anchored. Keep the unique local pair index untouched: replay must catch
        # the alternative pair independently of SQLite and lookup bindings.
        self.assertNotEqual((ids['qualification_id'],ids['decision_ticket']),
            (original.qualification_id,original.decision_ticket))
        self.store.db.execute('INSERT INTO events VALUES(?,?)',(conflicting.ref.digest,conflicting.encoded))
        self.ta.persist(conflicting)
        self.assertTrue(self.ta.confirm(conflicting))
        self.assertTrue(self.ta.confirm_ledger(self.ns,conflicting.ref))
        with self.assertRaisesRegex(ValueError,'ambiguous/conflicting decision history'):
            self.authority._ledger()

    def test_replay_rejects_same_qualification_id_with_different_tickets(self):
        self._assert_conflicting_identifier_history_rejected('qualification_id')

    def test_replay_rejects_same_ticket_with_different_qualification_ids(self):
        self._assert_conflicting_identifier_history_rejected('decision_ticket')

    def test_lookup_rechecks_current_role_revocation(self):
        q,rr,dr=self.closure()
        self.add_role('q',self.seed,25,action='revoke')
        self.clock=25
        with self.assertRaisesRegex(ValueError,'revoked/expired'): self.authority.lookup(q,now=25)

    def test_decision_anchor_failure_retains_closure_and_denies_lookup(self):
        qid,ticket,_=self.authority.reserve(now=20)
        self.authority.prepare(self.proposal(qid,ticket),now=20)
        with patch.object(self.ta,'persist',return_value=None):
            with self.assertRaisesRegex(ValueError,'persistence'):
                self.authority.decide(qid,ticket,registration_ref=self.ref('Registration'),decision='approve',now=20)
        row=self.store.db.execute('SELECT state,decision FROM ticket_pairs').fetchone()
        self.assertEqual(row[0],'closed'); self.assertIsNotNone(row[1])
        decision_record=c.SignedRecord(row[1])
        r=self.proposal(qid,ticket)
        rr=c.SignedRecord(self.store.db.execute('SELECT record FROM ticket_pairs').fetchone()[0])
        q=a.Qualification(qualification_id=qid,qualification_ref=qid,owner_approval_ref=ticket,issuer_id=r.issuer_id,
            qualification_record_ref=rr.ref,decision_event_ref=decision_record.ref,variant=r.variant,run_ref=r.run_ref,
            deployment_ref=r.deployment_ref,observer_ref=r.observer_ref,scope_ref=r.service_scope_ref,effective_from=20,expires_at=70)
        with self.assertRaisesRegex(ValueError,'ticket history anchor'):
            self.authority.lookup(q,now=20)
        with self.assertRaisesRegex(ValueError,'ticket history anchor'):
            self.authority.decide(qid,ticket,registration_ref=self.ref('Registration'),decision='approve',now=20)
        self.assertEqual(self.store.db.execute('SELECT decision FROM ticket_pairs').fetchone()[0],row[1])


import json
from w1.lbs import provenance as p
from tests import test_lbs_stage3a as stage3a


class MixedTestSignatures:
    """Preserve original Stage 3A fixture records; real Ed25519 for all 3C records."""
    def __init__(self,real): self.real=real; self.fixture=stage3a.FixtureSignatures()
    def sign(self,ctx,message): return self.real.sign(ctx,message)
    def verify(self,ctx,message,sig):
        if ctx.issuer_namespace in (stage3a.NS,stage3a.PARTY): self.fixture.verify(ctx,message,sig)
        else: self.real.verify(ctx,message,sig)


class ProvenanceAnchors(Anchors):
    def __init__(self): super().__init__(); self.blobs={}
    def persist_blob(self,ref,data): self.blobs[ref]=data; return self.ok
    def confirm_blob(self,ref,data): return self.ok and self.blobs.get(ref)==data


class ProvenanceEvidence:
    """Allowlisted original envelopes; synthetic OPEN schema projections only."""
    def __init__(self,ctx): self.ctx=ctx; self.allowed={}
    def authenticate(self,record,now):
        if record.ref not in self.allowed or self.allowed[record.ref]!=record:
            raise ValueError('unapproved synthetic envelope')
        if record.ref.issuer_namespace in (stage3a.NS,stage3a.PARTY): return stage3a.context(record.ref.issuer_namespace)
        return self.ctx
    def external(self,record,now): return self.allowed.get(record.ref)==record


class CaptureMethod:
    """Synthetic capture of canonical byte snapshots, NOT a real machine probe.

    It independently compares durable bytes with both identity derivations and
    authenticates every prior blob/config/process envelope through the store.
    """
    def __init__(self,observer,method): self.observer=observer; self.method=method; self.ok=True; self.calls=[]
    def authorized(self,observer,method,now): return self.ok and observer==self.observer and method==self.method
    def prior(self,payload,store,now):
        for value in vars(payload).values():
            if type(value) is c.BlobRef: store.blob(value)
            elif type(value) is c.SealRef:
                rec,_=store.get(value,now=now)
                if rec.core['payload']['captured_at']>=now: return False
        return self.ok
    def derive(self,blobs,prep,endpoint,store,now,head,fence):
        self.calls.append((blobs,head,fence))
        self.prior(prep,store,now); self.prior(endpoint,store,now)
        expected=c.canonical_json(dict(preparation=c.primitive(prep),endpoint=c.primitive(endpoint),head=c.primitive(head),fence=fence))
        return self.ok and len(blobs)==1 and blobs[0][1]==expected


class Controls:
    """Allowlisted authorization token; records seals at same fence/head."""
    def __init__(self,closure): self.expected=closure; self.ok=True; self.recorded=[]; self.allocated=True
    def closure(self,authorization,now):
        if authorization!='synthetic-auth': raise ValueError('unauthenticated authorization')
        return self.expected
    def allocated_attempt(self,*args): return self.allocated
    def current(self,authorization,head,fence,now): return self.ok
    def record_observation(self,authorization,ref,head,fence):
        if self.ok is not True: return False
        self.recorded.append((ref,head,fence)); return True


class ProvenanceTests(RoleFixture,unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.fixture=stage3a.Stage3ATests(); self.fixture.setUp(); self.addCleanup(self.fixture.doCleanups)
        rid,_,_,snapshot,scope=self.fixture.start()
        self.fixture.commit(rid,snapshot,scope)
        self.run=self.fixture.run_seal(rid,scope)
        self.att=self.fixture.attest(rid,snapshot); self.registration=self.fixture.register(rid)
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.pa=ProvenanceAnchors(); self.pe=ProvenanceEvidence(self.ctx)
        self.mixed=MixedTestSignatures(self.signatures)
        self.ps=p.ProvenanceStore(self.tmp.name+'/provenance.sqlite',self.pa,self.mixed,self.pe)
        self.addCleanup(self.ps.close)
        self.put(self.run)
        self.config=self.external('ConfigurationIdentity')
        self.observer=self.external('ObserverAuthority')
        self.method_ref=self.external('CaptureMethod')
        self.method=CaptureMethod(self.observer,self.method_ref)
        self.producer=p.ProvenanceProducer(self.ps,self.ctx,self.signatures,freshness_limit=5,method_ref=self.method_ref,method=self.method)
        # Allowlisting happens before put via a test-only wrapper; production has
        # no implicit trust/allowlist insertion in ProvenanceStore.
        original_put=self.ps.put
        def allow_new(record,*,now):
            self.pe.allowed[record.ref]=record
            return original_put(record,now=now)
        self.ps.put=allow_new
        blob=self.blob(b'prior actual synthetic component bytes','ComponentBytes')
        self.prep=p.PreparationIdentity(component_id='test-preparer',version='1',code_ref=blob,dependency_inventory_ref=blob,
            configuration_ref=self.config,serialization_policy_ref=blob,source_report_accounting_ref=blob,limits_policy_ref=blob)
        self.endpoint=p.EndpointIdentity(endpoint_id='test-endpoint',configured_url='http://127.0.0.1:1',requested_destination='loopback',
            listener_identity_ref=self.external('ListenerEvidence'),process_identity_ref=self.external('ProcessEvidence'),
            network_namespace_ref=self.external('NetworkNamespaceEvidence'),isolation_rules_ref=self.external('RouteIsolationEvidence'))
        self.prep_record=self.producer.identity(self.prep,now=20)
        self.endpoint_record=self.producer.identity(self.endpoint,now=20)
        qid=c.IDRef(record_type='QualificationID',issuer_namespace=self.ns,value='qualificationid:1')
        ticket=c.IDRef(record_type='DecisionTicket',issuer_namespace=self.ns,value='decisionticket:1')
        qr=TicketTests.proposal(self,qid,ticket)
        self.qr=replace(qr,preparation_ref=self.prep_record.ref,endpoint_ref=self.endpoint_record.ref,configuration_digest=self.config,
            observer_ref=self.observer,run_ref=self.run.ref,service_scope_ref=scope.ref)
        self.qrec=a.issue(self.qr,self.ctx,self.signatures); self.put(self.qrec)
        self.head=self.ref('LedgerEvent')
        self.closure=p.AuthorizationClosure(run_ref=self.run.ref,qualification_record_ref=self.qrec.ref,boundary='admission',
            head=self.head,fence=1,stage_id=None,attempt_id=None)
        self.controls=Controls(self.closure)
        self.gate=p.ProvenanceGate(self.ps,self.controls,freshness_limit=5,method_ref=self.method_ref,method=self.method,clock=lambda:20)
        self.captured=self.capture(self.head,1)
        self.observation=p.BindingObservation(run_ref=self.run.ref,commitment_ref=c.decode_value(c.SealRef,self.run.core['payload']['source_commitment']),
            qualification_id=qid,deployment_ref=self.qr.deployment_ref,observer_ref=self.observer,stage_id=None,attempt_id=None,boundary='admission',
            preparation_identity_ref=self.prep_record.ref,endpoint_identity_ref=self.endpoint_record.ref,configuration_ref=self.config,
            operating_envelope_ref=self.qr.operating_envelope_ref,capture_method_ref=self.method_ref,capture_evidence_refs=(self.captured,),
            observed_at=20,expires_at=40,checked_head=self.head)
        self.record=self.observe(self.observation)

    def put(self,record):
        self.pe.allowed[record.ref]=record
        self.ps.put(record,now=20)

    def external(self,kind):
        core=a._base_core(self.ctx); core.update(record_type=kind,payload=dict(captured_at=15,synthetic=True))
        record=rk._envelope(core,self.signatures.sign(self.ctx,c.signature_input(core)))
        self.put(record)
        return record.ref

    def blob(self,data,kind='CaptureBytes'):
        ref=c.BlobRef(record_type=kind,issuer_namespace=self.ns,digest=c.blob_digest(kind,data),size_bytes=len(data))
        self.ps.put_blob(ref,data)
        return ref

    def capture(self,head,fence):
        return self.blob(c.canonical_json(dict(preparation=c.primitive(self.prep),endpoint=c.primitive(self.endpoint),head=c.primitive(head),fence=fence)))

    def observe(self,payload):
        event=dict(event_id=c.IDRef(record_type='BindingObservationID',issuer_namespace=self.ns,value='bindingobservationid:1'),
            occurred_at=payload.observed_at,sequence=2,previous_head_ref=self.history.records[-1].ref)
        return self.producer.observe(payload,event=event,now=20,fence=1)

    def bind(self,record=None,now=20):
        self.gate.clock=lambda:now
        return self.gate.bind((record or self.record).ref,authorization='synthetic-auth')

    def signed_observation(self,payload):
        event=dict(event_id=c.IDRef(record_type='BindingObservationID',issuer_namespace=self.ns,value='bindingobservationid:2'),
            occurred_at=payload.observed_at,sequence=3,previous_head_ref=self.record.ref)
        record=p.issue(payload,self.ctx,self.signatures,event=event)
        self.put(record)
        return record

    def test_durable_prior_identities_bind_and_record_observation_seal(self):
        self.assertEqual(self.bind(),(self.prep_record.ref,self.endpoint_record.ref))
        self.assertEqual(self.controls.recorded,[(self.record.ref,self.head,1)])
        for record in (self.prep_record,self.endpoint_record):
            self.assertNotIn('run_ref',record.core['payload']); self.assertNotIn('qualification_record_ref',record.core['payload'])
        self.assertEqual(self.method.calls[-1][0][0],(self.captured,self.ps.blob(self.captured)))
        self.assertEqual(self.method.calls[-1][1:],(self.head,1))

    def test_required_policy_and_method_parameters_have_no_defaults(self):
        with self.assertRaises(TypeError): p.ProvenanceGate(self.ps,self.controls,method_ref=self.method_ref,method=self.method)
        with self.assertRaises(TypeError): p.ProvenanceProducer(self.ps,self.ctx,self.signatures,method_ref=self.method_ref,method=self.method)
        with self.assertRaises(TypeError): p.ProvenanceGate(self.ps,self.controls,freshness_limit=5)

    def test_freshness_future_expiry_and_required_policy_limit(self):
        self.assertEqual(self.bind(now=25),(self.prep_record.ref,self.endpoint_record.ref))
        # 19 is now a clock rollback below the gate high-water mark (25),
        # rejected before freshness; 26/40 are valid samples that then
        # fail freshness and still advance the mark.
        with self.assertRaisesRegex(ValueError,'rollback'): self.bind(now=19)
        for now in (26,40):
            with self.subTest(now=now):
                with self.assertRaisesRegex(ValueError,'freshness'): self.bind(now=now)
        fresh=p.ProvenanceGate(self.ps,self.controls,freshness_limit=30,method_ref=self.method_ref,method=self.method,clock=lambda:40)
        with self.assertRaisesRegex(ValueError,'freshness'): fresh.bind(self.record.ref,authorization='synthetic-auth')

    def test_each_observation_closure_mismatch_is_distinct_drift(self):
        for field in ('run_ref','commitment_ref','qualification_id','deployment_ref','observer_ref','configuration_ref','operating_envelope_ref',
                'preparation_identity_ref','endpoint_identity_ref','checked_head'):
            value=getattr(self.observation,field)
            value=replace(value,value='qualificationid:9') if type(value) is c.IDRef else replace(value,digest='0'*64)
            with self.subTest(field=field):
                record=self.signed_observation(replace(self.observation,**{field:value}))
                with self.assertRaises(p.DriftError): self.bind(record)
        self.assertEqual(self.controls.recorded,[])

    def test_captured_bytes_tampering_missing_anchor_and_derivation_fail(self):
        self.ps.db.execute('UPDATE provenance_blobs SET data=? WHERE ref=?',(b'bad',c.canonical_json(self.captured)))
        with self.assertRaisesRegex(ValueError,'digest/length'): self.bind()
        self.assertEqual(self.controls.recorded,[])
        self.ps.db.execute('UPDATE provenance_blobs SET data=? WHERE ref=?',(self.pa.blobs[self.captured],c.canonical_json(self.captured)))
        self.pa.blobs.pop(self.captured)
        with self.assertRaisesRegex(ValueError,'bytes anchor'): self.bind()
        self.pa.blobs[self.captured]=self.ps.db.execute('SELECT data FROM provenance_blobs WHERE ref=?',(c.canonical_json(self.captured),)).fetchone()[0]
        bad=self.blob(b'valid hash but false captured identity')
        record=self.signed_observation(replace(self.observation,capture_evidence_refs=(bad,)))
        with self.assertRaisesRegex(p.DriftError,'derivation drift'): self.bind(record)

    def test_observer_capture_authorization_and_fence_fail_closed(self):
        self.method.ok=False
        with self.assertRaisesRegex(ValueError,'observer/capture'): self.bind()
        self.method.ok=True; self.controls.ok=False
        with self.assertRaisesRegex(ValueError,'fence/head'): self.bind()
        self.assertEqual(self.controls.recorded,[])
        self.controls.ok=True; self.controls.expected=replace(self.closure,head=self.ref('LedgerEvent','d'))
        with self.assertRaises(p.DriftError): self.bind()

    def test_stage_attempt_rules_and_authenticated_allocation(self):
        for boundary in ('qualification','admission','upload'):
            with self.subTest(boundary=boundary):
                with self.assertRaisesRegex(ValueError,'no stage/attempt'):
                    replace(self.observation,boundary=boundary,stage_id='audit')
        attempt=c.IDRef(record_type='AttemptID',issuer_namespace=self.ns,value='attemptid:1')
        for boundary in ('dispatch','preparation','invocation','acceptance','release'):
            with self.subTest(boundary=boundary):
                with self.assertRaisesRegex(ValueError,'per-attempt'): replace(self.observation,boundary=boundary)
                o=replace(self.observation,boundary=boundary,stage_id='audit',attempt_id=attempt)
                self.controls.expected=replace(self.closure,boundary=boundary,stage_id='audit',attempt_id=attempt)
                record=self.signed_observation(o)
                self.assertEqual(self.bind(record),(self.prep_record.ref,self.endpoint_record.ref))
                self.controls.allocated=False
                with self.assertRaisesRegex(ValueError,'allocated AttemptID'): self.bind(record)
                self.controls.allocated=True
        self.controls.expected=replace(self.controls.expected,stage_id='unlisted')
        bad=self.signed_observation(replace(o,stage_id='unlisted'))
        with self.assertRaisesRegex(ValueError,'fixed Run roster'): self.bind(bad)

    def test_host_inputs_cannot_select_trusted_captured_evidence(self):
        with self.assertRaises(TypeError): self.gate.bind(self.record.ref,authorization='synthetic-auth',capture_evidence_refs=())
        with self.assertRaisesRegex(ValueError,'unauthenticated authorization'):
            self.gate.bind(self.record.ref,authorization='forged-host-token')
        self.pa.records.remove(self.record.ref)
        with self.assertRaisesRegex(ValueError,'anchor'): self.bind()
        self.assertEqual(self.controls.recorded,[])

    def test_preparation_requires_prior_actual_durable_evidence(self):
        missing=replace(self.prep.code_ref,digest='0'*64)
        with self.assertRaisesRegex(ValueError,'missing captured bytes'):
            self.producer.identity(replace(self.prep,code_ref=missing),now=20)
        # now=15 is below the producer high-water mark (20): rollback is
        # rejected before the prior-evidence check runs.
        with self.assertRaisesRegex(ValueError,'rollback'):
            self.producer.identity(self.endpoint,now=15)

    def test_observation_signature_and_original_bytes_survive_reopen(self):
        second=p.ProvenanceStore(self.tmp.name+'/provenance.sqlite',self.pa,self.mixed,self.pe)
        self.addCleanup(second.close)
        self.assertEqual(second.get(self.record.ref,now=20)[0].encoded,self.record.encoded)
        env=self.record.envelope; env['signature']['value']='0'*128
        bad=rk._envelope(env['core'],bytes(64))
        self.pe.allowed[bad.ref]=bad; self.pa.records.add(bad.ref)
        with self.assertRaisesRegex(ValueError,'Ed25519 verification'): second.put(bad,now=20)

    def test_provenance_check_ports_require_literal_true(self):
        checks=((self.pa,'confirm'),(self.pa,'confirm_blob'),(self.method,'authorized'),
            (self.method,'derive'),(self.controls,'current'),(self.controls,'record_observation'))
        for target,method in checks:
            for result in (None,1):
                with self.subTest(port=method,result=result):
                    with patch.object(target,method,return_value=result):
                        with self.assertRaises(ValueError): self.bind()
        self.assertEqual(self.controls.recorded,[])
