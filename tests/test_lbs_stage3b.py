"""Synthetic Stage 3B closure/anchor/live ports. No real trust or service."""
from contextlib import contextmanager
from dataclasses import replace
import io
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from w1.lbs import canonical as c
from w1.lbs import admission as a
from w1.lbs import receiver as r
from tests import test_lbs_stage3a as fixtures
from tests.test_lbs_stage3a import FixtureSignatures, context, ref, NS


class Anchors:
    def __init__(self):
        self.records = set()
        self.fail = False
        self.on_persist = None
        self.confirm_result = None
        self.persist_result = None

    def confirm(self, record):
        if self.confirm_result is not None:
            return self.confirm_result
        return record.ref in self.records and not self.fail

    def persist(self, record):
        if self.on_persist:
            self.on_persist(record)
        if self.fail:
            return False
        self.records.add(record.ref)
        return True if self.persist_result is None else self.persist_result


class Evidence:
    """Explicit fixture allowlist, NOT a production authority/evidence verifier."""
    def __init__(self, sig):
        self.records = {}
        self.allowed = set()
        self.sig = sig
        self.commits = set()
        self.mapping = True
        self.committed_result = True
        self.qualification_mapping_result = True
        self.missing_supporting_evidence = False
        self.external_result = True
        self.binding = True

    def authenticate(self, record, now):
        if record.ref not in self.allowed or self.records.get(record.ref) != record:
            raise ValueError("unauthenticated fixture")
        return context(record.ref.issuer_namespace)

    def resolve(self, reference, now):
        try:
            return self.records[reference]
        except KeyError:
            raise ValueError("unresolved synthetic evidence") from None

    def committed(self, event, now):
        return self.committed_result if event.ref in self.commits else False

    def registration_mapping(self, *args):
        return self.mapping

    def qualification_mapping(self, record, decision, qualification, *args):
        if self.missing_supporting_evidence:
            return False
        return self.qualification_mapping_result

    def validate_external(self, record, now):
        return self.external_result if record.ref in self.allowed else False

    def projections(self, record, now):
        return {k: c.decode_value(c.SealRef, v) for k, v in record.core["payload"].items()}

    def binding_inputs(self, *args):
        if not self.binding:
            return None, None
        return ref("PreparationIdentity"), ref("EndpointIdentity")


class Live:
    def __init__(self, evidence, add):
        self.evidence, self.add = evidence, add
        self.valid = True
        self.validate_result = None
        self.limit = 100000
        self.causes = {}
        self.expected_observation = ref("BindingObservation")
        self.expected_fence = 1
        self.change_fence_on_call = False
        self.validate_calls = 0
        self.observations = {self.expected_observation}

    @contextmanager
    def serialized(self, event):
        yield  # synthetic single-thread fixture, no production concurrency claim

    def validate(self, *args):
        self.validate_calls += 1
        event, _, observation = args[:3]
        if self.change_fence_on_call and self.validate_calls == 2:
            self.expected_fence = 2
        if self.validate_result is not None:
            return self.validate_result
        payload = event.core["payload"]
        fence = payload["fence_generation"]
        obs_refs = tuple(c.decode_value(c.SealRef, value)
                         for value in payload["observation_refs"])
        return (self.valid and fence == self.expected_fence
                and observation == self.expected_observation
                and observation in obs_refs and observation in self.observations)

    def envelope(self, *args):
        return self.limit

    def reason(self, cause, event, now):
        record = self.add(c.Reason(reason_code=cause, explanation="synthetic rejection " + cause))
        self.causes[record.ref] = cause
        return record.ref

    def initial_head(self, namespace):
        return 1, ref("IDAllocation", namespace)


class Stage3BTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.sig = FixtureSignatures()
        self.ctx = context(NS)
        self.ev = Evidence(self.sig)
        self.anchors = Anchors()
        self.store = r.ReceiverStore(os.path.join(self.tmp.name, "receiver.sqlite"), self.anchors)
        self.addCleanup(self.store.close)
        self.live = Live(self.ev, self.add)
        self.verifier = a.StructuralVerifier(self.sig, self.ev)
        self.receiver = r.ProtectedReceiver(self.store, self.verifier, self.ctx, self.sig, self.live, lambda: 20)
        self.build(b"contract Fixture {}\r\n")

    def add_record(self, record):
        self.ev.records[record.ref] = record
        self.ev.allowed.add(record.ref)
        return record

    def add(self, payload, event=None):
        if type(payload) in a.TYPES or type(payload) is r.SourceReceipt:
            return self.add_record(a.issue(payload, self.ctx, self.sig, event=event))
        return self.add_record(self.ctx.issue(payload, self.sig, event=event))

    def event_fields(self, event_id=None):
        suffix = getattr(self, "_build_index", 1)
        return dict(event_id=event_id or c.IDRef(record_type="QualificationDecisionEventID", issuer_namespace=NS,
            value="qualificationdecisioneventid:" + str(suffix)), occurred_at=10, sequence=8,
            previous_head_ref=ref("Registration"))

    def external(self, kind, payload):
        # Exact OPEN schemas are deliberately NOT defined/accepted by production.
        template = self.ctx.issue(c.Reason(reason_code="fixture", explanation="fixture"), self.sig).core
        template.update(record_type=kind, payload=c.primitive(payload))
        sig = dict(algorithm="Ed25519", value=self.sig.sign(self.ctx, c.signature_input(template)).hex())
        return self.add_record(c.SignedRecord(c.canonical_json(dict(codec=c.CODEC, core=template, signature=sig,
            seal=dict(algorithm="sha256", digest=c.seal_digest(template, sig))))))

    def build(self, data, counter_seed=0):
        self._build_index = counter_seed + 1
        self.data = data
        # Use the actual ordered Stage 3A API, not replacement Run construction.
        fixture = fixtures.Stage3ATests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        authority_record = fixture.ctx.issue(fixture.auth, self.sig,
            event=dict(event_id=c.IDRef(record_type="SealingComponentAuthorizationID", issuer_namespace=NS,
                value="sealingcomponentauthorizationid:1"), occurred_at=0, sequence=1, previous_head_ref=ref("IDAllocation")))
        fixture.authority = authority_record.ref
        fixture.deps.records[fixture.authority] = fixture.auth
        fixture.component = replace(fixture.component, authority_ref=fixture.authority)
        if counter_seed:
            for record_type in ("RunID", "RegistrationID", "IDAllocationID", "NonceReservationID"):
                fixture.store.db.execute("INSERT INTO counters VALUES(?,?,?)", (NS, record_type, counter_seed))
        self.add_record(authority_record)
        rid, _ = fixture.reg.allocate(now=1)
        fixture.reg.reserve_nonce(rid, now=2)
        snapshot = fixture.reg.acquire_snapshot(rid, source=data, component=fixture.component,
            component_context=fixture.party_ctx, now=3)
        self.addCleanup(snapshot.close)
        scope = fixture.scope(snapshot)
        commitment = fixture.commit(rid, snapshot, scope)
        run = fixture.run_seal(rid, scope)
        fixture.attest(rid, snapshot)
        registration = fixture.register(rid)
        for value_ref, payload in fixture.deps.records.items():
            if type(payload) in (c.DutyTerms, c.PreworkTerms):
                self.add_record(fixture.party_ctx.issue(payload, self.sig))
        for record in (scope, commitment, run, registration):
            self.add_record(record)
        for row in fixture.store.db.execute("SELECT encoded FROM events"):
            self.add_record(c.SignedRecord(row[0]))
        candidate = fixture.store.db.execute("SELECT attestation FROM candidates WHERE registration_id=?", (rid.value,)).fetchone()
        self.add_record(c.SignedRecord(candidate[0]))
        self.run, self.scope, self.commitment, self.registration = run, scope, commitment, registration
        deployment = self.external("Deployment", dict(configuration_digest=ref("ConfigurationIdentity"),
            operating_envelope_ref=ref("OperatingEnvelope")))
        observer = self.external("ObserverAuthority", {})
        suffix = str(self._build_index)
        qid = c.IDRef(record_type="QualificationID", issuer_namespace=NS, value="qualificationid:" + suffix)
        ticket = c.IDRef(record_type="DecisionTicket", issuer_namespace=NS, value="decisionticket:" + suffix)
        qr = self.add(a.QualificationRecord(qualification_id=qid, qualification_ref=qid, issuer_id="fixture",
            issuer_decision_ref=ticket, supporting_evidence_refs=(), deployment_ref=deployment.ref,
            observer_ref=observer.ref, preparation_ref=ref("PreparationIdentity"),
            configuration_digest=ref("ConfigurationIdentity"), service_scope_ref=scope.ref,
            operating_envelope_ref=ref("OperatingEnvelope"), endpoint_ref=ref("EndpointIdentity"), run_ref=run.ref,
            variant="single-sol", effective_from=10, expires_at=100, revocation_rules_ref=ref("RevocationRules")))
        decision = self.add(a.QualificationDecisionEvent(qualification_id=qid, decision_ticket=ticket,
            record_ref=qr.ref, registration_ref=registration.ref, run_ref=run.ref, deployment_ref=deployment.ref,
            decision="approve", decision_at=10, effective_from=10, expires_at=100, supporting_evidence_refs=()), self.event_fields())
        qualification = self.add(a.Qualification(qualification_id=qid, qualification_ref=qid, owner_approval_ref=ticket,
            issuer_id="fixture", qualification_record_ref=qr.ref, decision_event_ref=decision.ref, variant="single-sol",
            run_ref=run.ref, deployment_ref=deployment.ref, observer_ref=observer.ref, scope_ref=scope.ref,
            effective_from=10, expires_at=100))
        eid = c.IDRef(record_type="AdmissionEventID", issuer_namespace=NS, value="admissioneventid:" + suffix)
        self.ap = a.Admission(evaluator_version="lbs-consolidated-evaluator-design-v1", approval_ref=eid, run=run,
            qualification=qualification, observer=observer, deployment=deployment, scope=scope,
            qualification_record_ref=qr.ref, qualification_decision_ref=decision.ref, registration_ref=registration.ref)
        self.admission = self.add(self.ap)
        self.ep = a.AdmissionEvent(admission_event_id=eid, admission_ref=self.admission.ref,
            identity=c.decode_value(c.SourceCommitment, commitment.core["payload"]).identity, run_ref=run.ref,
            registration_ref=registration.ref, qualification_record_ref=qr.ref, qualification_decision_ref=decision.ref,
            consent_refs=(ref("ConsentDecision"),), observation_refs=(ref("BindingObservation"),),
            consumption="reserved-once", fence_generation=1)
        self.set_event(self.ep)

    def set_event(self, payload):
        self.event = self.add(payload, self.event_fields(payload.admission_event_id))
        self.ev.commits.add(self.event.ref)
        self.anchors.records.add(self.event.ref)

    def receive(self, data=None, artifact="Fixture.sol"):
        return self.receiver.receive(self.event, source=io.BytesIO(self.data if data is None else data),
            artifact_id=artifact, observation_ref=ref("BindingObservation"))

    def scope_payload(self):
        return c.decode_value(c.Scope, self.scope.core["payload"])

    def reject(self, cause, **kwargs):
        supplied = kwargs.get("data", self.data)
        with self.assertRaises(r.Rejected) as caught:
            self.receive(**kwargs)
        receipt = caught.exception.receipt
        payload = a.read_record(receipt, self.ctx, self.sig)[1]
        self.assertEqual(payload.outcome, "rejected")
        self.assertEqual(self.live.causes[payload.reason_ref], cause)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM receiver_objects").fetchone()[0], 0)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM receiver_claims").fetchone()[0], 1)
        self.assertEqual(self.store.db.execute("SELECT n FROM counters WHERE type='PinnedObjectID'").fetchone()[0], 1)
        self.assertEqual(payload.run_ref, self.run.ref)
        self.assertEqual(payload.admission_ref, self.event.ref)
        self.assertEqual(payload.commitment_ref, self.commitment.ref)
        self.assertEqual(payload.scope_ref, self.scope.ref)
        self.assertEqual(payload.artifact_id, kwargs.get("artifact", "Fixture.sol"))
        self.assertEqual(payload.observation_ref, ref("BindingObservation"))
        self.assertEqual((payload.received_at, payload.verified_at), (20, 20))
        self.assertEqual(payload.verified_encoding, c.ENCODING)
        self.assertIn(receipt.ref, self.anchors.records)
        self.assertIsInstance(payload.reason_ref, c.SealRef)
        self.verifier.read(self.verifier.resolve(payload.reason_ref, payload.verified_at), "Reason", payload.verified_at)
        expected_bytes = b"" if cause in ("overflow", "wrong-artifact") else supplied
        self.assertEqual(payload.verified_size_bytes, len(expected_bytes))
        self.assertEqual(payload.verified_fingerprint,
            c.source_fingerprint(expected_bytes))
        with self.assertRaises(ValueError):
            self.receiver.pinned(receipt)
        with self.assertRaisesRegex(ValueError, "second intake"):
            self.receive()
        return receipt

    def resign(self, envelope):
        """Synthetic signature/seal refresh, including deliberately invalid codec inputs."""
        ctx = context(envelope["core"]["issuer_namespace"])
        signature = dict(algorithm="Ed25519",
            value=self.sig.sign(ctx, c.signature_input(envelope["core"])).hex())
        envelope["signature"] = signature
        envelope["seal"] = dict(algorithm="sha256", digest=c.seal_digest(envelope["core"], signature))
        return c.SignedRecord(c.canonical_json(envelope))

    @contextmanager
    def graph_case(self):
        """Keep every structural subcase independent of previous mutations."""
        records, event = self.ev.records.copy(), self.event
        try:
            self.verifier.verify(event, now=20)
            yield
        finally:
            self.ev.records, self.event = records, event

    def rewrite_graph(self, changes):
        """Change named payload fields; reseal dependent edges without changing other values.

        Only a synthetic fixture operation. Previous-head history is left alone:
        independent history authentication belongs to the registration mapping port.
        """
        originals, memo = self.ev.records.copy(), {}
        def walk(value):
            if type(value) is list:
                return [walk(v) for v in value]
            if type(value) is dict:
                if value.get("kind") == "seal":
                    key = c.decode_value(c.SealRef, value)
                    if key in originals:
                        return c.primitive(rebuild(key).ref)
                if set(value) == {"codec", "core", "signature", "seal"}:
                    key = c.SignedRecord(c.canonical_json(value)).ref
                    if key in originals:
                        return rebuild(key).envelope
                return {k: walk(v) for k, v in value.items()}
            return value
        def rebuild(key):
            if key in memo:
                return memo[key]
            old = originals[key]
            env = old.envelope
            for name, value in changes.get(key, {}).items():
                self.assertNotEqual(env["core"]["payload"][name], c.primitive(value))
                env["core"]["payload"][name] = c.primitive(value)
            env["core"]["payload"] = walk(env["core"]["payload"])
            new = old if env == old.envelope else self.resign(env)
            memo[key] = new
            self.add_record(new)
            return new
        self.event = rebuild(self.event.ref)
        self.ev.commits.add(self.event.ref)
        self.anchors.records.add(self.event.ref)
        return memo

    def no_read(self, observation=None):
        source = unittest.mock.Mock()
        with self.assertRaises(ValueError):
            self.receiver.receive(self.event, source=source, artifact_id="Fixture.sol",
                observation_ref=observation if observation is not None else ref("BindingObservation"))
        source.read.assert_not_called()
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM receiver_claims").fetchone()[0], 0)

    def test_structural_identity_registration_and_scope_edges_fail_closed(self):
        run = c.decode_value(c.Run, self.run.core["payload"])
        cp = c.decode_value(c.SourceCommitment, self.commitment.core["payload"])
        reg = c.decode_value(c.Registration, self.registration.core["payload"])
        other_identity = replace(cp.identity, run_id=replace(run.run_id, value="runid:999"))
        cases = (
            (self.event.ref, "identity", other_identity),
            (self.commitment.ref, "identity", other_identity),
            (self.registration.ref, "identity", other_identity),
            (self.event.ref, "registration_ref", ref("Registration")),
            (self.admission.ref, "registration_ref", ref("Registration")),
            (self.run.ref, "registration_id_ref", replace(run.registration_id_ref, value="registrationid:999")),
            (self.commitment.ref, "registration_id_ref", replace(cp.registration_id_ref, value="registrationid:999")),
            (self.registration.ref, "run_ref", ref("Run")),
            (self.registration.ref, "commitment_ref", ref("SourceCommitment")),
            (self.registration.ref, "scope_ref", ref("Scope")),
            (self.run.ref, "scope_ref", ref("Scope")),
            (self.commitment.ref, "scope_ref", ref("Scope")),
            (self.run.ref, "seal_nonce", "0" * 64),
            (self.run.ref, "stage_roster", ("other-stage", "validation")),
            (self.admission.ref, "approval_ref", replace(self.ap.approval_ref, value="admissioneventid:999")),
            (self.event.ref, "qualification_record_ref", ref("QualificationRecord")),
            (self.event.ref, "qualification_decision_ref", ref("QualificationDecisionEvent")),
        )
        for key, field, value in cases:
            with self.subTest(record=key.record_type, field=field), self.graph_case():
                self.rewrite_graph({key: {field: value}})
                self.no_read()

    def test_nonce_attestation_component_and_allocation_edges_fail_closed(self):
        reg = c.decode_value(c.Registration, self.registration.core["payload"])
        att = c.decode_value(c.IdentityAttestation, self.ev.records[reg.attestation_ref].core["payload"])
        nonce = c.decode_value(c.NonceReservation, self.ev.records[reg.nonce_reservation_ref].core["payload"])
        cases = [(reg.nonce_reservation_ref, "seal_nonce", "0" * 64),
            (reg.nonce_reservation_ref, "identity", replace(nonce.identity,
                run_id=replace(nonce.identity.run_id, value="runid:999"))),
            (reg.nonce_reservation_ref, "registration_id_ref", replace(reg.registration_id, value="registrationid:999")),
            (reg.allocation_ref, "allocations", ()),
            (reg.component_authority_ref, "party_id", "other-party"),
            (reg.component_authority_ref, "component_id", "other-component"),
            (reg.component_authority_ref, "effective_from", 50)]
        for field, value in (("snapshot_id", "other-snapshot"), ("run_ref", ref("Run")),
                ("commitment_ref", ref("SourceCommitment")), ("scope_ref", ref("Scope")),
                ("component_authority_ref", ref("SealingComponentAuthorization")),
                ("party_id", "other-party"), ("component_version", "other-version"),
                ("code_hash", "0" * 64), ("config_hash", "0" * 64),
                ("registration_id_ref", replace(reg.registration_id, value="registrationid:999")),
                ("identity", replace(att.identity, run_id=replace(att.identity.run_id, value="runid:999"))),
                ("sealed_at", 7)):
            cases.append((reg.attestation_ref, field, value))
        for key, field, value in cases:
            with self.subTest(record=key.record_type, field=field), self.graph_case():
                self.rewrite_graph({key: {field: value}})
                if key.record_type == "IDAllocation" and field == "allocations" and value == ():
                    with self.assertRaisesRegex(ValueError, "ID allocations must be nonempty and unique"):
                        self.verifier.verify(self.event, now=20)
                else:
                    with self.assertRaisesRegex(ValueError, "allocation/nonce/attestation/component closure"):
                        self.verifier.verify(self.event, now=20)
        for key in (reg.nonce_reservation_ref, reg.attestation_ref, reg.component_authority_ref, reg.allocation_ref):
            with self.subTest(missing=key.record_type), self.graph_case():
                del self.ev.records[key]
                self.no_read()

    def test_admission_embedded_qualification_observer_deployment_scope_mismatch(self):
        for field, value in (("run_ref", ref("Run")), ("scope_ref", ref("Scope")),
                ("deployment_ref", ref("Deployment")), ("observer_ref", ref("ObserverAuthority"))):
            with self.subTest(field=field), self.graph_case():
                self.rewrite_graph({self.ap.qualification.ref: {field: value}})
                with self.assertRaisesRegex(ValueError, "Admission identity/commitment/qualification closure"):
                    self.verifier.verify(self.event, now=20)

    def test_admission_replaced_embedded_records_do_not_match_prior_closure(self):
        replacements = {
            "observer": self.external("ObserverAuthority", {"synthetic_distinct_record": True}),
            "deployment": self.external("Deployment", dict(configuration_digest=ref("ConfigurationIdentity"),
                operating_envelope_ref=ref("OperatingEnvelope"), synthetic_distinct_record=True)),
            "scope": self.add(replace(self.scope_payload(), declared_at=4)),
            "qualification": self.add(replace(a.read_record(self.ap.qualification, self.ctx, self.sig)[1],
                issuer_id="different-issuer")),
        }
        for field, record in replacements.items():
            with self.subTest(embedded=field), self.graph_case():
                self.rewrite_graph({self.admission.ref: {field: record.envelope}})
                with self.assertRaisesRegex(ValueError, "Admission identity/commitment/qualification closure"):
                    self.verifier.verify(self.event, now=20)

    def test_scope_prework_duty_and_reason_dependencies_required(self):
        scope = c.decode_value(c.Scope, self.scope.core["payload"])
        duty = scope.plans[0].duty_ref
        for key in (scope.prework_ref, duty):
            with self.subTest(missing=key.record_type), self.graph_case():
                del self.ev.records[key]
                self.no_read()
        with self.graph_case():
            self.rewrite_graph({scope.prework_ref: {"requested_scope": ()}})
            with self.assertRaisesRegex(ValueError, "PreworkTerms mismatch"):
                self.verifier.verify(self.event, now=20)
        # A valid all-excluded Scope exercises the otherwise unused Reason edge.
        region = scope.original_scope[0]
        reason = self.add(c.Reason(reason_code="excluded", explanation="synthetic owner exclusion"))
        plans = tuple(replace(plan, obligations=tuple(o for o in plan.obligations if o.kind != "source"))
                      for plan in scope.plans)
        prework = self.ev.records[scope.prework_ref]
        self.rewrite_graph({self.scope.ref: {"admitted_scope": (), "exclusions": (region,),
            "exclusion_reason_refs": (reason.ref,), "plans": plans},
            prework.ref: {"requested_plans": plans}})
        self.verifier.verify(self.event, now=20)
        del self.ev.records[reason.ref]
        self.no_read()

    def test_admission_event_envelope_id_must_equal_payload_id(self):
        env = self.event.envelope
        env["core"]["event_id"]["value"] = "admissioneventid:999"
        bad = self.resign(env)
        with self.assertRaisesRegex(ValueError, "event_id must equal admission_event_id"):
            a.read_record(bad, self.ctx, self.sig)

    def test_qualification_decision_and_registration_mismatched_edges(self):
        reg = c.decode_value(c.Registration, self.registration.core["payload"])
        decision = a.read_record(self.ev.records[self.ap.qualification_decision_ref], self.ctx, self.sig)[1]
        cases = []
        for field, value in (("registration_ref", ref("Registration")), ("run_ref", ref("Run")),
                ("record_ref", ref("QualificationRecord")), ("deployment_ref", ref("Deployment")),
                ("qualification_id", replace(decision.qualification_id, value="qualificationid:999")),
                ("decision_ticket", replace(decision.decision_ticket, value="decisionticket:999")),
                ("effective_from", 11), ("expires_at", 99)):
            cases.append((self.ap.qualification_decision_ref, field, value, "qualification closure"))
        for field, value in (("component_id", "other-component"), ("component_version", "other-version"),
                ("code_hash", "0" * 64), ("config_hash", "0" * 64),
                ("sealing_party_id", "other-party"), ("registered_at", 7)):
            cases.append((self.registration.ref, field, value, "allocation/nonce/attestation/component closure"))
        for key, field, value, error in cases:
            with self.subTest(record=key.record_type, field=field), self.graph_case():
                self.rewrite_graph({key: {field: value}})
                with self.assertRaisesRegex(ValueError, error):
                    self.verifier.verify(self.event, now=20)

    def test_scope_bounds_partition_and_roster_rejected_by_structural_codec(self):
        scope = self.scope_payload()
        cases = ({"admitted_scope": ()}, {"exclusion_reason_refs": (ref("Reason"),)},
            {"plans": (scope.plans[0], scope.plans[0])},
            {"original_scope": (replace(scope.original_scope[0], end=len(self.data) + 1),)})
        for changes in cases:
            with self.subTest(field=next(iter(changes))), self.graph_case():
                self.rewrite_graph({self.scope.ref: changes})
                self.no_read()

    def test_qualification_and_record_intervals_cover_use(self):
        rr, dr, qr = self.ap.qualification_record_ref, self.ap.qualification_decision_ref, self.ap.qualification.ref
        for field, value in (("effective_from", 21), ("expires_at", 20)):
            with self.subTest(record="Qualification-with-matching-record-and-decision", field=field), self.graph_case():
                # Keep interval bindings equal to reach the temporal check itself.
                self.rewrite_graph({key: {field: value} for key in (rr, dr, qr)})
                with self.assertRaisesRegex(ValueError, "qualification expired/not effective"):
                    self.verifier.verify(self.event, now=20)
        for field, value in (("effective_from", 21), ("expires_at", 20)):
            with self.subTest(record="QualificationRecord-only", field=field), self.graph_case():
                self.rewrite_graph({rr: {field: value}})
                with self.assertRaisesRegex(ValueError, "mismatched binding"):
                    self.verifier.verify(self.event, now=20)

    def test_qualification_deny_invalid_decision_interval_and_missing_evidence(self):
        with self.graph_case():
            self.rewrite_graph({self.ap.qualification_decision_ref: {"decision": "deny"}})
            with self.assertRaisesRegex(ValueError, "qualification closure"):
                self.verifier.verify(self.event, now=20)
        decision = a.read_record(self.ev.records[self.ap.qualification_decision_ref], self.ctx, self.sig)[1]
        with self.assertRaisesRegex(ValueError, "decision/interval"):
            replace(decision, effective_from=decision.expires_at)
        with self.graph_case():
            self.rewrite_graph({self.ap.qualification_decision_ref: {"effective_from": decision.expires_at}})
            with self.assertRaisesRegex(ValueError, "decision/interval"):
                self.verifier.verify(self.event, now=20)
        evidence_ref = ref("QualificationEvidence")
        self.rewrite_graph({key: {"supporting_evidence_refs": (evidence_ref,)}
            for key in (self.ap.qualification_record_ref, self.ap.qualification_decision_ref)})
        self.verifier.verify(self.event, now=20)
        for control in ("qualification_mapping_result", "missing_supporting_evidence"):
            with self.subTest(control=control):
                setattr(self.ev, control, control == "missing_supporting_evidence")
                with self.assertRaisesRegex(ValueError, "qualification ticket/authority/evidence"):
                    self.verifier.verify(self.event, now=20)
                setattr(self.ev, control, control != "missing_supporting_evidence")

    def test_correct_structural_closure_and_exact_payloads(self):
        self.verifier.verify(self.event, now=20)
        self.assertEqual(self.admission.core["payload"]["run"], self.run.envelope)
        self.assertEqual(self.event.core["event_id"], self.event.core["payload"]["admission_event_id"])
        self.assertNotIn("encoded", json.dumps(self.admission.envelope))

    def test_structural_fingerprint_mismatch(self):
        cp = c.decode_value(c.SourceCommitment, self.commitment.core["payload"])
        bad = replace(cp, artifacts=(replace(cp.artifacts[0], source_fingerprint="0" * 64),))
        # Inject a fresh signed commitment and Run with inconsistent Scope inventory.
        record = self.ctx.issue(bad, self.sig, _construction=c._CONSTRUCTION)
        self.add_record(record)
        run = c.decode_value(c.Run, self.run.core["payload"])
        badrun = self.add_record(self.ctx.issue(replace(run, source_commitment=record.ref), self.sig, _construction=c._CONSTRUCTION))
        self.admission = self.add(replace(self.ap, run=badrun))
        self.set_event(replace(self.ep, admission_ref=self.admission.ref, run_ref=badrun.ref))
        with self.assertRaises(ValueError):
            self.verifier.verify(self.event, now=20)

    def test_wrong_run(self):
        self.set_event(replace(self.ep, run_ref=ref("Run")))
        with self.assertRaises(ValueError):
            self.verifier.verify(self.event, now=20)

    def test_missing_registration_mapping(self):
        self.ev.mapping = False
        with self.assertRaises(ValueError):
            self.verifier.verify(self.event, now=20)

    def test_unauthenticated_admission(self):
        self.ev.allowed.remove(self.admission.ref)
        with self.assertRaises(ValueError):
            self.verifier.verify(self.event, now=20)

    def test_unchecked_binding_refused(self):
        self.ev.binding = False
        with self.assertRaises(ValueError):
            self.verifier.verify(self.event, now=20)

    def test_no_admission_no_read_no_storage(self):
        source = unittest.mock.Mock()
        with self.assertRaises(ValueError):
            self.receiver.receive(None, source=source, artifact_id="Fixture.sol", observation_ref=ref("BindingObservation"))
        source.read.assert_not_called()
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM receiver_claims").fetchone()[0], 0)

    def test_uncommitted_no_read(self):
        self.ev.commits.clear()
        source = unittest.mock.Mock()
        with self.assertRaises(ValueError):
            self.receiver.receive(self.event, source=source, artifact_id="Fixture.sol", observation_ref=ref("BindingObservation"))
        source.read.assert_not_called()

    def test_accept_pin_descriptor_write_protection_exact_octets(self):
        receipt = self.receive()
        with self.receiver.pinned(receipt) as snapshot:
            self.assertEqual(os.pread(snapshot._fd, len(self.data), 0), self.data)
            with self.assertRaises(OSError):
                os.pwrite(snapshot._fd, b"x", 0)

    def test_wrong_bytes(self):
        self.reject("fingerprint-mismatch", data=b"x" * len(self.data))

    def test_truncation(self):
        self.reject("truncation", data=self.data[:-1])

    def test_overflow(self):
        self.reject("overflow", data=self.data + b"x")

    def test_wrong_artifact(self):
        self.reject("wrong-artifact", artifact="Other.sol")

    def test_malformed_utf8_committed(self):
        self.build(b"contract X {}\xff")
        self.reject("malformed-utf8")

    def test_bom_committed(self):
        self.build(b"\xef\xbb\xbfcontract X {}")
        self.reject("bom")

    def test_normalization_different_bytes_is_fingerprint_mismatch(self):
        self.build("// éo\u0308\ncontract X {}".encode())
        self.reject("fingerprint-mismatch", data="// e\u0301ö\ncontract X {}".encode())

    def test_committed_decomposed_utf8_is_verified_without_normalization(self):
        data = "// e\u0301o\u0308\ncontract X {}".encode("utf-8")
        self.build(data)
        receipt = self.receive(data=data)
        payload = a.read_record(receipt, self.ctx, self.sig)[1]
        self.assertEqual(payload.outcome, "verified")
        with self.receiver.pinned(receipt) as snapshot:
            self.assertEqual(os.pread(snapshot._fd, len(data), 0), data)

    def test_rejection_overflow_and_malformed_utf8_burn_claim_and_allocation(self):
        for case in ("overflow", "malformed-utf8"):
            with self.subTest(case=case):
                fixture = Stage3BTests()
                fixture.setUp()
                try:
                    data = fixture.data + b"x"
                    if case == "malformed-utf8":
                        data = b"contract X {}\xff"
                        fixture.build(data)
                    fixture.reject(case, data=data)
                finally:
                    fixture.doCleanups()

    def test_admission_event_refs_and_fence_are_validated_before_source_read(self):
        for name in ("empty-consent", "duplicate-consent", "empty-observation", "duplicate-observation"):
            with self.subTest(case=name):
                kwargs = {"consent_refs": ()} if name == "empty-consent" else {}
                if name == "duplicate-consent":
                    kwargs = {"consent_refs": (ref("ConsentDecision"), ref("ConsentDecision"))}
                if name == "empty-observation":
                    kwargs = {"observation_refs": ()}
                if name == "duplicate-observation":
                    kwargs = {"observation_refs": (ref("BindingObservation"), ref("BindingObservation"))}
                with self.assertRaisesRegex(ValueError, "missing/duplicate"):
                    replace(self.ep, **kwargs)
                with self.graph_case():
                    self.rewrite_graph({self.event.ref: kwargs})
                    self.no_read()
        with self.assertRaisesRegex(ValueError, "expected U"):
            replace(self.ep, fence_generation=-1)
        self.set_event(replace(self.ep, fence_generation=0))
        self.no_read()
        self.set_event(self.ep)
        self.live.validate_calls = 0
        self.live.change_fence_on_call = True
        with self.assertRaises(r.Rejected) as caught:
            self.receive()
        self.assertEqual(str(caught.exception), "live-revalidation-failed")
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM receiver_objects").fetchone()[0], 0)

    def test_observation_wrong_type_unresolved_and_mismatch_fail_before_read(self):
        cases = ("wrong-type", "wrong-discriminator", "unresolved", "event-mismatch", "live-mismatch")
        original = ref("BindingObservation")
        other = replace(original, digest="0" * 64)
        for case in cases:
            with self.subTest(case=case):
                self.set_event(self.ep)
                self.live.expected_observation = original
                observation = original
                if case == "wrong-type":
                    observation = ref("OtherObservation")
                elif case == "wrong-discriminator":
                    observation = c.IDRef(record_type="BindingObservation", issuer_namespace=NS,
                        value="bindingobservation:1")
                elif case == "unresolved":
                    # Both equality checks succeed; only evidence membership fails.
                    self.set_event(replace(self.ep, observation_refs=(other,)))
                    self.live.expected_observation = observation = other
                elif case == "event-mismatch":
                    self.set_event(replace(self.ep, observation_refs=(other,)))
                else:
                    self.live.expected_observation = other
                self.no_read(observation)

    def test_required_ports_accept_literal_true_only(self):
        # None is the normal-behavior sentinel for Anchors/Live controls, so
        # explicitly patch their methods for the missing-result case.
        ports = ("committed", "registration_mapping", "qualification_mapping",
                 "external", "live", "anchor-confirm", "anchor-persist")
        for port in ports:
            for value in (None, 1):
                with self.subTest(port=port, value=value):
                    fixture = Stage3BTests()
                    fixture.setUp()
                    try:
                        targets = {"committed": (fixture.ev, "committed_result"),
                            "registration_mapping": (fixture.ev, "mapping"),
                            "qualification_mapping": (fixture.ev, "qualification_mapping_result"),
                            "external": (fixture.ev, "external_result")}
                        if port in targets:
                            target, field = targets[port]
                            setattr(target, field, value)
                            fixture.no_read()
                        else:
                            target, method = {"live": (fixture.live, "validate"),
                                "anchor-confirm": (fixture.anchors, "confirm"),
                                "anchor-persist": (fixture.anchors, "persist")}[port]
                            control = {"live": "validate_result", "anchor-confirm": "confirm_result",
                                       "anchor-persist": "persist_result"}[port]
                            setattr(target, control, value)
                            options = {"wraps": getattr(target, method)} if value == 1 else {"return_value": None}
                            with patch.object(target, method, **options) as called:
                                source = unittest.mock.Mock()
                                with self.assertRaisesRegex(ValueError, "missing/unauthenticated/unverifiable"):
                                    fixture.receiver.receive(fixture.event, source=source,
                                        artifact_id="Fixture.sol", observation_ref=ref("BindingObservation"))
                                called.assert_called_once()
                                source.read.assert_not_called()
                                claims = fixture.store.db.execute("SELECT COUNT(*) FROM receiver_claims").fetchone()[0]
                                self.assertEqual(claims, 1 if port == "anchor-persist" else 0)
                    finally:
                        fixture.doCleanups()

    def test_receipt_anchor_failure_refuses_original_bytes_after_reopen(self):
        receipts = []
        def fail_receipt(record):
            if record.ref.record_type == "SourceReceipt":
                receipts.append(record)
                self.anchors.fail = True
        self.anchors.on_persist = fail_receipt
        with self.assertRaises(ValueError):
            self.receive()
        original_bytes = self.store.db.execute("SELECT encoded FROM receiver_receipts").fetchone()[0]
        self.assertEqual(original_bytes, receipts[0].encoded)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM receiver_objects").fetchone()[0], 1)
        self.anchors.fail = False
        self.assertNotIn(receipts[0].ref, self.anchors.records)
        second_store = r.ReceiverStore(os.path.join(self.tmp.name, "receiver.sqlite"), self.anchors)
        self.addCleanup(second_store.close)
        second = r.ProtectedReceiver(second_store, self.verifier, self.ctx, self.sig, self.live, lambda: 20)
        with self.assertRaises(ValueError):
            second.pinned(c.SignedRecord(original_bytes))

    def test_admission_codec_rejects_malformed_wrong_type_shape_and_seal(self):
        for original in (self.admission, self.event):
            for case in ("envelope-field", "wrong-type", "wrong-record-family", "payload-shape",
                    "bad-seal", "bad-signature", "malformed-json"):
                with self.subTest(record=original.ref.record_type, case=case):
                    env = original.envelope
                    if case == "envelope-field":
                        env.pop("signature")
                    elif case == "wrong-type":
                        env["core"]["record_type"] = "UnreviewedAdmission"
                    elif case == "wrong-record-family":
                        # A valid Reason envelope is still not an Admission/Event.
                        bad = self.add(c.Reason(reason_code="wrong-family", explanation="synthetic"))
                        with self.assertRaises(ValueError):
                            self.verifier.read(bad, original.ref.record_type, 20)
                        continue
                    elif case == "payload-shape":
                        field = "approval_ref" if original is self.admission else "observation_refs"
                        env["core"]["payload"][field] = [] if original is self.admission else {}
                    elif case == "bad-seal":
                        env["seal"]["digest"] = "0" * 64
                    elif case == "bad-signature":
                        env["signature"]["value"] = "0" * 128
                        env["seal"]["digest"] = c.seal_digest(env["core"], env["signature"])
                    bad = (c.SignedRecord(b"{") if case == "malformed-json" else
                        self.resign(env) if case in ("wrong-type", "payload-shape") else
                        c.SignedRecord(c.canonical_json(env)))
                    with self.assertRaises(ValueError):
                        a.read_record(bad, self.ctx, self.sig)

    def test_pinned_rejects_tampered_and_inconsistent_signed_receipts(self):
        receipt = self.receive()
        payload = a.read_record(receipt, self.ctx, self.sig)[1]
        for field, value in (("artifact_id", "other.sol"), ("commitment_ref", ref("SourceCommitment")),
                ("pinned_object_id", replace(payload.pinned_object_id, value="pinnedobjectid:999")),
                ("verified_fingerprint", "0" * 64), ("verified_size_bytes", len(self.data) + 1)):
            with self.subTest(field=field):
                env = receipt.envelope
                self.assertNotEqual(env["core"]["payload"][field], c.primitive(value))
                env["core"]["payload"][field] = c.primitive(value)
                bad = self.resign(env)
                # Bypass only the synthetic anchoring gate, to reach durable comparison.
                self.anchors.records.add(bad.ref)
                a.read_record(bad, self.ctx, self.sig)
                with self.assertRaisesRegex(ValueError, "receipt/object not durable and consistent"):
                    self.receiver.pinned(bad)
        tampered = receipt.envelope
        tampered["core"]["payload"]["artifact_id"] = "tampered.sol"
        with self.assertRaisesRegex(ValueError, "seal mismatch"):
            self.receiver.pinned(c.SignedRecord(c.canonical_json(tampered)))
        bad_sig = receipt.envelope
        bad_sig["signature"]["value"] = "0" * 128
        bad_sig["seal"]["digest"] = c.seal_digest(bad_sig["core"], bad_sig["signature"])
        with self.assertRaisesRegex(ValueError, "fixture authentication failure"):
            self.receiver.pinned(c.SignedRecord(c.canonical_json(bad_sig)))
        reason = self.add(c.Reason(reason_code="tampered", explanation="synthetic"))
        outcome = receipt.envelope
        outcome["core"]["payload"]["outcome"] = "rejected"
        outcome["core"]["payload"]["reason_ref"] = c.primitive(reason.ref)
        with self.assertRaisesRegex(ValueError, "unusable pinned ID"):
            self.receiver.pinned(self.resign(outcome))

    def test_pinned_rejects_durable_commitment_and_fingerprint_inconsistency(self):
        receipt = self.receive()
        original = self.store.db.execute("SELECT commitment_key,fingerprint FROM receiver_objects").fetchone()
        for column, value in (("commitment_key", c.canonical_json(ref("SourceCommitment"))),
                ("fingerprint", "0" * 64)):
            with self.subTest(column=column):
                self.store.db.execute("UPDATE receiver_objects SET " + column + "=?", (value,))
                with self.assertRaisesRegex(ValueError, "durable object identity mismatch"):
                    self.receiver.pinned(receipt)
                self.store.db.execute("UPDATE receiver_objects SET commitment_key=?,fingerprint=?", original)

    def test_pinned_allocation_ids_are_unique_across_two_runs(self):
        first = self.receive()
        first_payload = a.read_record(first, self.ctx, self.sig)[1]
        self.build(self.data, counter_seed=1)
        second = self.receive()
        second_payload = a.read_record(second, self.ctx, self.sig)[1]
        self.assertNotEqual(first_payload.run_ref, second_payload.run_ref)
        first_event = self.ev.records[first_payload.admission_ref]
        self.assertNotEqual(first_event.core["payload"]["identity"], self.event.core["payload"]["identity"])
        self.assertNotEqual(first_payload.pinned_object_id, second_payload.pinned_object_id)
        self.assertEqual(self.store.db.execute("SELECT n FROM counters WHERE type='PinnedObjectID'").fetchone()[0], 2)
        for receipt in (first, second):
            with self.receiver.pinned(receipt) as snapshot:
                self.assertEqual(os.pread(snapshot._fd, len(self.data), 0), self.data)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM receiver_objects").fetchone()[0], 2)

    def test_second_intake_refused_after_success(self):
        self.receive()
        with self.assertRaisesRegex(ValueError, "second intake"):
            self.receive()

    def test_second_intake_refused_after_rejection(self):
        self.reject("truncation", data=b"")
        with self.assertRaisesRegex(ValueError, "second intake"):
            self.receive()

    def test_live_withdrawal_during_stream(self):
        outer = self
        class Withdraw(io.BytesIO):
            def read(self, n):
                outer.live.valid = False
                return super().read(n)
        with self.assertRaises(r.Rejected) as caught:
            self.receiver.receive(self.event, source=Withdraw(self.data), artifact_id="Fixture.sol",
                observation_ref=ref("BindingObservation"))
        self.assertEqual(str(caught.exception), "live-revalidation-failed")
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM receiver_objects").fetchone()[0], 0)

    def test_no_access_until_receipt_and_anchor_durable(self):
        seen = []
        def before_anchor(record):
            if record.ref.record_type == "SourceReceipt":
                seen.append(record)
                self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM receiver_receipts").fetchone()[0], 1)
                self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM receiver_objects").fetchone()[0], 1)
                with self.assertRaises(ValueError):
                    self.receiver.pinned(record)
        self.anchors.on_persist = before_anchor
        receipt = self.receive()
        self.assertEqual(seen, [receipt])
        with self.receiver.pinned(receipt) as snapshot:
            self.assertEqual(os.pread(snapshot._fd, len(self.data), 0), self.data)

    def test_quarantine_closed_on_rejection(self):
        files = []
        original = tempfile.TemporaryFile
        def capture(*args, **kwargs):
            value = original(*args, **kwargs)
            files.append(value)
            return value
        with patch.object(r.tempfile, "TemporaryFile", capture):
            self.reject("fingerprint-mismatch", data=b"x" * len(self.data))
        self.assertTrue(files and all(f.closed for f in files))

    def test_missing_anchor_and_live_state_no_read(self):
        for which in ("anchor", "live"):
            with self.subTest(which=which):
                self.anchors.fail = which == "anchor"
                self.live.valid = which != "live"
                source = unittest.mock.Mock()
                with self.assertRaises(ValueError):
                    self.receiver.receive(self.event, source=source, artifact_id="Fixture.sol", observation_ref=ref("BindingObservation"))
                source.read.assert_not_called()

    def test_envelope_overflow_no_read(self):
        self.live.limit = 1
        source = unittest.mock.Mock()
        with self.assertRaises(ValueError):
            self.receiver.receive(self.event, source=source, artifact_id="Fixture.sol", observation_ref=ref("BindingObservation"))
        source.read.assert_not_called()

    def test_codec_unknown_fields_and_signature_rejected(self):
        env = self.event.envelope
        env["core"]["payload"]["extra"] = True
        with self.assertRaises(ValueError):
            a.read_record(c.SignedRecord(c.canonical_json(env)), self.ctx, self.sig)
        env = self.event.envelope
        env["signature"]["value"] = "0" * 128
        with self.assertRaises(ValueError):
            a.read_record(c.SignedRecord(c.canonical_json(env)), self.ctx, self.sig)

    def test_all_thirteen_binding_mismatches_fail_closed(self):
        original_r = self.ev.records[self.ap.qualification_record_ref]
        original_d = self.ev.records[self.ap.qualification_decision_ref]
        original_q = self.ap.qualification
        rp = a.read_record(original_r, self.ctx, self.sig)[1]
        dp = a.read_record(original_d, self.ctx, self.sig)[1]
        qp = a.read_record(original_q, self.ctx, self.sig)[1]
        names = ("qualification_ref", "issuer_decision_ref", "deployment_ref", "observer_ref",
            "preparation_ref", "endpoint_ref", "configuration_digest", "service_scope_ref",
            "operating_envelope_ref", "run_ref", "variant", "effective_from", "expires_at")
        self.assertEqual(len(names), 13)
        self.assertEqual(len(set(names)), 13)
        for number, name in enumerate(names, 1):
            with self.subTest(binding=name):
                value = getattr(rp, name)
                if type(value) is c.IDRef:
                    value = replace(value, value=value.record_type.lower() + ":2")
                elif type(value) is c.SealRef:
                    value = replace(value, digest="0" * 64)
                elif type(value) is int:
                    value += 1
                else:
                    value += "-different"
                self.assertNotEqual(value, getattr(rp, name))
                changes = {name: value}
                if name == "qualification_ref":
                    # Schema requires this alias; it is deliberately additional.
                    # Decision and embedded Qualification retain their matching IDs;
                    # assert binding 1 specifically, excluding earlier closure errors.
                    changes["qualification_id"] = value
                rr = self.add(replace(rp, **changes))
                dd = self.add(replace(dp, record_ref=rr.ref), self.event_fields())
                qq = self.add(replace(qp, qualification_record_ref=rr.ref, decision_event_ref=dd.ref))
                admission = self.add(replace(self.ap, qualification=qq,
                    qualification_record_ref=rr.ref, qualification_decision_ref=dd.ref))
                self.set_event(replace(self.ep, admission_ref=admission.ref,
                    qualification_record_ref=rr.ref, qualification_decision_ref=dd.ref))
                with self.assertRaisesRegex(ValueError, "^unchecked/mismatched binding " + str(number) + "$"):
                    self.verifier.verify(self.event, now=20)

    def test_structural_verifier_does_not_call_source_fingerprint(self):
        with patch.object(c, "source_fingerprint", side_effect=AssertionError("source accessed")):
            self.verifier.verify(self.event, now=20)

    def test_anchor_failure_burns_claim_and_allocation_without_read(self):
        def fail_allocation(record):
            if record.ref.record_type == "IDAllocation":
                self.anchors.fail = True
        self.anchors.on_persist = fail_allocation
        source = unittest.mock.Mock()
        with self.assertRaises(ValueError):
            self.receiver.receive(self.event, source=source, artifact_id="Fixture.sol",
                observation_ref=ref("BindingObservation"))
        source.read.assert_not_called()
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM receiver_claims").fetchone()[0], 1)
        self.assertEqual(self.store.db.execute("SELECT n FROM counters WHERE type='PinnedObjectID'").fetchone()[0], 1)
        self.anchors.fail = False
        with self.assertRaisesRegex(ValueError, "second intake"):
            self.receive()

    def test_receipt_anchor_failure_never_exposes_pin(self):
        receipts = []
        def fail_receipt(record):
            if record.ref.record_type == "SourceReceipt":
                receipts.append(record)
                self.anchors.fail = True
        self.anchors.on_persist = fail_receipt
        with self.assertRaises(ValueError):
            self.receive()
        self.assertEqual(len(receipts), 1)
        with self.assertRaises(ValueError):
            self.receiver.pinned(receipts[0])

    def test_reopened_store_preserves_one_intake(self):
        self.receive()
        second_store = r.ReceiverStore(os.path.join(self.tmp.name, "receiver.sqlite"), self.anchors)
        self.addCleanup(second_store.close)
        second = r.ProtectedReceiver(second_store, self.verifier, self.ctx, self.sig, self.live, lambda: 20)
        source = unittest.mock.Mock()
        with self.assertRaisesRegex(ValueError, "second intake"):
            second.receive(self.event, source=source, artifact_id="Fixture.sol", observation_ref=ref("BindingObservation"))
        source.read.assert_not_called()

    def test_stream_exception_rejects_without_object(self):
        class Broken:
            def read(self, n):
                raise OSError("synthetic interrupted stream")
        with self.assertRaises(r.Rejected) as caught:
            self.receiver.receive(self.event, source=Broken(), artifact_id="Fixture.sol",
                observation_ref=ref("BindingObservation"))
        self.assertEqual(str(caught.exception), "stream-or-quarantine-failure")
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM receiver_objects").fetchone()[0], 0)

    def test_durable_object_tampering_refuses_pin(self):
        receipt = self.receive()
        self.store.db.execute("UPDATE receiver_objects SET source=?", (b"tampered",))
        with self.assertRaisesRegex(ValueError, "identity mismatch"):
            self.receiver.pinned(receipt)


if __name__ == "__main__":
    unittest.main()
