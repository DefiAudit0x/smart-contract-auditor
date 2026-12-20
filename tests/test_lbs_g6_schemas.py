"""G6 implemented payload codec tests. Synthetic fixtures only; no keys."""

import hashlib
import json
import unittest
from dataclasses import replace

from w1.lbs import canonical as c
from w1.lbs import evidence as legacy
from w1.lbs import g6_schemas as g
from w1.lbs.endpoint import destination, endpoint_urls

ROOT = "a" * 64
NS = "lbs:" + ROOT + ":registration:test"
U_MAX = 2**63 - 1


def seal(kind, ch):
    return c.SealRef(record_type=kind, issuer_namespace=NS, digest=ch * 64)


def idref(kind, n):
    return c.IDRef(record_type=kind, issuer_namespace=NS,
                   value=kind.lower() + ":" + str(n))


def make_scope(declared_at=3, excluded=False):
    artifact = c.DeclaredArtifact(artifact_id="Fixture.sol", size_bytes=10,
                                  encoding="utf-8-strict-lossless",
                                  source_fingerprint="f" * 64)
    full = c.Region(artifact_id="Fixture.sol", start=0, end=10)
    admitted = c.Region(artifact_id="Fixture.sol", start=0, end=5) if excluded else full
    exclusions = (c.Region(artifact_id="Fixture.sol", start=5, end=10),) if excluded else ()
    duty = seal("DutyTerms", "2")
    plans = []
    for i, stage_id in enumerate(("audit", "validation")):
        obs = [c.Obligation(obligation_ref=duty, kind="source",
                            region=admitted, producing_stage=None)]
        if i:
            obs.append(c.Obligation(obligation_ref=duty, kind="upstream",
                                    region=None, producing_stage="audit"))
        plans.append(c.StagePlan(stage_id=stage_id, duty_ref=duty,
                                 obligations=tuple(obs)))
    return c.Scope(
        inventory=(artifact,), original_scope=(full,), admitted_scope=(admitted,),
        exclusions=exclusions,
        exclusion_reason_refs=(seal("Reason", "3"),) if excluded else (),
        plans=tuple(plans), declared_at=declared_at,
        prework_ref=seal("PreworkTerms", "4"))


def make_run(scope, nonce="0" * 64, roster=("audit", "validation")):
    return c.Run(run_id=idref("RunID", 1), registration_authority=NS,
                 registration_id_ref=idref("RegistrationID", 1),
                 source_commitment=seal("SourceCommitment", "d"),
                 scope_ref=seal("Scope", "e"), stage_roster=roster,
                 seal_nonce=nonce)


def make_stage(scope):
    plan = scope.plans[0]
    return g.Stage(stage_id=plan.stage_id, run_ref=seal("Run", "1"),
                   duty_ref=plan.duty_ref, obligations=plan.obligations)


def make_binding(stage, n=1):
    return g.Binding(stage=stage, attempt_id=idref("AttemptID", n))


def blob(record_type, size, ch="b"):
    return c.BlobRef(record_type=record_type, issuer_namespace=NS,
                     digest=ch * 64, size_bytes=size)


def make_mapping():
    return g.Mapping(
        source=c.Region(artifact_id="Input.sol", start=0, end=4),
        target=c.Region(artifact_id="Output.sol", start=2, end=6))


def make_literal():
    return g.Literal(
        target=c.Region(artifact_id="Output.sol", start=6, end=9),
        data=blob("LiteralData", 3))


def make_transformation():
    return g.Transformation(
        operation="copy-and-append", inputs=("Input.sol",), output="Output.sol",
        mappings=(make_mapping(),), literals=(make_literal(),),
        actor_ref=seal("AuthorityGrant", "a"),
        evidence_ref=seal("TransformationEvidence", "b"))


def make_region_evidence():
    return g.RegionEvidence(
        attempt_ref=seal("Attempt", "c"), scope_ref=seal("Scope", "d"),
        artifacts=(
            c.DeclaredArtifact(artifact_id="Input.sol", size_bytes=4,
                               encoding=c.ENCODING, source_fingerprint="1" * 64),
            c.DeclaredArtifact(artifact_id="Output.sol", size_bytes=9,
                               encoding=c.ENCODING, source_fingerprint="2" * 64)),
        transformations=(make_transformation(),), final_artifact_id="Output.sol")


def make_review_receipt():
    return g.ReviewReceipt(
        kind="independent_acceptance", subject_ref=seal("Attempt", "e"),
        observed_ref=seal("Result", "f"),
        authority_ref=seal("AuthorityGrant", "a"),
        evidence_ref=seal("ReviewEvidence", "b"), state="pass",
        invoked_at=10, reviewed_at=11, expires_at=12, revoked=False)


def make_request_preparation(stage):
    return g.RequestPreparation(
        binding=make_binding(stage),
        source_receipt_ref=seal("SourceReceipt", "a"),
        pinned_object_id=idref("PinnedObjectID", 1),
        preparation_identity_ref=seal("PreparationIdentity", "c"),
        prepared_prompt_ref=blob("PreparedPrompt", 12, "d"),
        prepared_entity_ref=blob("PreparedEntity", 5, "e"),
        byte_mappings=(
            g.ByteMapping(
                region=c.Region(artifact_id="Fixture.sol", start=0, end=4),
                prompt_start=0, prompt_end=4),
            g.ByteMapping(
                region=c.Region(artifact_id="Fixture.sol", start=4, end=8),
                prompt_start=6, prompt_end=10),
        ))



def make_connection(stage, port):
    return g.Connection(
        binding=make_binding(stage), configured_url=endpoint_urls(port)[0],
        requested_destination=destination(port), actual_peer=destination(port),
        connection_id=idref("ConnectionID", 1),
        listener_ref=seal("ListenerEvidence", "5"),
        process_ref=seal("ProcessEvidence", "6"),
        network_namespace_ref=seal("NetworkNamespaceEvidence", "7"),
        same_host_loopback_only_proof_ref=seal("LoopbackEvidence", "8"),
        disabled_routes_proof_ref=seal("RouteIsolationEvidence", "9"),
        proxies_disabled=True, redirects_disabled=True,
        dns_aliases_disabled=True, fallback_disabled=True, ollama_port=port)


def make_transport_handoff(stage):
    return g.TransportHandoff(
        identity=c.RunIdentity(registration_authority=NS,
                               run_id=idref("RunID", 1)),
        run_ref=seal("Run", "1"),
        admission_ref=seal("AdmissionEvent", "2"),
        stage_id=stage.stage_id,
        attempt_id=idref("AttemptID", 1),
        connection_id=idref("ConnectionID", 1),
        dispatch_ref=seal("DispatchAuthorization", "3"),
        fence_generation=0,
        serialized_head=seal("LedgerEvent", "4"),
        transport_boundary_id="boundary-1",
        request_digest="a" * 64,
        request_bytes=1,
        handoff_at=0)


def make_raw_response_extraction(stage):
    return g.RawResponseExtraction(
        binding=make_binding(stage),
        connection_id=idref("ConnectionID", 1),
        handoff_ref=seal("TransportHandoff", "2"),
        request_entity_digest="a" * 64,
        raw_response_ref=blob("RawResponse", 1, "b"),
        raw_capture_point="client-response-entity-before-json",
        byte_representation=(
            "HTTP entity bytes after transfer framing; no content encoding"),
        status_code=200,
        result_text_ref=blob("ExtractedResultText", 0, "c"),
        extraction_method="strict-utf8-json-response-v1")


def make_handoff_response_proof(stage):
    return g.HandoffResponseProof(
        binding=make_binding(stage), connection_id=idref("ConnectionID", 1),
        handoff_ref=seal("TransportHandoff", "2"),
        raw_response_extraction_ref=seal("RawResponseExtraction", "3"),
        request_digest="a" * 64, response_blob_ref=blob("RawResponse", 1, "b"),
        handoff_sequence=1, response_sequence=2,
        observer_authority_ref=seal("ObserverAuthority", "4"))


def make_result(stage):
    return g.Result(
        binding=make_binding(stage),
        connection_id=idref("ConnectionID", 1),
        handoff_response_proof_ref=seal("HandoffResponseProof", "4"),
        raw_response_extraction_ref=seal("RawResponseExtraction", "3"),
        request_entity_digest="a" * 64,
        raw_response_ref=blob("RawResponse", 1, "b"),
        raw_capture_point="client-response-entity-before-json",
        byte_representation=(
            "HTTP entity bytes after transfer framing; no content encoding"),
        status_code=200,
        result_text_ref=blob("ExtractedResultText", 0, "c"),
        extraction_method="strict-utf8-json-response-v1")


def make_round_trip_proof(stage):
    return g.RoundTripProof(
        binding=make_binding(stage),
        result_ref=seal("Result", "5"),
        handoff_response_proof_ref=seal("HandoffResponseProof", "4"),
        request_entity_digest="a" * 64,
        prepared_prompt_digest="b" * 64,
        decoded_prompt_digest="b" * 64,
        requested_model_tag="llama3",
        raw_response_digest="c" * 64,
        result_text_digest="d" * 64)


def make_submission(stage, successful=True):
    delivered = blob("DeliveredEntity", 5, "e") if successful else None
    decoded = blob("DecodedPrompt", 12, "d") if successful else None
    return g.Submission(
        binding=make_binding(stage),
        observer_authority_ref=seal("ObserverAuthority", "1"),
        deployment_ref=seal("Deployment", "2"),
        connection_ref=seal("Connection", "3"),
        prepared_prompt_ref=blob("PreparedPrompt", 12, "d"),
        prepared_entity_ref=blob("PreparedEntity", 5, "e"),
        delivered_entity_ref=delivered,
        decoded_prompt_ref=decoded,
        preparation_change_ref=None,
        capture_point="producer-http-client-send",
        capture_method_ref=seal("CaptureMethod", "4"),
        capture_kind="DELIVERED" if successful else "PREPARED",
        send_outcome="complete" if successful else "failure",
        handoff_order=1,
        response_order=2 if successful else None,
        send_evidence_ref=seal("SendEvidence", "5"),
        method="POST",
        path="/api/generate",
        authenticated=False,
        fresh_invocation=successful,
        handoff_response_proof_ref=(
            seal("HandoffResponseProof", "6") if successful else None),
        round_trip_proof_ref=seal("RoundTripProof", "7") if successful else None,
        result_ref=seal("Result", "8") if successful else None)


def make_attempt(stage):
    return g.Attempt(
        binding=make_binding(stage),
        submission_ref=seal("Submission", "1"),
        history_refs=(seal("HistoryEvent", "2"), seal("HistoryEvent", "3")),
        disclosure_ref=seal("Disclosure", "4"),
        prework_election_ref=seal("PreworkElection", "5"),
        selection_reason_ref=seal("Reason", "6"),
        retained_attempt_refs=(seal("Attempt", "7"),))


def make_history_event(stage, sequence=1, kind="change"):
    return g.HistoryEvent(
        binding=make_binding(stage),
        sequence=sequence,
        kind=kind,
        actor_ref=seal("AuthorityGrant", "1"),
        occurred_at=0,
        reason_ref=seal("Reason", "2"),
        evidence_ref=seal("HistoryEvidence", "3"),
        previous_ref=seal("HistoryEvent", "4") if sequence else None,
        prior_attempt_ref=seal("Attempt", "5") if kind == "retry" else None,
        invalidated_grant_refs=(seal("AuthorityGrant", "6"),),
        replacement_disclosure_ref=seal("Disclosure", "7"))


def make_observer_authority():
    return g.ObserverAuthority(
        observer_id="observer-1",
        implementation_version="1.0.0",
        implementation_digest="a" * 64,
        configuration_digest="b" * 64,
        evidence_method="attestation",
        scope_ref=seal("ObserverScopeTerms", "1"),
        trust_basis_ref=seal("TrustRules", "2"),
        effective_rules_ref=seal("ValidityRules", "3"),
        revocation_rules_ref=seal("RevocationRules", "4"),
        approval_ref=seal("ObserverAuthorization", "5"))


def make_issuer_authority():
    return g.IssuerAuthority(
        issuer_id=NS,
        approval_ref=seal("AuthorityGrant", "1"),
        qualified_record_refs=(seal("QualificationRecord", "2"),
                               seal("QualificationRecord", "3")),
        effective_from=10, expires_at=20, revoked=False)


def make_observed_identity():
    return g.ObservedIdentity(
        deployment_ref=seal("Deployment", "1"),
        observer_ref=seal("ObserverAuthority", "2"),
        preparation_ref=seal("PreparationIdentity", "3"),
        configuration_digest="c" * 64,
        operating_envelope_ref=seal("OperatingEnvelope", "4"),
        endpoint_ref=seal("EndpointIdentity", "5"))


def make_revocation_event(sequence=0, effective_at=10,
                          kind="qualification_revoked"):
    return g.RevocationEvent(
        log_id=NS, qualification_id=NS,
        qualification_ref=seal("QualificationRecord", "2"),
        issuer_id=NS, sequence=sequence,
        previous_ref=None if sequence == 0 else seal("RevocationEvent", "9"),
        kind=kind, reason_ref=seal("Reason", "4"),
        effective_at=effective_at,
        affected_claim_refs=(seal("ClaimReferences", "5"),))


def make_revocation_log():
    return g.RevocationLog(
        log_id=NS,
        events=(make_revocation_event(sequence=0, effective_at=10),
                make_revocation_event(sequence=1, effective_at=11,
                                      kind="drift")))



def make_observation(stage_id="audit"):
    return g.Observation(
        stage_id=stage_id,
        attempt_id=idref("AttemptID", 1),
        snapshot_ref=seal("Snapshot", "1"),
        deployment_ref=seal("Deployment", "2"),
        connection_ref=seal("Connection", "3"),
        listener_ref=seal("ListenerEvidence", "4"),
        process_ref=seal("ProcessEvidence", "5"),
        network_namespace_ref=seal("NetworkNamespaceEvidence", "6"),
        configured_url="http://127.0.0.1:11434/api/generate",
        requested_destination="127.0.0.1:11434",
        actual_peer="127.0.0.1:11434",
        capture_point="producer-http-client-send",
        capture_kind="DELIVERED",
        send_outcome="complete",
        fresh_invocation=True,
        invoked_at=10,
        request_entity_digest="a" * 64,
        raw_response_digest="b" * 64,
        result_text_digest="c" * 64)


def make_stage_decision():
    return g.StageDecision(
        attempt_ref=seal("Attempt", "1"),
        status="SUBMISSION_VERIFIED",
        reason_ref=seal("Reason", "2"),
        evidence_refs=(seal("Attempt", "3"), seal("Submission", "4")))


def make_integrity_decision():
    return g.IntegrityDecision(
        status="MISMATCH",
        reason_ref=seal("Reason", "5"),
        evidence_refs=(seal("Attempt", "6"),))


def make_gate(name="qualification", state="pass"):
    return g.Gate(
        name=name, state=state,
        evidence_ref=None if state == "unknown" else seal("ReviewReceipt", "7"))


def make_run_decision():
    return g.RunDecision(
        stage_decision_refs=(seal("StageDecision", "1"),
                             seal("StageDecision", "2")),
        gates=tuple(make_gate(name) for name in (
            "qualification", "context", "completion", "integrity",
            "governance", "independent_acceptance")))


def make_claim_references():
    return g.ClaimReferences(
        acceptance_ref=seal("RunDecision", "1"),
        per_stage_subset_refs=(seal("StageSubset", "2"),
                               seal("StageSubset", "3")),
        common_subset_ref=seal("SubmittedSubset", "4"),
        findings_ref=seal("Findings", "5"),
        report_ref=blob("Report", 10, "c"))


def make_stage_subset(state="KNOWN", regions=None):
    if regions is None:
        regions = ((c.Region(artifact_id="Fixture.sol", start=0, end=2),
                    c.Region(artifact_id="Fixture.sol", start=4, end=6))
                   if state == "KNOWN" else ())
    return g.StageSubset(
        snapshot_ref=seal("Snapshot", "1"), run_ref=seal("Run", "2"),
        stage_id="audit", attempt_ref=seal("Attempt", "3"),
        attempt_id=idref("AttemptID", 1),
        region_evidence_ref=seal("RegionEvidence", "4"), state=state,
        interface_submitted_subset=regions,
        known_omissions=(c.Region(artifact_id="Fixture.sol", start=2, end=4),),
        source_duty_status="SUBMISSION_VERIFIED",
        context_duty_status="MISMATCH",
        upstream_duty_status="INCONCLUSIVE", diagnostics=("diagnostic",))


def make_submitted_subset(state="KNOWN", refs=None, common=None):
    if refs is None:
        refs = (seal("StageSubset", "5"), seal("StageSubset", "6"))
    if common is None:
        common = ((c.Region(artifact_id="Fixture.sol", start=0, end=2),)
                  if state == "KNOWN" else ())
    return g.SubmittedSubset(
        snapshot_ref=seal("Snapshot", "1"), run_ref=seal("Run", "2"),
        mandatory_stages=("audit", "validation"),
        stage_subset_refs=refs, state=state,
        common_interface_submitted_subset=common)


def make_disclosure(phase="work"):
    region = c.Region(artifact_id="Fixture.sol", start=0, end=4)
    final = phase == "release"
    return g.Disclosure(
        phase=phase, issued_at=10, run_ref=seal("Run", "1"),
        snapshot_ref=seal("Snapshot", "2"),
        qualification_ref=seal("QualificationRecord", "3"),
        deployment_ref=seal("Deployment", "4"),
        observer_ref=seal("ObserverAuthority", "5"),
        original_requested_scope=(region,), admitted_source_scope=(region,),
        proposed_source_scope=() if final else (region,), known_omissions=(),
        duty_refs=(seal("DutyTerms", "6"), seal("DutyTerms", "7")),
        service_limitations="service limits",
        findings_limitations="findings limits",
        trust_assumptions="trust assumptions",
        operating_envelope_ref=seal("OperatingEnvelope", "8"),
        actual_conditions_ref=seal("ActualConditions", "9"),
        submitted_subset_ref=seal("SubmittedSubset", "a") if final else None,
        verification_ref=seal("Verification", "b") if final else None,
        claim_references_ref=seal("ClaimReferences", "c") if final else None,
        result_refs=(seal("Result", "d"), seal("Result", "e")) if final else (),
        raw_response_digests=("1" * 64, "2" * 64) if final else (),
        result_text_digests=("3" * 64, "4" * 64) if final else (),
        report_ref=blob("Report", 10, "f") if final else None,
        work_disclosure_ref=seal("Disclosure", "a") if final else None)


def make_consent_event(action="authorize", sequence=0):
    invalidating = action == "invalidate"
    return g.ConsentEvent(
        sequence=sequence,
        previous_ref=seal("ConsentEvent", "1") if sequence else None,
        occurred_at=11, actor_ref=seal("ConsentAuthority", "2"),
        authentication_ref=seal("AuthenticationEvidence", "3"),
        decision_ref=seal("ConsentDecision", "4"),
        disclosure_ref=seal("Disclosure", "5"), phase="work",
        action=action, dimension="scope" if action == "authorize" else None,
        invalidated_grant_refs=(seal("ConsentEvent", "6"),) if invalidating else (),
        reason="material change" if invalidating else None,
        replacement_disclosure_ref=None)


def make_consent_ledger():
    refs = (seal("ConsentEvent", "1"), seal("ConsentEvent", "2"))
    return g.ConsentLedger(event_refs=refs, head_ref=refs[-1])


def make_released_record():
    return g.ReleasedRecord(
        disclosure_ref=seal("Disclosure", "1"),
        consent_ledger_ref=seal("ConsentLedger", "2"),
        work_grant_refs=(seal("ConsentEvent", "3"), seal("ConsentEvent", "4")),
        release_grant_refs=(seal("ConsentEvent", "5"), seal("ConsentEvent", "6")),
        verification_ref=seal("Verification", "7"), released_at=12,
        claim="LIMITED LOOPBACK ANALYSIS; limited findings.")


def make_delivery_payload():
    return g.DeliveryPayload(
        released_record_ref=seal("ReleasedRecord", "1"),
        qualification_id="qualification:fixture",
        qualification_record_ref=seal("QualificationRecord", "2"),
        report_ref=blob("Report", 10, "3"), revocation_status="EFFECTIVE")


def make_registry_event(sequence=0, kind="evaluation", status="effective",
                        previous=None, target=None):
    return g.RegistryEvent(
        registry_id="lbs:registry:fixture",
        acceptance_list_id="lbs:acceptance:fixture",
        sequence=sequence,
        previous_ref=previous,
        kind=kind,
        verification_ref=seal("Verification", "1"),
        target_ref=target,
        authority_ref=seal("AuthorityGrant", "2"),
        reason_ref=seal("Reason", "3"),
        occurred_at=10 + sequence,
        revocation_status=status)


def make_lbs_registry(event_refs=(), trusted_refs=()):
    return g.LBSRegistry(
        registry_version="lbs-registry-v1",
        acceptance_list_version="lbs-acceptance-list-v1",
        registry_id="lbs:registry:fixture",
        acceptance_list_id="lbs:acceptance:fixture",
        authority_ref=seal("AuthorityGrant", "2"),
        trusted_verification_refs=trusted_refs,
        event_refs=event_refs,
        head_ref=event_refs[-1] if event_refs else None)


def make_verification():
    return g.Verification(
        evaluator_version="lbs-verifier-v1",
        admission_ref=seal("AdmissionEvent", "1"),
        qualification_ref=seal("QualificationRecord", "2"),
        scope_ref=seal("Scope", "3"),
        run_ref=seal("Run", "4"),
        variant="default",
        observer_ref=seal("ObserverAuthority", "5"),
        evaluated_at=10,
        expires_at=20,
        attempt_refs=(seal("Attempt", "6"), seal("Attempt", "7")),
        stage_ids=("audit", "validation"),
        stage_statuses=("SUBMISSION_VERIFIED", "INCONCLUSIVE"),
        boundary_statuses=("SUBMISSION_VERIFIED", "INCONCLUSIVE"),
        provenance_statuses=("SUBMISSION_VERIFIED", "INCONCLUSIVE"),
        obligation_statuses=("SUBMISSION_VERIFIED", "INCONCLUSIVE"),
        gates=tuple(make_gate(name) for name in (
            "qualification", "context", "completion", "integrity",
            "governance", "independent_acceptance")),
        actual_observations=(make_observation("audit"),
                             make_observation("validation")),
        observation_refs=(seal("Observation", "8"), seal("Observation", "9")),
        unknowns=("unsupported context",),
        evidence_refs=(seal("Verification", "a"), seal("ReviewReceipt", "b")),
        revocation_status="effective")




def make_row12_values():
    return (
        g.WorkerLease(run_ref=seal("Run", "1"), attempt_id=idref("AttemptID", 1),
                      worker_namespace=NS, authority_ref=seal("AuthorityGrant", "2"),
                      fence_generation=1, issued_at=10, expires_at=20),
        g.ModelAccessBlockEvent(run_ref=seal("Run", "1"),
                                attempt_id=idref("AttemptID", 1),
                                authority_ref=seal("EmergencyAuthority", "3"),
                                reason_ref=seal("Reason", "4"), occurred_at=15),
        g.ProviderStopRequestEvent(run_ref=seal("Run", "1"),
                                   attempt_id=idref("AttemptID", 1),
                                   provider_id="provider-1",
                                   authority_ref=seal("EmergencyAuthority", "3"),
                                   reason_ref=seal("Reason", "4"), occurred_at=15),
        g.EmergencyAuthority(subject_namespace=NS, run_ref=seal("Run", "1"),
                             reason_ref=seal("Reason", "4"), valid_from=10,
                             valid_until=20, revocation_status="effective"),
        g.ConsentAuthority(subject_namespace=NS, dimension="work",
                           scope_ref=seal("Scope", "5"), valid_from=10,
                           valid_until=20, revocation_status="effective"),
        g.AuthorityGrant(grantor_namespace=NS, grantee_namespace=NS,
                         role="observer", action="observe", scope_digest="6" * 64,
                         prior_grant_ref=None, valid_from=10, valid_until=20,
                         revocation_status="effective"),
        g.MigrationAuthority(subject_namespace=NS,
                             compatibility_policy_ref=seal("CompatibilityPolicy", "7"),
                             valid_from=10, valid_until=20,
                             revocation_status="effective"),
        g.CompatibilityPolicy(from_version="v1", to_version="v2",
                              policy_digest="8" * 64,
                              authority_ref=seal("MigrationAuthority", "9"),
                              effective_from=10, effective_until=20),
        g.ObserverAuthorization(observer_namespace=NS,
                                scope_terms_ref=seal("ObserverScopeTerms", "a"),
                                implementation_digest="b" * 64,
                                configuration_digest="c" * 64,
                                trust_rules_ref=seal("TrustRules", "d"),
                                validity_rules_ref=seal("ValidityRules", "e"),
                                revocation_rules_ref=seal("RevocationRules", "f"),
                                valid_from=10, valid_until=20,
                                revocation_status="effective"),
        g.TrustRules(version="v1", rules_digest="1" * 64,
                     authority_ref=seal("AuthorityGrant", "2"),
                     effective_from=10, effective_until=20),
        g.ValidityRules(version="v1", rules_digest="2" * 64,
                        authority_ref=seal("AuthorityGrant", "2"),
                        effective_from=10, effective_until=20),
        g.RevocationRules(version="v1", rules_digest="3" * 64,
                          authority_ref=seal("AuthorityGrant", "2"),
                          effective_from=10, effective_until=20),
        g.QualificationEvidence(qualification_id=idref("QualificationID", 1),
                                deployment_ref=seal("Deployment", "4"),
                                evidence_refs=(seal("RuntimeBuild", "5"),),
                                method_ref=seal("CaptureMethod", "6"),
                                observed_at=15),
        g.RoleKeyEvent(role="registration", role_key_id="key-1",
                       public_key_ed25519="7" * 64, valid_from=10,
                       valid_until=30, overlap_until=20, action="activate",
                       prior_role_event_ref=None, reason_ref=seal("Reason", "4")),
        g.Deployment(deployment_id="dep-1", runtime_build_ref=seal("RuntimeBuild", "1"),
                     configuration_ref=seal("ConfigurationIdentity", "2"),
                     requested_model_tag="model:1",
                     manifest_ref=seal("ModelManifest", "3"),
                     weight_blob_refs=(blob("WeightBlob", 10, "4"),),
                     complete_weights_inventory_ref=seal("WeightsInventory", "5"),
                     tokenizer_ref=seal("TokenizerIdentity", "6"),
                     template_ref=seal("TemplateIdentity", "7"),
                     adapters_ref=seal("AdaptersInventory", "8"),
                     quantization_ref=seal("QuantizationIdentity", "9"),
                     qualification_id=idref("QualificationID", 1),
                     operating_envelope_ref=seal("OperatingEnvelope", "a"),
                     invocation_identity_rules_ref=seal("InvocationIdentityRules", "b"),
                     drift_controls_ref=seal("DriftControls", "c")),
    )


def make_remaining_values():
    qid = idref("QualificationID", 1)
    ticket = idref("DecisionTicket", 1)
    return (
        g.Qualification(
            qualification_id=qid, qualification_ref=qid,
            owner_approval_ref=ticket, issuer_id="fixture",
            qualification_record_ref=seal("QualificationRecord", "1"),
            decision_event_ref=seal("QualificationDecisionEvent", "2"),
            variant="single-sol", run_ref=seal("Run", "3"),
            deployment_ref=seal("Deployment", "4"),
            observer_ref=seal("ObserverAuthority", "5"),
            scope_ref=seal("Scope", "6"),
            effective_from=10, expires_at=100),
        g.Admission(
            evaluator_version="lbs-consolidated-evaluator-design-v1",
            approval_ref=idref("AdmissionEventID", 1),
            run_ref=seal("Run", "3"),
            qualification_ref=seal("Qualification", "7"),
            observer_ref=seal("ObserverAuthority", "5"),
            deployment_ref=seal("Deployment", "4"),
            scope_ref=seal("Scope", "6"),
            qualification_record_ref=seal("QualificationRecord", "1"),
            qualification_decision_ref=seal(
                "QualificationDecisionEvent", "2"),
            registration_ref=seal("Registration", "8")),
        g.QualificationRecord(
            qualification_id=qid, qualification_ref=qid,
            issuer_id="fixture", issuer_decision_ref=ticket,
            supporting_evidence_refs=(seal("QualificationEvidence", "9"),),
            deployment_ref=seal("Deployment", "4"),
            observer_ref=seal("ObserverAuthority", "5"),
            preparation_ref=seal("PreparationIdentity", "a"),
            configuration_digest=seal("ConfigurationIdentity", "b"),
            service_scope_ref=seal("Scope", "6"),
            operating_envelope_ref=seal("OperatingEnvelope", "c"),
            endpoint_ref=seal("EndpointIdentity", "d"),
            run_ref=seal("Run", "3"), variant="single-sol",
            effective_from=10, expires_at=100,
            revocation_rules_ref=seal("RevocationRules", "e")),
    )


class G6FirstSetTests(unittest.TestCase):
    def setUp(self):
        self.scope = make_scope()
        self.run = make_run(self.scope)
        self.stage = make_stage(self.scope)
        self.binding = make_binding(self.stage)
        self.values = {"Scope": self.scope, "Run": self.run,
                       "Stage": self.stage, "Binding": self.binding}
        self.encoders = {"Scope": g.encode_scope, "Run": g.encode_run,
                         "Stage": g.encode_stage, "Binding": g.encode_binding}
        self.decoders = {"Scope": g.decode_scope, "Run": g.decode_run,
                         "Stage": g.decode_stage, "Binding": g.decode_binding}

    # -- dependency order / first-set membership ---------------------------
    def test_dependency_order_and_first_set_membership(self):
        self.assertEqual(g.FIRST_FAMILY_SET, ("Scope", "Run", "Stage", "Binding"))
        self.assertEqual(g.IMPLEMENTED_FAMILIES,
                         g.FIRST_FAMILY_SET + ("Connection",
                                                "RequestPreparation",
                                                "TransportHandoff",
                                                "RawResponseExtraction",
                                                "HandoffResponseProof",
                                                "Result",
                                                "RoundTripProof",
                                                "Submission",
                                                "Attempt",
                                                "HistoryEvent",
                                                "ObserverAuthority",
                                                "IssuerAuthority",
                                                "ObservedIdentity",
                                                "RevocationEvent",
                                                "RevocationLog",
                                                "Mapping",
                                                "Literal",
                                                "Transformation",
                                                "RegionEvidence",
                                                "ReviewReceipt",
                                                "Observation",
                                                "Verification", "StageDecision",
                                                "IntegrityDecision", "Gate",
                                                "RunDecision", "ClaimReferences",
                                                "StageSubset", "SubmittedSubset",
                                                "Disclosure", "ConsentEvent",
                                                "ConsentLedger", "ReleasedRecord",
                                                "DeliveryPayload",
                                                "RegistryEvent", "LBSRegistry",
                                                "WorkerLease",
                                                "ModelAccessBlockEvent",
                                                "ProviderStopRequestEvent",
                                                "EmergencyAuthority",
                                                "ConsentAuthority",
                                                "AuthorityGrant",
                                                "MigrationAuthority",
                                                "CompatibilityPolicy",
                                                "ObserverAuthorization",
                                                "TrustRules", "ValidityRules",
                                                "RevocationRules",
                                                "QualificationEvidence",
                                                "RoleKeyEvent", "Deployment",
                                                "Qualification", "Admission",
                                                "QualificationRecord"))
        self.assertEqual(tuple(t.__name__ for t in g.TYPES), g.IMPLEMENTED_FAMILIES)
        self.assertNotIn("Connection", g.UNRESOLVED_FAMILIES)
        self.assertNotIn("RequestPreparation", g.UNRESOLVED_FAMILIES)
        self.assertNotIn("TransportHandoff", g.UNRESOLVED_FAMILIES)
        self.assertNotIn("RawResponseExtraction", g.UNRESOLVED_FAMILIES)
        self.assertNotIn("HandoffResponseProof", g.UNRESOLVED_FAMILIES)
        self.assertNotIn("Submission", g.UNRESOLVED_FAMILIES)
        self.assertNotIn("Attempt", g.UNRESOLVED_FAMILIES)
        self.assertNotIn("HistoryEvent", g.UNRESOLVED_FAMILIES)
        self.assertNotIn("ObserverAuthority", g.UNRESOLVED_FAMILIES)
        for name in ("IssuerAuthority", "ObservedIdentity",
                     "RevocationEvent", "RevocationLog"):
            self.assertNotIn(name, g.UNRESOLVED_FAMILIES)
        self.assertNotIn("ByteMapping", tuple(t.__name__ for t in g.TYPES))
        rows = g.FAMILY_ROWS
        # Full section 10.4 order pinned (rows 1-12 of the spec table).
        self.assertEqual(rows[0][0], ("Record", "Snapshot", "Artifact"))
        self.assertEqual(rows[1][0][:2], ("Run", "Scope"))
        self.assertEqual(rows[2][0][:2], ("Stage", "Binding"))  # explicit first step, line 289
        row3 = rows[2][0]
        self.assertEqual(row3[row3.index("RawResponseExtraction") + 1],
                         "HandoffResponseProof")
        self.assertNotIn("HandoffResponseProof", rows[-1][0])
        all_names = [n for names, _ in rows for n in names]
        self.assertEqual(len(all_names), len(set(all_names)))
        for later in ("Qualification",
                      "QualificationRecord", "Admission"):
            self.assertIn(later, all_names)
            self.assertNotIn(later, g.UNRESOLVED_FAMILIES)
            self.assertNotIn(later, g.FIRST_FAMILY_SET)
        self.assertTrue(set(g.IMPLEMENTED_FAMILIES).isdisjoint(
            g.UNRESOLVED_FAMILIES))
        for name in ("StageSubset", "SubmittedSubset"):
            self.assertNotIn(name, g.UNRESOLVED_FAMILIES)

    def test_scope_run_types_reused_not_redefined(self):
        self.assertIs(g.TYPES[0], c.Scope)
        self.assertIs(g.TYPES[1], c.Run)

    def test_connection_roundtrip(self):
        for port in (1, 11434, 65535):
            with self.subTest(port=port):
                value = make_connection(self.stage, port)
                encoded = g.encode_connection(value)
                self.assertEqual(g.encode_payload(value), encoded)
                self.assertEqual(g.decode_connection(encoded), value)
                self.assertEqual(g.decode_payload("Connection", encoded), value)
                self.assertEqual(
                    g.encode_connection(g.decode_connection(encoded)), encoded)
        with self.assertRaises(ValueError):
            g.encode_connection(self.binding)

    def test_transport_handoff_roundtrip(self):
        value = make_transport_handoff(self.stage)
        encoded = g.encode_transport_handoff(value)
        self.assertEqual(g.encode_payload(value), encoded)
        self.assertEqual(g.decode_transport_handoff(encoded), value)
        self.assertEqual(g.decode_payload("TransportHandoff", encoded), value)
        self.assertEqual(
            g.encode_transport_handoff(g.decode_transport_handoff(encoded)),
            encoded)
        self.assertEqual(set(json.loads(encoded)), {
            "identity", "run_ref", "admission_ref", "stage_id", "attempt_id",
            "connection_id", "dispatch_ref", "fence_generation",
            "serialized_head", "transport_boundary_id", "request_digest",
            "request_bytes", "handoff_at"})
        with self.assertRaises(ValueError):
            g.encode_transport_handoff(self.binding)

    def test_raw_response_extraction_roundtrip_and_generic_codec(self):
        value = make_raw_response_extraction(self.stage)
        encoded = g.encode_raw_response_extraction(value)
        self.assertEqual(g.decode_raw_response_extraction(encoded), value)
        self.assertEqual(g.encode_payload(value), encoded)
        self.assertEqual(g.decode_payload("RawResponseExtraction", encoded), value)
        self.assertEqual(
            g.encode_raw_response_extraction(
                g.decode_raw_response_extraction(encoded)), encoded)
        self.assertEqual(set(json.loads(encoded)), {
            "binding", "connection_id", "handoff_ref",
            "request_entity_digest", "raw_response_ref", "raw_capture_point",
            "byte_representation", "status_code", "result_text_ref",
            "extraction_method"})

    def test_raw_response_extraction_invalid_fields_rejected(self):
        value = make_raw_response_extraction(self.stage)
        cases = [
            ("connection_id", idref("RunID", 1)),
            ("connection_id", seal("ConnectionID", "d")),
            ("handoff_ref", seal("Run", "d")),
            ("handoff_ref", idref("TransportHandoff", 1)),
            ("raw_response_ref", blob("PreparedEntity", 1)),
            ("result_text_ref", blob("RawResponse", 0)),
            ("request_entity_digest", "g" * 64),
            ("request_entity_digest", "a" * 63),
            ("request_entity_digest", "A" * 64),
            ("raw_response_ref", blob("RawResponse", 0)),
            ("raw_capture_point", "server-response"),
            ("byte_representation", "HTTP entity bytes"),
            ("extraction_method", "json"),
            ("status_code", 199),
            ("status_code", 300),
            ("status_code", True),
        ]
        for field, bad in cases:
            with self.subTest(field=field, bad=bad):
                with self.assertRaises(ValueError):
                    replace(value, **{field: bad})
                parsed = json.loads(g.encode_raw_response_extraction(value))
                parsed[field] = c.primitive(bad)
                with self.assertRaises(ValueError):
                    g.decode_raw_response_extraction(c.canonical_json(parsed))

    def test_raw_response_extraction_strict_payload_rejected(self):
        encoded = g.encode_raw_response_extraction(
            make_raw_response_extraction(self.stage))
        parsed = json.loads(encoded)
        with self.assertRaises(ValueError):
            g.decode_raw_response_extraction(
                c.canonical_json(dict(parsed, extra_field=1)))
        for field in parsed:
            with self.subTest(missing=field):
                missing = dict(parsed)
                del missing[field]
                with self.assertRaises(ValueError):
                    g.decode_raw_response_extraction(c.canonical_json(missing))
        for bad in (encoded + b" ", b"\n" + encoded,
                    json.dumps(parsed, sort_keys=True).encode("utf-8")):
            with self.subTest(noncanonical=bad[:24]):
                with self.assertRaises(ValueError):
                    g.decode_raw_response_extraction(bad)

    def test_handoff_response_proof_roundtrip_and_generic_codec(self):
        value = make_handoff_response_proof(self.stage)
        encoded = g.encode_handoff_response_proof(value)
        self.assertEqual(g.decode_handoff_response_proof(encoded), value)
        self.assertEqual(g.encode_payload(value), encoded)
        self.assertEqual(g.decode_payload("HandoffResponseProof", encoded), value)
        self.assertEqual(g.encode_handoff_response_proof(
            g.decode_handoff_response_proof(encoded)), encoded)
        with self.assertRaises(ValueError):
            g.encode_handoff_response_proof(self.binding)

    def test_result_roundtrip_and_generic_codec(self):
        value = make_result(self.stage)
        encoded = g.encode_result(value)
        self.assertEqual(g.decode_result(encoded), value)
        self.assertEqual(g.encode_payload(value), encoded)
        self.assertEqual(g.decode_payload("Result", encoded), value)
        self.assertEqual(g.encode_result(g.decode_result(encoded)), encoded)
        self.assertEqual(set(json.loads(encoded)), {
            "binding", "connection_id", "handoff_response_proof_ref",
            "raw_response_extraction_ref", "request_entity_digest",
            "raw_response_ref", "raw_capture_point", "byte_representation",
            "status_code", "result_text_ref", "extraction_method"})

    def test_result_invalid_fields_rejected(self):
        value = make_result(self.stage)
        cases = [
            ("connection_id", idref("RunID", 1)),
            ("handoff_response_proof_ref", seal("Run", "1")),
            ("raw_response_extraction_ref", seal("Run", "2")),
            ("raw_response_ref", blob("ExtractedResultText", 1)),
            ("result_text_ref", blob("RawResponse", 0)),
            ("request_entity_digest", "g" * 64),
            ("request_entity_digest", "a" * 63),
            ("raw_response_ref", blob("RawResponse", 0)),
            ("raw_capture_point", "server-response"),
            ("byte_representation", "HTTP entity bytes"),
            ("status_code", 199),
            ("status_code", 300),
            ("status_code", True),
            ("extraction_method", "json"),
        ]
        for field, bad in cases:
            with self.subTest(field=field, bad=bad):
                with self.assertRaises(ValueError):
                    replace(value, **{field: bad})
                parsed = json.loads(g.encode_result(value))
                parsed[field] = (
                    bad if type(bad) in (int, bool) else c.primitive(bad))
                with self.assertRaises(ValueError):
                    g.decode_result(c.canonical_json(parsed))

    def test_result_strict_payload_rejected(self):
        encoded = g.encode_result(make_result(self.stage))
        parsed = json.loads(encoded)
        with self.assertRaises(ValueError):
            g.decode_result(c.canonical_json(dict(parsed, extra_field=1)))
        for field in parsed:
            missing = dict(parsed)
            del missing[field]
            with self.subTest(missing=field), self.assertRaises(ValueError):
                g.decode_result(c.canonical_json(missing))
        for bad in (encoded + b" ", b"\n" + encoded,
                    json.dumps(parsed, sort_keys=True).encode("utf-8")):
            with self.subTest(noncanonical=bad[:24]), self.assertRaises(ValueError):
                g.decode_result(bad)

    def test_round_trip_proof_roundtrip_and_generic_codec(self):
        value = make_round_trip_proof(self.stage)
        encoded = g.encode_round_trip_proof(value)
        self.assertEqual(g.decode_round_trip_proof(encoded), value)
        self.assertEqual(g.encode_payload(value), encoded)
        self.assertEqual(g.decode_payload("RoundTripProof", encoded), value)
        self.assertEqual(
            g.encode_round_trip_proof(g.decode_round_trip_proof(encoded)),
            encoded)
        self.assertEqual(set(json.loads(encoded)), {
            "binding", "result_ref", "handoff_response_proof_ref",
            "request_entity_digest", "prepared_prompt_digest",
            "decoded_prompt_digest", "requested_model_tag",
            "raw_response_digest", "result_text_digest"})

    def test_round_trip_proof_invalid_fields_rejected(self):
        value = make_round_trip_proof(self.stage)
        cases = [
            ("result_ref", seal("Run", "1")),
            ("handoff_response_proof_ref", seal("Run", "2")),
            ("request_entity_digest", "g" * 64),
            ("prepared_prompt_digest", "a" * 63),
            ("decoded_prompt_digest", "c" * 64),
            ("raw_response_digest", "A" * 64),
            ("result_text_digest", "g" * 64),
            ("requested_model_tag", ""),
        ]
        for field, bad in cases:
            with self.subTest(field=field, bad=bad):
                with self.assertRaises(ValueError):
                    replace(value, **{field: bad})
                parsed = json.loads(g.encode_round_trip_proof(value))
                parsed[field] = c.primitive(bad)
                with self.assertRaises(ValueError):
                    g.decode_round_trip_proof(c.canonical_json(parsed))

    def test_round_trip_proof_strict_payload_rejected(self):
        encoded = g.encode_round_trip_proof(make_round_trip_proof(self.stage))
        parsed = json.loads(encoded)
        with self.assertRaises(ValueError):
            g.decode_round_trip_proof(c.canonical_json(dict(parsed, extra=1)))
        for field in parsed:
            missing = dict(parsed)
            del missing[field]
            with self.subTest(missing=field), self.assertRaises(ValueError):
                g.decode_round_trip_proof(c.canonical_json(missing))
        for bad in (encoded + b" ", b"\n" + encoded,
                    json.dumps(parsed, sort_keys=True).encode("utf-8")):
            with self.subTest(noncanonical=bad[:24]), self.assertRaises(ValueError):
                g.decode_round_trip_proof(bad)


    def test_handoff_response_proof_invalid_fields_rejected(self):
        value = make_handoff_response_proof(self.stage)
        cases = [
            ("connection_id", idref("RunID", 1)),
            ("handoff_ref", seal("Run", "1")),
            ("raw_response_extraction_ref", seal("Result", "2")),
            ("request_digest", "g" * 64),
            ("response_blob_ref", blob("ExtractedResultText", 1)),
            ("response_blob_ref", blob("RawResponse", 0)),
            ("handoff_sequence", -1),
            ("handoff_sequence", True),
            ("response_sequence", 1),
            ("response_sequence", 0),
            ("response_sequence", True),
            ("observer_authority_ref", seal("AuthorityGrant", "3")),
        ]
        for field, bad in cases:
            with self.subTest(field=field, bad=bad):
                with self.assertRaises(ValueError):
                    replace(value, **{field: bad})
                parsed = json.loads(g.encode_handoff_response_proof(value))
                parsed[field] = bad if type(bad) in (int, bool) else c.primitive(bad)
                crafted = json.dumps(parsed, sort_keys=True,
                                     separators=(",", ":")).encode("utf-8")
                with self.assertRaises(ValueError):
                    g.decode_handoff_response_proof(crafted)

    def test_handoff_response_proof_strict_payload_rejected(self):
        encoded = g.encode_handoff_response_proof(
            make_handoff_response_proof(self.stage))
        parsed = json.loads(encoded)
        with self.assertRaises(ValueError):
            g.decode_handoff_response_proof(c.canonical_json(dict(parsed, extra=1)))
        for field in parsed:
            missing = dict(parsed)
            del missing[field]
            with self.subTest(missing=field), self.assertRaises(ValueError):
                g.decode_handoff_response_proof(c.canonical_json(missing))
        for bad in (encoded + b" ", b"\n" + encoded,
                    json.dumps(parsed, sort_keys=True).encode("utf-8")):
            with self.subTest(noncanonical=bad[:24]), self.assertRaises(ValueError):
                g.decode_handoff_response_proof(bad)

    def test_transport_handoff_invalid_fields_rejected(self):
        value = make_transport_handoff(self.stage)
        cases = [
            ("run_ref", seal("Scope", "1")),
            ("admission_ref", seal("Run", "2")),
            ("dispatch_ref", seal("Run", "3")),
            ("serialized_head", seal("Run", "4")),
            ("attempt_id", idref("ConnectionID", 1)),
            ("attempt_id", seal("AttemptID", "5")),
            ("connection_id", idref("AttemptID", 1)),
            ("connection_id", seal("ConnectionID", "6")),
            ("request_digest", "g" * 64),
            ("request_digest", "a" * 63),
            ("request_digest", "A" * 64),
            ("request_bytes", 0),
            ("request_bytes", -1),
            ("fence_generation", -1),
            ("fence_generation", True),
            ("handoff_at", True),
            ("stage_id", ""),
            ("transport_boundary_id", ""),
        ]
        for field, bad in cases:
            with self.subTest(field=field, bad=bad):
                with self.assertRaises(ValueError):
                    replace(value, **{field: bad})
                parsed = json.loads(g.encode_transport_handoff(value))
                if field in {"run_ref", "admission_ref", "dispatch_ref",
                             "serialized_head", "attempt_id", "connection_id"}:
                    parsed[field] = c.primitive(bad)
                else:
                    parsed[field] = bad
                with self.assertRaises(ValueError):
                    g.decode_transport_handoff(c.canonical_json(parsed))
        parsed = json.loads(g.encode_transport_handoff(value))
        parsed["identity"]["registration_authority"] = (
            "lbs:" + "b" * 64 + ":registration:test")
        with self.assertRaises(ValueError):
            g.decode_transport_handoff(c.canonical_json(parsed))

    def test_transport_handoff_strict_payload_rejected(self):
        encoded = g.encode_transport_handoff(make_transport_handoff(self.stage))
        parsed = json.loads(encoded)
        with self.assertRaises(ValueError):
            g.decode_transport_handoff(
                c.canonical_json(dict(parsed, extra_field=1)))
        for field in parsed:
            with self.subTest(missing=field):
                missing = dict(parsed)
                del missing[field]
                with self.assertRaises(ValueError):
                    g.decode_transport_handoff(c.canonical_json(missing))
        for bad in (encoded + b" ", b"\n" + encoded,
                    json.dumps(parsed, sort_keys=True).encode("utf-8")):
            with self.subTest(noncanonical=bad[:24]):
                with self.assertRaises(ValueError):
                    g.decode_transport_handoff(bad)

    def test_connection_invalid_fields_rejected(self):
        value = make_connection(self.stage, 11434)
        cases = [
            ("connection_id", idref("RunID", 1)),
            ("connection_id", seal("Run", "a")),
            ("connection_id", "connectionid:1"),
        ]
        for field in ("listener_ref", "process_ref", "network_namespace_ref",
                      "same_host_loopback_only_proof_ref",
                      "disabled_routes_proof_ref"):
            cases.extend(((field, seal("Run", "a")), (field, idref("RunID", 1))))
        for field in ("proxies_disabled", "redirects_disabled",
                      "dns_aliases_disabled", "fallback_disabled"):
            cases.extend(((field, False), (field, 1)))
        cases.extend([
            ("configured_url", "http://192.0.2.1:11434/api/generate"),
            ("configured_url", endpoint_urls(11435)[0]),
            ("configured_url", endpoint_urls(11434)[1]),
            ("requested_destination", "192.0.2.1:11434"),
            ("requested_destination", destination(11435)),
            ("actual_peer", "192.0.2.1:11434"),
            ("actual_peer", destination(11435)),
        ])
        cases.extend(("ollama_port", port) for port in (0, 65536, True, False))
        for field, bad in cases:
            with self.subTest(field=field, bad=bad):
                with self.assertRaises(ValueError):
                    replace(value, **{field: bad})
                parsed = json.loads(g.encode_connection(value))
                parsed[field] = c.primitive(bad)
                with self.assertRaises(ValueError):
                    g.decode_connection(c.canonical_json(parsed))

    def test_connection_strict_payload_rejected(self):
        encoded = g.encode_connection(make_connection(self.stage, 11434))
        parsed = json.loads(encoded)
        extra = dict(parsed, attempt_handoff_response_proof_ref="removed")
        with self.assertRaises(ValueError):
            g.decode_connection(c.canonical_json(extra))
        for field in parsed:
            with self.subTest(missing=field):
                missing = dict(parsed)
                del missing[field]
                with self.assertRaises(ValueError):
                    g.decode_connection(c.canonical_json(missing))
        for bad in (encoded + b" ", b"\n" + encoded,
                    json.dumps(parsed, sort_keys=True).encode("utf-8")):
            with self.subTest(noncanonical=bad[:24]):
                with self.assertRaises(ValueError):
                    g.decode_connection(bad)


    def test_request_preparation_roundtrip_and_generic_codec(self):
        value = make_request_preparation(self.stage)
        encoded = g.encode_request_preparation(value)
        self.assertEqual(g.decode_request_preparation(encoded), value)
        self.assertEqual(g.encode_payload(value), encoded)
        self.assertEqual(g.decode_payload("RequestPreparation", encoded), value)
        self.assertEqual(
            g.encode_request_preparation(g.decode_request_preparation(encoded)),
            encoded)

    def test_request_preparation_invalid_refs_and_constraints(self):
        value = make_request_preparation(self.stage)
        cases = [
            ("source_receipt_ref", seal("Run", "a")),
            ("pinned_object_id", idref("RunID", 1)),
            ("preparation_identity_ref", seal("Run", "a")),
            ("prepared_prompt_ref", blob("PreparedEntity", 12)),
            ("prepared_entity_ref", blob("PreparedPrompt", 5)),
            ("byte_mappings", ()),
            ("byte_mappings", (
                g.ByteMapping(
                    region=c.Region(artifact_id="Fixture.sol", start=0, end=1),
                    prompt_start=3, prompt_end=7),
                g.ByteMapping(
                    region=c.Region(artifact_id="Fixture.sol", start=1, end=2),
                    prompt_start=2, prompt_end=4))),
            ("byte_mappings", (
                g.ByteMapping(
                    region=c.Region(artifact_id="Fixture.sol", start=0, end=1),
                    prompt_start=0, prompt_end=5),
                g.ByteMapping(
                    region=c.Region(artifact_id="Fixture.sol", start=1, end=2),
                    prompt_start=4, prompt_end=6))),
            ("byte_mappings", (
                g.ByteMapping(
                    region=c.Region(artifact_id="Fixture.sol", start=0, end=1),
                    prompt_start=0, prompt_end=13),)),
            ("prepared_prompt_ref", blob("PreparedPrompt", 0)),
            ("prepared_entity_ref", blob("PreparedEntity", 0)),
        ]
        for field, bad in cases:
            with self.subTest(field=field, bad=bad):
                with self.assertRaises(ValueError):
                    replace(value, **{field: bad})
        with self.assertRaises(ValueError):
            g.ByteMapping(
                region=c.Region(artifact_id="Fixture.sol", start=0, end=1),
                prompt_start=4, prompt_end=4)
        with self.assertRaises(ValueError):
            g.ByteMapping(
                region=c.Region(artifact_id="Fixture.sol", start=0, end=1),
                prompt_start=5, prompt_end=4)

    def test_request_preparation_strict_payload_rejected(self):
        encoded = g.encode_request_preparation(
            make_request_preparation(self.stage))
        parsed = json.loads(encoded)
        extra = dict(parsed, extra_field=1)
        with self.assertRaises(ValueError):
            g.decode_request_preparation(c.canonical_json(extra))
        for field in parsed:
            with self.subTest(missing=field):
                missing = dict(parsed)
                del missing[field]
                with self.assertRaises(ValueError):
                    g.decode_request_preparation(c.canonical_json(missing))
        for bad in (encoded + b" ", b"\n" + encoded):
            with self.subTest(noncanonical=bad[:24]):
                with self.assertRaises(ValueError):
                    g.decode_request_preparation(bad)


    def test_standalone_attempt_id_codec(self):
        attempt_id = idref("AttemptID", 7)
        encoded = g.encode_attempt_id(attempt_id)
        self.assertEqual(g.decode_attempt_id(encoded), attempt_id)
        self.assertEqual(g.encode_attempt_id(g.decode_attempt_id(encoded)), encoded)
        for bad in (idref("RunID", 7), "not-an-id-ref", None):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(ValueError):
                    g.encode_attempt_id(bad)
        for bad in (b"", encoded + b" ", encoded[:-1], b"\xff",
                encoded.replace(b"AttemptID", b"RunID"),
                b'{"kind":"id","kind":"id"}'):
            with self.subTest(bad=bad[:24]):
                with self.assertRaises(ValueError):
                    g.decode_attempt_id(bad)

    # -- roundtrips ---------------------------------------------------------
    def test_roundtrip_all_first_set(self):
        for name, value in self.values.items():
            with self.subTest(name=name):
                encoded = self.encoders[name](value)
                self.assertEqual(self.decoders[name](encoded), value)
                self.assertEqual(g.decode_payload(name, encoded), value)

    def test_decode_encode_canonical_stability(self):
        for name, value in self.values.items():
            with self.subTest(name=name):
                encoded = self.encoders[name](value)
                self.assertEqual(self.encoders[name](self.decoders[name](encoded)), encoded)

    def test_determinism(self):
        for name, value in self.values.items():
            with self.subTest(name=name):
                self.assertEqual(self.encoders[name](value), self.encoders[name](value))
        # Separately constructed equal values encode identically.
        self.assertEqual(g.encode_scope(make_scope()), g.encode_scope(self.scope))
        self.assertEqual(g.encode_binding(make_binding(make_stage(make_scope()))),
                         g.encode_binding(self.binding))

    def test_boundary_values(self):
        cases = [
            make_scope(declared_at=0), make_scope(declared_at=U_MAX),
            make_scope(excluded=True),  # region end == artifact size, exclusion partition
            make_run(self.scope, nonce="f" * 64),
            make_run(self.scope, nonce="0" * 64),
            replace(self.stage, stage_id="validation",
                    obligations=self.scope.plans[1].obligations),
            make_binding(self.stage, n=987654321),
        ]
        for value in cases:
            with self.subTest(type=type(value).__name__):
                name = type(value).__name__
                encoded = g.encode_payload(value)
                self.assertEqual(g.decode_payload(name, encoded), value)

    def test_exact_field_sets(self):
        expected = {
            "Scope": {"inventory", "original_scope", "admitted_scope", "exclusions",
                      "exclusion_reason_refs", "plans", "declared_at", "prework_ref"},
            "Run": {"run_id", "registration_authority", "registration_id_ref",
                    "source_commitment", "scope_ref", "stage_roster", "seal_nonce"},
            "Stage": {"stage_id", "run_ref", "duty_ref", "obligations"},
            "Binding": {"stage", "attempt_id"},
        }
        for name, value in self.values.items():
            with self.subTest(name=name):
                parsed = json.loads(self.encoders[name](value))
                self.assertEqual(set(parsed), expected[name])

    # -- fail-closed decode -------------------------------------------------
    def mutate(self, name, fn):
        parsed = json.loads(self.encoders[name](self.values[name]))
        fn(parsed)
        return c.canonical_json(parsed)  # canonical except for the mutation itself

    def test_unknown_and_missing_fields_rejected(self):
        for name in self.values:
            with self.subTest(name=name, case="extra"):
                bad = self.mutate(name, lambda d: d.__setitem__("extra_field", 1))
                with self.assertRaises(ValueError):
                    g.decode_payload(name, bad)
            with self.subTest(name=name, case="missing"):
                key = next(iter(json.loads(self.encoders[name](self.values[name]))))
                bad = self.mutate(name, lambda d, k=key: d.pop(k))
                with self.assertRaises(ValueError):
                    g.decode_payload(name, bad)

    def test_wrong_types_and_ref_targets_rejected(self):
        cases = [
            ("Stage", lambda d: d.__setitem__("stage_id", 7)),
            ("Stage", lambda d: d.__setitem__("stage_id", "")),
            ("Stage", lambda d: d.__setitem__("stage_id", None)),
            ("Stage", lambda d: d["run_ref"].__setitem__("record_type", "Scope")),
            ("Stage", lambda d: d["run_ref"].__setitem__("digest", "A" * 64)),
            ("Stage", lambda d: d["run_ref"].__setitem__("digest", "a" * 63)),
            ("Stage", lambda d: d["run_ref"].__setitem__("issuer_namespace", "not-a-namespace")),
            ("Stage", lambda d: d["duty_ref"].__setitem__("kind", "id")),
            ("Stage", lambda d: d.__setitem__("obligations", "audit")),
            ("Stage", lambda d: d.__setitem__("obligations", {"stage_id": "audit"})),
            ("Binding", lambda d: d["attempt_id"].__setitem__("value", "attempt-1")),
            ("Binding", lambda d: d["attempt_id"].__setitem__("value", "attemptid:0")),
            ("Binding", lambda d: d["attempt_id"].__setitem__("record_type", "RunID")),
            ("Binding", lambda d: d["stage"].__setitem__("stage_id", 1)),
            ("Scope", lambda d: d.__setitem__("declared_at", True)),
            ("Scope", lambda d: d.__setitem__("declared_at", "3")),
            ("Scope", lambda d: d.__setitem__("declared_at", None)),
            ("Scope", lambda d: d.__setitem__("plans", None)),
            ("Run", lambda d: d.__setitem__("seal_nonce", "0" * 63)),
            ("Run", lambda d: d.__setitem__("seal_nonce", "g" * 64)),
            ("Run", lambda d: d.__setitem__("stage_roster", "audit")),
            ("Run", lambda d: d["run_id"].__setitem__("value", "runid:01")),
        ]
        for name, fn in cases:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    g.decode_payload(name, self.mutate(name, fn))

    def test_enum_and_constraint_violations_rejected(self):
        cases = [
            # Obligation kind enum (nested inside Stage obligations).
            ("Stage", lambda d: d["obligations"][0].__setitem__("kind", "bogus")),
            ("Stage", lambda d: d["obligations"][0].__setitem__("region", None)),  # source needs region
            ("Stage", lambda d: d.__setitem__("obligations", [])),  # nonempty required
            ("Run", lambda d: d.__setitem__("stage_roster", ["audit"])),
            ("Run", lambda d: d.__setitem__("stage_roster", ["audit", "audit"])),
            ("Run", lambda d: d.__setitem__("stage_roster", ["audit", "validation", "extra"])),
            ("Scope", lambda d: d.__setitem__("declared_at", -1)),
            ("Scope", lambda d: d.__setitem__("declared_at", U_MAX + 1)),
            ("Scope", lambda d: d.__setitem__("plans", d["plans"][:1])),
            ("Scope", lambda d: d["inventory"][0].__setitem__("encoding", "utf-8")),
            ("Scope", lambda d: d["original_scope"][0].__setitem__("end", 11)),  # past artifact
            ("Scope", lambda d: d["original_scope"][0].__setitem__("end", 0)),  # empty region
        ]
        for name, fn in cases:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    g.decode_payload(name, self.mutate(name, fn))
        # Empty obligations at construction; repeated DutyTerms seals across
        # obligations are legitimate (closed Stage 3A plans repeat them).
        with self.assertRaises(ValueError):
            g.Stage(stage_id="audit", run_ref=self.stage.run_ref,
                    duty_ref=self.stage.duty_ref, obligations=())
        repeated = g.Stage(stage_id="validation", run_ref=self.stage.run_ref,
                           duty_ref=self.stage.duty_ref,
                           obligations=self.scope.plans[1].obligations)
        self.assertEqual(g.decode_stage(g.encode_stage(repeated)), repeated)

    def test_malformed_truncated_and_noncanonical_rejected(self):
        valid = g.encode_stage(self.stage)
        bad_inputs = [
            b"", b"{", valid[:-1], valid[:10], valid + b" ", valid + b"\n",
            b"\xff\xfe" + valid, b"[]", b"null", b"42", b'"Stage"',
            valid.replace(b'"stage_id"', b'"stage_id" ,'),  # whitespace/malformed
            json.dumps(json.loads(valid), separators=(", ", ": ")).encode(),  # spaces
            json.dumps(json.loads(valid), sort_keys=False).encode(),  # unsorted keys likely
            hashlib.sha256(valid).digest(),  # binary garbage (may be invalid utf-8/json)
        ]
        for bad in bad_inputs:
            with self.subTest(bad=bad[:24]):
                with self.assertRaises(ValueError):
                    g.decode_stage(bad)
        # Duplicate keys, hand-built (canonical re-encode cannot express this).
        dup = b'{"duty_ref":1,"duty_ref":2}'
        with self.assertRaises(ValueError):
            g.decode_stage(dup)
        # Float / NaN / Infinity for an integer field.
        parsed = json.loads(valid)
        as_float = json.dumps({**parsed, "stage_id": "audit"}, sort_keys=True,
                              separators=(",", ":")).replace('"audit"', '1.5')
        with self.assertRaises(ValueError):
            g.decode_stage(as_float.encode())
        svc = json.loads(g.encode_scope(self.scope))
        for token in (b"NaN", b"Infinity"):
            bad = g.encode_scope(self.scope).replace(b'"declared_at":3',
                                                     b'"declared_at":' + token)
            with self.assertRaises(ValueError):
                g.decode_scope(bad)
        self.assertEqual(svc["declared_at"], 3)

    def test_non_bytes_and_unknown_type_rejected(self):
        valid = g.encode_run(self.run)
        for bad in (valid.decode(), bytearray(valid), None, 42, [valid]):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(ValueError):
                    g.decode_run(bad)
        for name in ("Record", "Snapshot", "Artifact",
                     "Attempt", "stage", "", None, 7):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    g.decode_payload(name, valid)

    def test_encode_rejects_wrong_or_legacy_types(self):
        legacy_stage = legacy.Stage(stage_id="audit", run=legacy.Run(
            run_id="r", snapshot=legacy.Snapshot(snapshot_id="s", source_bytes=b"x"),
            stage_roster=("audit", "validation"), admission_ref="a" * 64),
            duty_ref="d" * 64, obligations=("0" * 64,))
        for bad in (legacy_stage, "Scope", None, 42, self.scope.plans[0]):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(ValueError):
                    g.encode_payload(bad)
                with self.assertRaises(ValueError):
                    g.encode_stage(bad)

    def test_submission_roundtrip_and_failure_form(self):
        for value in (make_submission(self.stage),
                      make_submission(self.stage, successful=False)):
            encoded = g.encode_submission(value)
            self.assertEqual(g.decode_submission(encoded), value)
            self.assertEqual(g.encode_payload(value), encoded)
            self.assertEqual(g.decode_payload("Submission", encoded), value)
            self.assertEqual(g.encode_submission(g.decode_submission(encoded)),
                             encoded)
        with self.assertRaises(ValueError):
            g.encode_submission(self.binding)

    def test_submission_rejects_bad_refs_fields_and_consistency(self):
        value = make_submission(self.stage)
        cases = [
            ("observer_authority_ref", seal("Run", "1")),
            ("deployment_ref", seal("Run", "2")),
            ("connection_ref", seal("Run", "3")),
            ("prepared_prompt_ref", blob("PreparedEntity", 1)),
            ("prepared_entity_ref", blob("PreparedPrompt", 1)),
            ("delivered_entity_ref", blob("PreparedEntity", 5)),
            ("decoded_prompt_ref", blob("PreparedPrompt", 1)),
            ("preparation_change_ref", seal("Run", "4")),
            ("capture_method_ref", seal("Run", "5")),
            ("send_evidence_ref", seal("Run", "6")),
            ("handoff_response_proof_ref", seal("Result", "7")),
            ("round_trip_proof_ref", seal("Result", "8")),
            ("result_ref", seal("RoundTripProof", "9")),
            ("prepared_prompt_ref", blob("PreparedPrompt", 0)),
            ("prepared_entity_ref", blob("PreparedEntity", 0)),
            ("capture_point", "other"),
            ("method", "GET"),
            ("path", "/other"),
            ("authenticated", True),
            ("capture_kind", "OTHER"),
            ("send_outcome", "other"),
            ("handoff_order", -1),
            ("response_order", 1),
            ("delivered_entity_ref", None),
            ("decoded_prompt_ref", None),
            ("response_order", None),
            ("handoff_response_proof_ref", None),
            ("round_trip_proof_ref", None),
            ("capture_kind", "PREPARED"),
            ("send_outcome", "partial"),
            ("fresh_invocation", False),
        ]
        for field, bad in cases:
            with self.subTest(field=field, bad=bad):
                with self.assertRaises(ValueError):
                    replace(value, **{field: bad})

        prepared = make_submission(self.stage, successful=False)
        with self.assertRaises(ValueError):
            replace(prepared, capture_kind="DELIVERED",
                    delivered_entity_ref=blob("DeliveredEntity", 6, "f"))
        delivered = replace(
            prepared, capture_kind="DELIVERED",
            delivered_entity_ref=blob("DeliveredEntity", 6, "f"),
            preparation_change_ref=seal("PreparationChange", "a"))
        self.assertEqual(delivered.delivered_entity_ref.size_bytes, 6)

    def test_submission_result_requires_all_success_proofs(self):
        value = make_submission(self.stage)
        for field, bad in (
                ("handoff_response_proof_ref", None),
                ("round_trip_proof_ref", None),
                ("decoded_prompt_ref", None),
                ("response_order", None),
                ("send_outcome", "failure"),
                ("fresh_invocation", False)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                replace(value, **{field: bad})
        with self.assertRaises(ValueError):
            replace(value, result_ref=None)

    def test_submission_strict_payload(self):
        encoded = g.encode_submission(make_submission(self.stage))
        parsed = json.loads(encoded)
        with self.assertRaises(ValueError):
            g.decode_submission(c.canonical_json(dict(parsed, extra=1)))
        for field in parsed:
            missing = dict(parsed)
            del missing[field]
            with self.subTest(missing=field), self.assertRaises(ValueError):
                g.decode_submission(c.canonical_json(missing))
        for bad in (encoded + b" ", b"\n" + encoded):
            with self.subTest(noncanonical=bad[:20]), self.assertRaises(ValueError):
                g.decode_submission(bad)

    def test_attempt_roundtrip_generic_membership_and_empty_retained_refs(self):
        value = make_attempt(self.stage)
        encoded = g.encode_attempt(value)
        self.assertEqual(g.decode_attempt(encoded), value)
        self.assertEqual(g.decode_payload("Attempt", encoded), value)
        self.assertEqual(g.encode_payload(value), encoded)
        self.assertIn("Attempt", g.IMPLEMENTED_FAMILIES)
        self.assertEqual(tuple(t.__name__ for t in g.TYPES),
                         g.IMPLEMENTED_FAMILIES)
        self.assertNotIn("Attempt", g.UNRESOLVED_FAMILIES)
        empty = replace(value, retained_attempt_refs=())
        self.assertEqual(g.decode_attempt(g.encode_attempt(empty)), empty)

    def test_attempt_rejects_wrong_reference_targets_and_history_constraints(self):
        value = make_attempt(self.stage)
        bad_values = (
            {"submission_ref": seal("Result", "1")},
            {"history_refs": (seal("Result", "2"), seal("HistoryEvent", "3"))},
            {"disclosure_ref": seal("Reason", "4")},
            {"prework_election_ref": seal("Reason", "5")},
            {"selection_reason_ref": seal("Disclosure", "6")},
            {"retained_attempt_refs": (seal("Submission", "7"),)},
            {"history_refs": ()},
            {"history_refs": (seal("HistoryEvent", "2"),
                              seal("HistoryEvent", "2"))},
            {"retained_attempt_refs": (seal("Attempt", "7"),
                                       seal("Attempt", "7"))},
        )
        for changes in bad_values:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(value, **changes)

    def test_attempt_strict_payload(self):
        encoded = g.encode_attempt(make_attempt(self.stage))
        parsed = json.loads(encoded)
        with self.assertRaises(ValueError):
            g.decode_attempt(c.canonical_json(dict(parsed, extra=1)))
        missing = dict(parsed)
        del missing["submission_ref"]
        with self.assertRaises(ValueError):
            g.decode_attempt(c.canonical_json(missing))
        for bad in (encoded + b" ", b"\n" + encoded):
            with self.subTest(noncanonical=bad[:20]), self.assertRaises(ValueError):
                g.decode_attempt(bad)


    def test_history_event_roundtrip_generic_membership_and_created_variant(self):
        for value in (make_history_event(self.stage),
                      make_history_event(self.stage, sequence=0, kind="created")):
            encoded = g.encode_history_event(value)
            self.assertEqual(g.decode_history_event(encoded), value)
            self.assertEqual(g.encode_payload(value), encoded)
            self.assertEqual(g.decode_payload("HistoryEvent", encoded), value)
            self.assertEqual(
                g.encode_history_event(g.decode_history_event(encoded)), encoded)
        empty = replace(make_history_event(self.stage), invalidated_grant_refs=())
        self.assertEqual(g.decode_history_event(g.encode_history_event(empty)), empty)
        with self.assertRaises(ValueError):
            g.encode_history_event(self.binding)
        self.assertIn("HistoryEvent", g.IMPLEMENTED_FAMILIES)
        self.assertNotIn("HistoryEvent", g.UNRESOLVED_FAMILIES)
        self.assertEqual(tuple(t.__name__ for t in g.TYPES),
                         g.IMPLEMENTED_FAMILIES)

    def test_history_event_rejects_targets_and_constraints(self):
        value = make_history_event(self.stage)
        created = make_history_event(self.stage, sequence=0, kind="created")
        cases = [
            ("actor_ref", seal("Run", "1")),
            ("reason_ref", seal("Run", "2")),
            ("evidence_ref", seal("Run", "3")),
            ("previous_ref", seal("Run", "4")),
            ("prior_attempt_ref", seal("Run", "5")),
            ("invalidated_grant_refs", (seal("Reason", "6"),)),
            ("replacement_disclosure_ref", seal("Reason", "7")),
            ("kind", "unknown"),
        ]
        for field, bad in cases:
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    replace(value, **{field: bad})
                parsed = json.loads(g.encode_history_event(value))
                parsed[field] = c.primitive(bad)
                with self.assertRaises(ValueError):
                    g.decode_history_event(c.canonical_json(parsed))
        for base, changes in (
                (created, {"kind": "change"}),
                (created, {"previous_ref": seal("HistoryEvent", "8")}),
                (value, {"previous_ref": None}),
                (value, {"kind": "retry"}),
                (value, {"invalidated_grant_refs": (
                    seal("AuthorityGrant", "6"), seal("AuthorityGrant", "6"))}),
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(base, **changes)

    def test_history_event_strict_payload(self):
        encoded = g.encode_history_event(make_history_event(self.stage))
        parsed = json.loads(encoded)
        with self.assertRaises(ValueError):
            g.decode_history_event(c.canonical_json(dict(parsed, extra=1)))
        for field in parsed:
            missing = dict(parsed)
            del missing[field]
            with self.subTest(missing=field), self.assertRaises(ValueError):
                g.decode_history_event(c.canonical_json(missing))
        for bad in (encoded + b" ", b"\n" + encoded,
                    json.dumps(parsed, sort_keys=True).encode("utf-8")):
            with self.subTest(noncanonical=bad[:20]), self.assertRaises(ValueError):
                g.decode_history_event(bad)

    def test_observer_authority_roundtrip_generic_and_membership(self):
        value = make_observer_authority()
        encoded = g.encode_observer_authority(value)
        self.assertEqual(g.decode_observer_authority(encoded), value)
        self.assertEqual(g.encode_payload(value), encoded)
        self.assertEqual(g.decode_payload("ObserverAuthority", encoded), value)
        self.assertIn("ObserverAuthority", g.IMPLEMENTED_FAMILIES)
        self.assertNotIn("ObserverAuthority", g.UNRESOLVED_FAMILIES)
        with self.assertRaises(ValueError):
            g.encode_observer_authority(self.binding)

    def test_observer_authority_rejects_wrong_targets_and_digests(self):
        value = make_observer_authority()
        for field in ("scope_ref", "trust_basis_ref", "effective_rules_ref",
                      "revocation_rules_ref", "approval_ref"):
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    replace(value, **{field: seal("Run", "9")})
                parsed = json.loads(g.encode_observer_authority(value))
                parsed[field] = c.primitive(seal("Run", "9"))
                with self.assertRaises(ValueError):
                    g.decode_observer_authority(c.canonical_json(parsed))
        for field in ("implementation_digest", "configuration_digest"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                replace(value, **{field: "a" * 63})

    def test_observer_authority_strict_payload(self):
        encoded = g.encode_observer_authority(make_observer_authority())
        parsed = json.loads(encoded)
        with self.assertRaises(ValueError):
            g.decode_observer_authority(c.canonical_json(dict(parsed, extra=1)))
        for field in parsed:
            missing = dict(parsed)
            del missing[field]
            with self.subTest(missing=field), self.assertRaises(ValueError):
                g.decode_observer_authority(c.canonical_json(missing))
        for bad in (encoded + b" ", b"\n" + encoded,
                    json.dumps(parsed, sort_keys=True).encode("utf-8")):
            with self.subTest(noncanonical=bad[:20]), self.assertRaises(ValueError):
                g.decode_observer_authority(bad)



    def test_row4_roundtrip_generic_and_membership(self):
        cases = ((make_issuer_authority(), g.encode_issuer_authority,
                  g.decode_issuer_authority),
                 (make_observed_identity(), g.encode_observed_identity,
                  g.decode_observed_identity),
                 (make_revocation_event(), g.encode_revocation_event,
                  g.decode_revocation_event),
                 (make_revocation_log(), g.encode_revocation_log,
                  g.decode_revocation_log))
        for value, encode, decode in cases:
            with self.subTest(type=type(value).__name__):
                encoded = encode(value)
                self.assertEqual(decode(encoded), value)
                self.assertEqual(g.encode_payload(value), encoded)
                self.assertEqual(
                    g.decode_payload(type(value).__name__, encoded), value)
                self.assertIn(type(value).__name__, g.IMPLEMENTED_FAMILIES)
                self.assertNotIn(type(value).__name__, g.UNRESOLVED_FAMILIES)
        with self.assertRaises(ValueError):
            g.encode_issuer_authority(make_observed_identity())

    def test_row4_rejects_invalid_fields(self):
        issuer = make_issuer_authority()
        for changes in (
                {"effective_from": 20},
                {"qualified_record_refs": (seal("QualificationRecord", "2"),
                                           seal("QualificationRecord", "2"))},
                {"approval_ref": seal("Reason", "1")},
                {"qualified_record_refs": (seal("Reason", "2"),)},
                {"issuer_id": "invalid"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(issuer, **changes)
        observed = make_observed_identity()
        for field in ("deployment_ref", "observer_ref", "preparation_ref",
                      "operating_envelope_ref", "endpoint_ref"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                replace(observed, **{field: seal("Reason", "9")})
        with self.assertRaises(ValueError):
            replace(observed, configuration_digest="c" * 63)
        event = make_revocation_event()
        for changes in (
                {"kind": "unknown"},
                {"affected_claim_refs": ()},
                {"affected_claim_refs": (seal("ClaimReferences", "5"),
                                          seal("ClaimReferences", "5"))},
                {"previous_ref": seal("RevocationEvent", "9")},
                {"qualification_ref": seal("Reason", "2")},
                {"reason_ref": seal("ClaimReferences", "4")},
                {"affected_claim_refs": (seal("Reason", "5"),)}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(event, **changes)
        with self.assertRaises(ValueError):
            replace(make_revocation_event(sequence=1), previous_ref=None)
        other_ns = "lbs:" + "b" * 64 + ":registration:test"
        for events in (
                (replace(make_revocation_event(), log_id=other_ns),),
                (make_revocation_event(sequence=1),
                 make_revocation_event(sequence=0, effective_at=11)),
                (make_revocation_event(sequence=0, effective_at=11),
                 make_revocation_event(sequence=1, effective_at=10))):
            with self.assertRaises(ValueError):
                replace(make_revocation_log(), events=events)

    def test_row4_strict_payload(self):
        for value, encode, decode in (
                (make_issuer_authority(), g.encode_issuer_authority,
                 g.decode_issuer_authority),
                (make_revocation_log(), g.encode_revocation_log,
                 g.decode_revocation_log)):
            encoded = encode(value)
            parsed = json.loads(encoded)
            with self.assertRaises(ValueError):
                decode(c.canonical_json(dict(parsed, extra=1)))
            for field in parsed:
                missing = dict(parsed)
                del missing[field]
                with self.subTest(missing=field), self.assertRaises(ValueError):
                    decode(c.canonical_json(missing))
            for bad in (encoded + b" ", b"\n" + encoded,
                        json.dumps(parsed, sort_keys=True).encode("utf-8")):
                with self.assertRaises(ValueError):
                    decode(bad)

    def test_row5_roundtrip_all_payloads(self):
        values = (make_mapping(), make_literal(), make_transformation(),
                  make_region_evidence(), make_review_receipt())
        for value in values:
            name = type(value).__name__
            with self.subTest(name=name):
                encoded = g.encode_payload(value)
                self.assertEqual(g.decode_payload(name, encoded), value)
                self.assertIn(name, g.IMPLEMENTED_FAMILIES)
                self.assertNotIn(name, g.UNRESOLVED_FAMILIES)

    def test_row5_rejects_invalid_fields(self):
        with self.assertRaises(ValueError):
            replace(make_mapping(), target=c.Region(
                artifact_id="Output.sol", start=2, end=7))
        with self.assertRaises(ValueError):
            replace(make_literal(), data=blob("WrongLiteralData", 3))
        with self.assertRaises(ValueError):
            replace(make_literal(), data=blob("LiteralData", 2))
        with self.assertRaises(ValueError):
            replace(make_transformation(), actor_ref=seal("Attempt", "a"))
        with self.assertRaises(ValueError):
            replace(make_transformation(), evidence_ref=seal("Attempt", "a"))
        with self.assertRaises(ValueError):
            replace(make_transformation(), inputs=("Input.sol", "Input.sol"))
        with self.assertRaises(ValueError):
            replace(make_transformation(), mappings=(), literals=())
        with self.assertRaises(ValueError):
            replace(make_region_evidence(), attempt_ref=seal("Scope", "a"))
        with self.assertRaises(ValueError):
            replace(make_region_evidence(), final_artifact_id="missing.sol")
        with self.assertRaises(ValueError):
            replace(make_review_receipt(), subject_ref=seal("Result", "a"))
        with self.assertRaises(ValueError):
            replace(make_review_receipt(), observed_ref=seal("Scope", "a"))
        with self.assertRaises(ValueError):
            replace(make_review_receipt(), authority_ref=seal("Attempt", "a"))
        with self.assertRaises(ValueError):
            replace(make_review_receipt(), evidence_ref=seal("Attempt", "a"))
        with self.assertRaises(ValueError):
            replace(make_review_receipt(), state="maybe")
        with self.assertRaises(ValueError):
            replace(make_review_receipt(), invoked_at=12)

    def test_row5_strict_payload(self):
        for value, decode in (
                (make_mapping(), g.decode_mapping),
                (make_review_receipt(), g.decode_review_receipt)):
            encoded = g.encode_payload(value)
            parsed = json.loads(encoded)
            with self.assertRaises(ValueError):
                decode(c.canonical_json(dict(parsed, extra=1)))
            for field in parsed:
                missing = dict(parsed)
                del missing[field]
                with self.subTest(type=type(value).__name__, missing=field):
                    with self.assertRaises(ValueError):
                        decode(c.canonical_json(missing))
            for bad in (encoded + b" ", b"\n" + encoded):
                with self.assertRaises(ValueError):
                    decode(bad)

    def test_row6_roundtrip_generic_and_membership(self):
        values = (
            make_observation(), make_verification(), make_stage_decision(),
            make_integrity_decision(), make_gate(), make_run_decision(),
            make_claim_references())
        for value in values:
            with self.subTest(type=type(value).__name__):
                name = type(value).__name__
                encoded = g.encode_payload(value)
                self.assertEqual(g.decode_payload(name, encoded), value)
                self.assertIn(name, g.IMPLEMENTED_FAMILIES)
                self.assertNotIn(name, g.UNRESOLVED_FAMILIES)
                self.assertEqual(g.encode_payload(
                    g.decode_payload(name, encoded)), encoded)

    def test_row6_rejects_invalid_fields(self):
        with self.assertRaises(ValueError):
            replace(make_observation(), attempt_id=idref("RunID", 1))
        with self.assertRaises(ValueError):
            replace(make_observation(), request_entity_digest="g" * 64)
        with self.assertRaises(ValueError):
            replace(make_stage_decision(), status="PASS")
        with self.assertRaises(ValueError):
            replace(make_stage_decision(),
                    evidence_refs=(seal("Reason", "1"),))
        with self.assertRaises(ValueError):
            replace(make_integrity_decision(), status="INCONCLUSIVE")
        with self.assertRaises(ValueError):
            replace(make_gate(), state="pass", evidence_ref=None)
        with self.assertRaises(ValueError):
            replace(make_gate(), name="other")
        with self.assertRaises(ValueError):
            replace(make_run_decision(),
                    stage_decision_refs=(seal("StageDecision", "1"),
                                         seal("StageDecision", "1")))
        with self.assertRaises(ValueError):
            replace(make_claim_references(),
                    common_subset_ref=seal("StageSubset", "4"))
        with self.assertRaises(ValueError):
            replace(make_verification(), evaluated_at=20)
        with self.assertRaises(ValueError):
            replace(make_verification(),
                    actual_observations=(make_observation("validation"),
                                         make_observation("audit")))

    def test_row7_roundtrip_generic_and_membership(self):
        for value, encoder, decoder in (
                (make_stage_subset(), g.encode_stage_subset, g.decode_stage_subset),
                (make_submitted_subset(), g.encode_submitted_subset,
                 g.decode_submitted_subset)):
            with self.subTest(type=type(value).__name__):
                name = type(value).__name__
                encoded = g.encode_payload(value)
                self.assertEqual(encoder(value), encoded)
                self.assertEqual(decoder(encoded), value)
                self.assertEqual(g.decode_payload(name, encoded), value)
                self.assertIn(name, g.IMPLEMENTED_FAMILIES)
                self.assertNotIn(name, g.UNRESOLVED_FAMILIES)

    def test_row7_rejects_invalid_fields(self):
        stage = make_stage_subset()
        for changes in (
                {"state": "BAD"},
                {"state": "UNKNOWN", "interface_submitted_subset": (
                    c.Region(artifact_id="Fixture.sol", start=0, end=1),)},
                {"interface_submitted_subset": (
                    c.Region(artifact_id="Fixture.sol", start=2, end=4),
                    c.Region(artifact_id="Fixture.sol", start=0, end=2))},
                {"snapshot_ref": seal("Run", "1")},
                {"attempt_id": idref("RunID", 1)},
                {"region_evidence_ref": seal("Run", "4")},
                {"diagnostics": ("duplicate", "duplicate")},):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(stage, **changes)
        submitted = make_submitted_subset()
        for changes in (
                {"stage_subset_refs": (seal("StageSubset", "5"),)},
                {"state": "UNKNOWN", "common_interface_submitted_subset": (
                    c.Region(artifact_id="Fixture.sol", start=0, end=1),)},
                {"state": "BAD"},
                {"snapshot_ref": seal("Run", "1")},
                {"stage_subset_refs": (seal("Run", "5"), seal("StageSubset", "6"))},
                {"mandatory_stages": ("audit", "audit")},):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(submitted, **changes)
        with self.assertRaises(ValueError):
            make_stage_subset(regions=(
                c.Region(artifact_id="Fixture.sol", start=0, end=2),
                c.Region(artifact_id="Fixture.sol", start=1, end=3)))

    def test_row7_strict_payloads(self):
        for value, decoder in (
                (make_stage_subset(), g.decode_stage_subset),
                (make_submitted_subset(), g.decode_submitted_subset)):
            encoded = g.encode_payload(value)
            parsed = json.loads(encoded)
            with self.assertRaises(ValueError):
                decoder(c.canonical_json(dict(parsed, extra_field=1)))
            missing = dict(parsed)
            del missing[next(iter(parsed))]
            with self.assertRaises(ValueError):
                decoder(c.canonical_json(missing))
            for bad in (encoded + b" ", b"\n" + encoded,
                        json.dumps(parsed, sort_keys=True).encode("utf-8")):
                with self.assertRaises(ValueError):
                    decoder(bad)

    def test_row8_roundtrip_generic_and_membership(self):
        for value, encoder, decoder in (
                (make_disclosure(), g.encode_disclosure, g.decode_disclosure),
                (make_disclosure("release"), g.encode_disclosure,
                 g.decode_disclosure),
                (make_consent_event(), g.encode_consent_event,
                 g.decode_consent_event),
                (make_consent_ledger(), g.encode_consent_ledger,
                 g.decode_consent_ledger),
                (make_released_record(), g.encode_released_record,
                 g.decode_released_record),
                (make_delivery_payload(), g.encode_delivery_payload,
                 g.decode_delivery_payload)):
            with self.subTest(type=type(value).__name__):
                name = type(value).__name__
                encoded = g.encode_payload(value)
                self.assertEqual(encoder(value), encoded)
                self.assertEqual(decoder(encoded), value)
                self.assertEqual(g.decode_payload(name, encoded), value)
                self.assertIn(name, g.IMPLEMENTED_FAMILIES)
                self.assertNotIn(name, g.UNRESOLVED_FAMILIES)

    def test_row8_rejects_invalid_fields(self):
        work = make_disclosure()
        release = make_disclosure("release")
        with self.assertRaises(ValueError):
            replace(work, verification_ref=seal("Verification", "1"))
        with self.assertRaises(ValueError):
            replace(release, report_ref=None)
        with self.assertRaises(ValueError):
            replace(make_consent_event(), dimension=None)
        with self.assertRaises(ValueError):
            replace(make_consent_event("invalidate"), invalidated_grant_refs=(),
                    reason=None)
        ledger = make_consent_ledger()
        with self.assertRaises(ValueError):
            replace(ledger, head_ref=seal("ConsentEvent", "3"))
        released = make_released_record()
        with self.assertRaises(ValueError):
            replace(released, release_grant_refs=released.work_grant_refs)
        with self.assertRaises(ValueError):
            replace(released, claim="limited analysis")
        with self.assertRaises(ValueError):
            replace(make_delivery_payload(), revocation_status="UNKNOWN")
        with self.assertRaises(ValueError):
            replace(work, run_ref=seal("Snapshot", "1"))
        with self.assertRaises(ValueError):
            replace(make_consent_event(), actor_ref=seal("AuthorityGrant", "1"))
        with self.assertRaises(ValueError):
            replace(ledger, event_refs=(seal("ConsentLedger", "1"),),
                    head_ref=seal("ConsentLedger", "1"))

    def test_row8_strict_payloads(self):
        for value, decoder in (
                (make_disclosure(), g.decode_disclosure),
                (make_consent_ledger(), g.decode_consent_ledger),
                (make_delivery_payload(), g.decode_delivery_payload)):
            encoded = g.encode_payload(value)
            parsed = json.loads(encoded)
            with self.assertRaises(ValueError):
                decoder(c.canonical_json(dict(parsed, extra_field=1)))
            missing = dict(parsed)
            del missing[next(iter(parsed))]
            with self.assertRaises(ValueError):
                decoder(c.canonical_json(missing))
            for bad in (encoded + b" ", b"\n" + encoded,
                        json.dumps(parsed, sort_keys=True).encode("utf-8")):
                with self.assertRaises(ValueError):
                    decoder(bad)

    def test_row9_roundtrip_generic_and_membership(self):
        event = make_registry_event()
        registry = make_lbs_registry(
            (seal("RegistryEvent", "4"),),
            (seal("Verification", "5"),))
        for value, encoder, decoder in (
                (event, g.encode_registry_event, g.decode_registry_event),
                (registry, g.encode_lbs_registry, g.decode_lbs_registry)):
            with self.subTest(type=type(value).__name__):
                encoded = g.encode_payload(value)
                name = type(value).__name__
                self.assertEqual(encoder(value), encoded)
                self.assertEqual(decoder(encoded), value)
                self.assertEqual(g.decode_payload(name, encoded), value)
                self.assertIn(name, g.IMPLEMENTED_FAMILIES)
                self.assertNotIn(name, g.UNRESOLVED_FAMILIES)

    def test_row9_rejects_invalid_fields(self):
        event = make_registry_event()
        with self.assertRaises(ValueError):
            replace(event, registry_id="foreign:registry")
        with self.assertRaises(ValueError):
            replace(event, sequence=1, previous_ref=None)
        with self.assertRaises(ValueError):
            replace(event, sequence=0, previous_ref=seal("RegistryEvent", "4"))
        with self.assertRaises(ValueError):
            replace(event, target_ref=seal("RegistryEvent", "4"))
        with self.assertRaises(ValueError):
            replace(event, revocation_status="revoked")
        with self.assertRaises(ValueError):
            replace(event, kind="withdrawal", target_ref=None)
        with self.assertRaises(ValueError):
            replace(event, kind="withdrawal",
                    target_ref=seal("RegistryEvent", "4"),
                    revocation_status="effective")
        with self.assertRaises(ValueError):
            replace(event, verification_ref=seal("Reason", "4"))
        with self.assertRaises(ValueError):
            replace(event, authority_ref=seal("Verification", "4"))

        registry = make_lbs_registry()
        with self.assertRaises(ValueError):
            replace(registry, registry_version="wrong")
        refs = (seal("RegistryEvent", "4"), seal("RegistryEvent", "5"))
        with self.assertRaises(ValueError):
            replace(make_lbs_registry(refs, (seal("Verification", "6"),)),
                    head_ref=refs[0])
        duplicate = seal("RegistryEvent", "4")
        with self.assertRaises(ValueError):
            make_lbs_registry((duplicate, duplicate),
                              (seal("Verification", "6"),))
        with self.assertRaises(ValueError):
            make_lbs_registry((seal("RegistryEvent", "4"),), ())

    def test_row9_strict_payloads(self):
        for value, decoder in (
                (make_registry_event(), g.decode_registry_event),
                (make_lbs_registry(), g.decode_lbs_registry)):
            encoded = g.encode_payload(value)
            parsed = json.loads(encoded)
            with self.assertRaises(ValueError):
                decoder(c.canonical_json(dict(parsed, extra_field=1)))
            missing = dict(parsed)
            del missing[next(iter(parsed))]
            with self.assertRaises(ValueError):
                decoder(c.canonical_json(missing))
            for bad in (encoded + b" ", b"\n" + encoded,
                        json.dumps(parsed, sort_keys=True).encode("utf-8")):
                with self.assertRaises(ValueError):
                    decoder(bad)
        with self.assertRaises(ValueError):
            g.decode_registry_event(
                g.encode_payload(make_registry_event())[:-1] + b',"sequence":true}')

    def test_row6_strict_payloads(self):
        for value, decoder in (
                (make_observation(), g.decode_observation),
                (make_verification(), g.decode_verification)):
            encoded = g.encode_payload(value)
            parsed = json.loads(encoded)
            with self.assertRaises(ValueError):
                decoder(c.canonical_json(dict(parsed, extra_field=1)))
            field = next(iter(parsed))
            missing = dict(parsed)
            del missing[field]
            with self.assertRaises(ValueError):
                decoder(c.canonical_json(missing))
            for bad in (encoded + b" ", b"\n" + encoded):
                with self.assertRaises(ValueError):
                    decoder(bad)

    def test_row10_runtime_helper_disposition(self):
        names = g.FAMILY_ROWS[9][0]
        self.assertEqual(names, ("CurrentState", "LBSObserver"))
        self.assertEqual(g.RUNTIME_HELPER_FAMILIES, names)
        self.assertTrue(set(names).isdisjoint(g.IMPLEMENTED_FAMILIES))
        self.assertTrue(set(names).isdisjoint(
            tuple(value.__name__ for value in g.TYPES)))
        self.assertTrue(set(names).isdisjoint(g.UNRESOLVED_FAMILIES))
        self.assertEqual(g.UNRESOLVED_FAMILIES, ())

    def test_row10_runtime_helpers_have_no_payload_codec(self):
        self.assertFalse(hasattr(g, "CurrentState"))
        self.assertFalse(hasattr(g, "LBSObserver"))
        for name in g.RUNTIME_HELPER_FAMILIES:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    g.decode_payload(name, b"{}")
        for runtime_value in (object(), {}):
            with self.subTest(value=type(runtime_value).__name__):
                with self.assertRaises(ValueError):
                    g.encode_payload(runtime_value)

    def test_row11_historical_envelope_disposition(self):
        names = g.FAMILY_ROWS[10][0]
        self.assertEqual(names, ("StoreEnvelope", "Journal", "Anchor",
                                 "VerifierEnvelope", "RegistryEnvelope",
                                 "ExportView"))
        self.assertEqual(g.HISTORICAL_ENVELOPE_FAMILIES, names)
        self.assertTrue(set(names).isdisjoint(g.IMPLEMENTED_FAMILIES))
        self.assertTrue(set(names).isdisjoint(
            tuple(value.__name__ for value in g.TYPES)))
        self.assertTrue(set(names).isdisjoint(g.UNRESOLVED_FAMILIES))
        self.assertTrue(set(names).isdisjoint(g.RUNTIME_HELPER_FAMILIES))
        self.assertEqual(g.UNRESOLVED_FAMILIES, ())

    def test_row11_historical_envelopes_have_no_successor_codec(self):
        for name in g.HISTORICAL_ENVELOPE_FAMILIES:
            with self.subTest(name=name):
                self.assertFalse(hasattr(g, name))
                with self.assertRaises(ValueError):
                    g.decode_payload(name, b"{}")
        for value in (object(), {}):
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(ValueError):
                    g.encode_payload(value)

    def test_row12_authority_disposition(self):
        names = g.FAMILY_ROWS[11][0]
        self.assertEqual(len(names), 16)
        self.assertEqual(g.LEDGER_EVENT_UNION, ("LedgerEvent",))
        self.assertFalse(hasattr(g, "LedgerEvent"))
        with self.assertRaises(ValueError):
            g.decode_payload("LedgerEvent", b"{}")
        implemented = tuple(n for n in names if n != "LedgerEvent")
        for name in implemented:
            self.assertIn(name, g.IMPLEMENTED_FAMILIES)
            self.assertIn(name, g.TYPES_BY_NAME)
        self.assertTrue(set(names).isdisjoint(g.UNRESOLVED_FAMILIES))
        self.assertEqual(g.UNRESOLVED_FAMILIES, ())

    def test_row12_round_trip(self):
        values = make_row12_values()
        self.assertEqual(len(values), 15)
        for value in values:
            with self.subTest(name=type(value).__name__):
                encoded = g.encode_payload(value)
                self.assertEqual(
                    g.decode_payload(type(value).__name__, encoded), value)

    def test_row12_negative(self):
        values = {type(v).__name__: v for v in make_row12_values()}
        with self.assertRaises(ValueError):
            replace(values["WorkerLease"], expires_at=10)
        with self.assertRaises(ValueError):
            replace(values["ConsentAuthority"], dimension="other")
        with self.assertRaises(ValueError):
            replace(values["AuthorityGrant"], role="root")
        with self.assertRaises(ValueError):
            replace(values["CompatibilityPolicy"], to_version="v1")
        with self.assertRaises(ValueError):
            replace(values["RoleKeyEvent"], public_key_ed25519="zz")
        with self.assertRaises(ValueError):
            replace(values["Deployment"], weight_blob_refs=())
        with self.assertRaises(ValueError):
            replace(values["QualificationEvidence"], evidence_refs=())
        with self.assertRaises(ValueError):
            g.decode_worker_lease(g.encode_payload(values["Deployment"]))


    def test_remaining_disposition(self):
        self.assertEqual(g.FAMILY_ROWS[0][0],
                         ("Record", "Snapshot", "Artifact"))
        self.assertEqual(g.HISTORICAL_RECORD_FAMILIES, g.FAMILY_ROWS[0][0])
        self.assertTrue(set(g.HISTORICAL_RECORD_FAMILIES).isdisjoint(
            g.IMPLEMENTED_FAMILIES))
        self.assertTrue(set(g.HISTORICAL_RECORD_FAMILIES).isdisjoint(
            tuple(t.__name__ for t in g.TYPES)))
        self.assertEqual(g.UNRESOLVED_FAMILIES, ())
        for name in ("Qualification", "Admission", "QualificationRecord"):
            self.assertIn(name, g.IMPLEMENTED_FAMILIES)
            self.assertIn(name, g.TYPES_BY_NAME)

    def test_remaining_historical_no_codec(self):
        for name in g.HISTORICAL_RECORD_FAMILIES:
            with self.subTest(name=name):
                self.assertFalse(hasattr(g, name))
                with self.assertRaises(ValueError):
                    g.decode_payload(name, b"{}")

    def test_remaining_round_trip(self):
        helpers = ((g.encode_qualification, g.decode_qualification),
                   (g.encode_admission, g.decode_admission),
                   (g.encode_qualification_record,
                    g.decode_qualification_record))
        for value, (encoder, decoder) in zip(
                make_remaining_values(), helpers):
            with self.subTest(name=type(value).__name__):
                encoded = encoder(value)
                self.assertEqual(decoder(encoded), value)
                self.assertEqual(
                    g.decode_payload(type(value).__name__, encoded), value)

    def test_remaining_negative(self):
        qualification, admission, record = make_remaining_values()
        with self.assertRaises(ValueError):
            replace(admission, run_ref=seal("Scope", "1"))
        with self.assertRaises(ValueError):
            replace(admission, evaluator_version="other")
        with self.assertRaises(ValueError):
            replace(qualification,
                    qualification_ref=idref("QualificationID", 2))
        with self.assertRaises(ValueError):
            replace(record, expires_at=10)
        with self.assertRaises(ValueError):
            g.decode_admission(g.encode_qualification(qualification))


if __name__ == "__main__":
    unittest.main()
