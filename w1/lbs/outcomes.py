"""Narrow offline binding decisions and future acceptance gate checklist.

This is not the complete A1 verifier: qualification, semantic obligation
reconciliation, durable read-back and independent authority are later gates.
No registry, acceptance issuer, delivery or network integration is provided.
"""
from dataclasses import dataclass
from enum import Enum
from .evidence import (
    Record, Attempt, RoundTripProof, A3_LIMITATION, digest, decode_json,
    require_ref,
)


class StageStatus(str, Enum):
    SUBMISSION_VERIFIED = "SUBMISSION_VERIFIED"
    MISMATCH = "MISMATCH"
    INCONCLUSIVE = "INCONCLUSIVE"


@dataclass(frozen=True, kw_only=True)
class StageDecision(Record):
    attempt: Attempt
    status: StageStatus
    reason: str
    evidence_refs: tuple[str, ...]

    def validate(self):
        if not self.evidence_refs:
            raise ValueError("decision evidence required")
        for ref in self.evidence_refs:
            require_ref(ref)


def check_submission(attempt: Attempt) -> "StageDecision | IntegrityDecision":
    """Recompute exact JSON/request/result bindings; no authority inference.

    Positive means only supported client-boundary bindings in this record.
    Missing/unsupported evidence remains unknown; demonstrable conflicts fail.
    """
    # A tampered attempt cannot be embedded in a new sealed decision. Keep the
    # original reference in a separate result type for that diagnostic below.
    try:
        attempt.verify_integrity()
    except (ValueError, TypeError, AttributeError) as exc:
        try:
            require_ref(attempt.integrity_digest)
            evidence_ref = attempt.integrity_digest
        except ValueError:
            evidence_ref = attempt.content_digest()
        return IntegrityDecision(status=StageStatus.MISMATCH,
                                 reason=str(exc), evidence_refs=(evidence_ref,))
    s = attempt.submission

    def decision(status, reason):
        return StageDecision(attempt=attempt, status=status, reason=reason,
                             evidence_refs=(attempt.integrity_digest, s.integrity_digest))

    if (s.capture_point != "producer-http-client-send" or s.capture_kind != "DELIVERED" or
            s.send_outcome != "complete" or s.delivered_entity is None or
            s.round_trip_proof is None or s.result is None or s.decoded_prompt is None or
            s.response_order is None or not s.fresh_invocation):
        return decision(StageStatus.INCONCLUSIVE, "missing or unsupported submission proof")
    if any(e.kind in ("failure", "partial_send", "timeout", "cancellation", "revocation")
           for e in attempt.history):
        return decision(StageStatus.INCONCLUSIVE,
                        "failed, cancelled or revoked attempt cannot become a successful retry")
    if attempt.history[-1].kind != "completed":
        return decision(StageStatus.INCONCLUSIVE, "completed attempt history missing")
    r = s.result
    if (r.raw_capture_point != "client-response-entity-before-json" or
            r.byte_representation != "HTTP entity bytes after transfer framing; no content encoding" or
            r.extraction_method != "strict-utf8-json-response-v1"):
        return decision(StageStatus.INCONCLUSIVE, "unsupported response boundary/extraction")
    if not 200 <= r.status_code < 300:
        return decision(StageStatus.INCONCLUSIVE, "unsuccessful HTTP response")
    if s.method != "POST" or s.path != "/api/generate" or s.authenticated:
        return decision(StageStatus.MISMATCH, "request differs from declared interface")
    try:
        request = decode_json(s.delivered_entity)
        response = decode_json(r.raw_response)
    except (ValueError, UnicodeError, TypeError) as exc:
        return decision(StageStatus.INCONCLUSIVE, "unsupported JSON proof: " + str(exc))
    if not isinstance(request, dict) or not isinstance(response, dict):
        return decision(StageStatus.INCONCLUSIVE, "supported JSON objects required")
    if not {"model", "prompt", "stream"} <= set(request) or "response" not in response:
        return decision(StageStatus.INCONCLUSIVE, "missing request/response proof fields")
    try:
        if set(request) - {"model", "prompt", "stream", "options", "raw", "keep_alive"}:
            return decision(StageStatus.INCONCLUSIVE, "unsupported request fields")
        if (request.get("model") != s.deployment.requested_model_tag or
                request.get("stream") is not False or
                not isinstance(request.get("prompt"), str)):
            raise ValueError("model/stream/prompt binding differs")
        prompt = request["prompt"].encode("utf-8", "strict")
        if prompt != s.prepared_prompt or prompt != s.decoded_prompt.encode("utf-8", "strict"):
            raise ValueError("demonstrated prompt loss or substitution")
        if response.get("response") != r.result_text:
            raise ValueError("raw response to extracted result binding differs")
        proof = RoundTripProof(binding=s.binding,
                               request_entity_digest=digest(s.delivered_entity),
                               prepared_prompt_digest=digest(s.prepared_prompt),
                               decoded_prompt_digest=digest(prompt),
                               requested_model_tag=s.deployment.requested_model_tag,
                               raw_response_digest=r.raw_response_digest,
                               result_text_digest=r.result_text_digest)
        if proof != s.round_trip_proof:
            raise ValueError("round-trip/result proof binding differs")
    except (ValueError, UnicodeError, TypeError) as exc:
        return decision(StageStatus.MISMATCH, str(exc))
    return decision(StageStatus.SUBMISSION_VERIFIED,
                    "client-send/request/raw-response/result-text bindings verified only")


@dataclass(frozen=True, kw_only=True)
class IntegrityDecision(Record):
    """Retains a reference, never re-seals a corrupted evidence dependency."""
    status: StageStatus
    reason: str
    evidence_refs: tuple[str, ...]

    def validate(self):
        if self.status is not StageStatus.MISMATCH or not self.evidence_refs:
            raise ValueError("integrity diagnostic must report mismatch")
        for ref in self.evidence_refs:
            require_ref(ref)


class GateState(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    UNKNOWN = "unknown"


class GateName(str, Enum):
    QUALIFICATION = "qualification"
    CONTEXT = "context"
    COMPLETION = "completion"
    INTEGRITY = "integrity"
    GOVERNANCE = "governance"
    INDEPENDENT_ACCEPTANCE = "independent_acceptance"


@dataclass(frozen=True, kw_only=True)
class Gate(Record):
    name: GateName
    state: GateState
    evidence_ref: str | None

    def validate(self):
        if self.state is not GateState.UNKNOWN and self.evidence_ref is None:
            raise ValueError("gate result needs independent evidence")


@dataclass(frozen=True, kw_only=True)
class RunDecision(Record):
    stages: tuple[StageDecision, ...]
    gates: tuple[Gate, ...]

    def validate(self):
        names = tuple(g.name for g in self.gates)
        if len(names) != len(GateName) or set(names) != set(GateName):
            raise ValueError("all named gates required exactly once")
        if self.stages:
            run = self.stages[0].attempt.binding.stage.run
            ids = [s.attempt.binding.stage.stage_id for s in self.stages]
            if (len(set(ids)) != len(ids) or any(
                    s.attempt.binding.stage.run != run for s in self.stages)):
                raise ValueError("mixed runs or duplicate stages")

    @property
    def status(self):
        self.verify_integrity()
        if (len(self.stages) == 2 and
                all(s.status is StageStatus.SUBMISSION_VERIFIED and
                    check_submission(s.attempt).status is StageStatus.SUBMISSION_VERIFIED
                    for s in self.stages) and
                all(g.state is GateState.PASS for g in self.gates)):
            return "LBS_ACCEPTED"
        return "LBS_NOT_ACCEPTED"


def unknown_gates():
    return tuple(Gate(name=name, state=GateState.UNKNOWN, evidence_ref=None)
                 for name in GateName)


@dataclass(frozen=True, kw_only=True)
class ClaimReferences(Record):
    acceptance: RunDecision
    per_stage_subset_refs: tuple[str, ...]
    common_subset_ref: str
    findings_ref: str
    report_ref: str

    def validate(self):
        if len(self.per_stage_subset_refs) != 2:
            raise ValueError("both stage subset references required")
        for ref in self.per_stage_subset_refs:
            require_ref(ref)


def render_claim(claim: ClaimReferences) -> str:
    """Pure A6 rendering; never grants release or verifies external references."""
    claim.verify_integrity()
    if claim.acceptance.status != "LBS_ACCEPTED":
        raise ValueError("all independent acceptance gates required before claim")
    stages = claim.acceptance.stages
    run = stages[0].attempt.binding.stage.run
    descriptions = []
    for decision in stages:
        a = decision.attempt
        d, c = a.submission.deployment, a.submission.connection
        descriptions.append(
            f"stage/attempt {a.binding.stage.stage_id}/{a.binding.attempt_id} "
            f"(evidence {a.integrity_digest}), qualification {d.qualification_ref}, "
            f"runtime/build {d.runtime_build_ref}, requested model tag {d.requested_model_tag}, "
            f"manifest {d.manifest_digest}, complete weights {d.weight_blob_digests} "
            f"(inventory {d.complete_weights_inventory_ref}), endpoint {c.configured_url} "
            f"(connection {c.integrity_digest}), operating envelope {d.operating_envelope_ref}")
    rendered = (
        f"LBS-1.0.0 — LIMITED LOOPBACK ANALYSIS. Interface submission verified for "
        f"run {run.run_id}/{run.integrity_digest}, snapshot "
        f"{run.snapshot.snapshot_id}/{run.snapshot.integrity_digest}, under policy "
        f"{claim.policy_digest} and " + "; ".join(descriptions) +
        f". Submitted source scope: per-stage {claim.per_stage_subset_refs}; "
        f"common subset {claim.common_subset_ref}. Model-analyzed subset: UNKNOWN.\n" +
        A3_LIMITATION + f"\nFindings {claim.findings_ref}; report {claim.report_ref}; "
        f"acceptance {claim.acceptance.integrity_digest}; claim {claim.integrity_digest}; "
        f"boundary basis {claim.boundary_basis}.")
    if any(token in rendered for token in ("[", "]", "{", "}", "<", ">", "TODO", "TBD")):
        raise ValueError("unresolved claim placeholder")
    return rendered
