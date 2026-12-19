"""Generate (or check) the deterministic LBS successor schema registry.

G5 slice, smallest scope: this registry covers only the types that are
fully specified in LBS-CONSOLIDATED-SPEC-REV2-2026-12-11.md sections 2-9
*and* implemented at the base commit as the closed canonical codec in
``w1/lbs/canonical.py`` (``SIGNED_TYPES`` / ``EVENT_TYPES`` plus the pure
nested value structures they recursively use). The artifact is derived
from that module by dataclass introspection, AST checks of the pinned
reference targets and fixed values, and empirical envelope/prefix checks
through the module's own ``signature_input``/``seal_digest``/``issue``
functions with a synthetic introspection signature port. Nothing about
key provisioning, root custody, anchors or operational authority is
claimed here; those remain OPEN in the specification.

Usage:
    python scripts/generate_lbs_schema_registry.py            # write artifact
    python scripts/generate_lbs_schema_registry.py --check    # exit 1 on drift
"""
import argparse
import ast
import hashlib
import json
import re
import sys
import types
from dataclasses import MISSING, fields, is_dataclass
from pathlib import Path
from typing import Union, get_args, get_origin, get_type_hints

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from w1.lbs import canonical as c  # noqa: E402

ARTIFACT_REL = Path("w1/lbs/schema_registry.json")
SPEC_DOC = "LBS-CONSOLIDATED-SPEC-REV2-2026-12-11.md"

# Pure nested value structures (spec sections 2.1-2.2, 10.1). Verified below
# to be disjoint from SIGNED_TYPES and to close the signed types' field types.
PURE_TYPES = (
    c.IDRef, c.SealRef, c.BlobRef, c.RunIdentity, c.DeclaredArtifact,
    c.Region, c.Obligation, c.StagePlan, c.Allocation,
)

# Spec section that defines each included type.
SPEC_SECTION = {
    "IDRef": "2.1", "SealRef": "2.1", "BlobRef": "2.1", "RunIdentity": "2.1",
    "IDAllocation": "2.1", "Allocation": "2.1",
    "DeclaredArtifact": "2.2", "Region": "2.2", "Reason": "2.2",
    "DutyTerms": "2.2", "Obligation": "2.2", "StagePlan": "2.2",
    "PreworkTerms": "2.2", "Scope": "2.2", "SourceCommitment": "2.2",
    "Run": "2.2", "SealingComponentAuthorization": "2.2",
    "IdentityAttestation": "2.2", "Registration": "2.2",
    "NonceReservation": "2.3", "RecomputeCheck": "4.1",
}

# Pinned reference targets: (type name, field name) -> record_type token.
# Element targets for tuple fields are recorded under the field name too.
REF_TARGETS = {
    ("RunIdentity", "run_id"): "RunID",
    ("Obligation", "obligation_ref"): "DutyTerms",
    ("StagePlan", "duty_ref"): "DutyTerms",
    ("Scope", "exclusion_reason_refs"): "Reason",
    ("Scope", "prework_ref"): "PreworkTerms",
    ("NonceReservation", "registration_id_ref"): "RegistrationID",
    ("SourceCommitment", "registration_id_ref"): "RegistrationID",
    ("SourceCommitment", "scope_ref"): "Scope",
    ("Run", "run_id"): "RunID",
    ("Run", "registration_id_ref"): "RegistrationID",
    ("Run", "source_commitment"): "SourceCommitment",
    ("Run", "scope_ref"): "Scope",
    ("IdentityAttestation", "registration_id_ref"): "RegistrationID",
    ("IdentityAttestation", "run_ref"): "Run",
    ("IdentityAttestation", "commitment_ref"): "SourceCommitment",
    ("IdentityAttestation", "scope_ref"): "Scope",
    ("IdentityAttestation", "component_authority_ref"): "SealingComponentAuthorization",
    ("Registration", "registration_id"): "RegistrationID",
    ("Registration", "allocation_ref"): "IDAllocation",
    ("Registration", "nonce_reservation_ref"): "NonceReservation",
    ("Registration", "run_ref"): "Run",
    ("Registration", "commitment_ref"): "SourceCommitment",
    ("Registration", "scope_ref"): "Scope",
    ("Registration", "component_authority_ref"): "SealingComponentAuthorization",
    ("Registration", "attestation_ref"): "IdentityAttestation",
    ("RecomputeCheck", "attestation_ref"): "IdentityAttestation",
    ("RecomputeCheck", "commitment_ref"): "SourceCommitment",
    ("RecomputeCheck", "run_ref"): "Run",
    ("RecomputeCheck", "component_authority_ref"): "SealingComponentAuthorization",
}

# Allocation.allocated_id is I[X] for a caller-chosen ID token (spec 2.1);
# no single target is pinned by the payload type itself.
DYNAMIC_ID_FIELDS = {("Allocation", "allocated_id")}

# Integer fields the specification types as T (UTC Unix microseconds);
# all other int fields are U. Code validates both with the same uint().
TIME_FIELDS = {
    ("Scope", "declared_at"),
    ("SealingComponentAuthorization", "effective_from"),
    ("SealingComponentAuthorization", "expires_at"),
    ("IdentityAttestation", "acquired_at"),
    ("IdentityAttestation", "sealed_at"),
    ("Registration", "registered_at"),
    ("RecomputeCheck", "checked_at"),
}

# Text fields the specification types as Hex32 and the code validates with
# hex32() in __post_init__ (verified against the class AST at generation).
HEX32_FIELDS = {
    ("SealRef", "digest"), ("BlobRef", "digest"),
    ("DeclaredArtifact", "source_fingerprint"),
    ("NonceReservation", "seal_nonce"), ("SourceCommitment", "seal_nonce"),
    ("Run", "seal_nonce"),
    ("SealingComponentAuthorization", "code_hash"),
    ("SealingComponentAuthorization", "config_hash"),
    ("IdentityAttestation", "code_hash"), ("IdentityAttestation", "config_hash"),
    ("Registration", "code_hash"), ("Registration", "config_hash"),
}

# Text fields validated as a lbs:<root>:<role>:<principal> namespace.
NAMESPACE_FIELDS = {
    ("IDRef", "issuer_namespace"), ("SealRef", "issuer_namespace"),
    ("BlobRef", "issuer_namespace"),
}

# Fixed field values validated in __post_init__ (spec 2.2). "ENCODING" is a
# sentinel for the module constant c.ENCODING, resolved at generation time.
FIXED_VALUES = {
    ("DeclaredArtifact", "encoding"): "ENCODING",
    ("SourceCommitment", "encoding"): "ENCODING",
    ("SourceCommitment", "fingerprint_algorithm"): "sha256",
    ("SourceCommitment", "fingerprint_domain"): "LBS-CONSOLIDATED-DRAFT/v1/source-bytes\x00",
}

# c.Value subclasses present in w1/lbs at generation time that are NOT in
# this registry, with the reason. The generator fails if the code scan
# finds a Value subclass classified neither here nor as included.
EXCLUDED_VALUE_TYPES = {
    "SigningContext": "runtime signing context, not a B/E payload; its authority_ref targets the OPEN AuthorityGrant type (spec 10.4)",
    "Qualification": "spec 3.2 field set is exact, but seal targets Deployment/ObserverAuthority are OPEN-G4/G6 (spec 2.4, 10.4); recursive closure is not closed",
    "QualificationRecord": "spec 3.2 field set is exact, but seal targets Deployment/ObserverAuthority/ConfigurationIdentity/OperatingEnvelope/RevocationRules/QualificationEvidence are OPEN-G4/G6 (spec 2.4, 10.4)",
    "QualificationDecisionEvent": "spec 3.2 field set is exact, but seal targets Deployment/QualificationEvidence are OPEN-G4/G6 (spec 10.4)",
    "Admission": "spec 3.5 embeds complete envelopes of OPEN Deployment/ObserverAuthority records (spec 10.1, 10.4); admission.py does not decode those schemas here",
    "AdmissionEvent": "spec 3.5 field set is exact, but it binds ConsentDecision/BindingObservation whose authority/producer schemas are OPEN-G2/G4/G6",
    "PreparationIdentity": "spec 3.4 field set is exact, but configuration_ref targets OPEN ConfigurationIdentity (spec 2.4, OPEN-G4)",
    "EndpointIdentity": "spec 3.4 field set is exact, but listener/process/namespace/isolation refs target OPEN evidence types (spec 2.4, OPEN-G4)",
    "BindingObservation": "spec 3.4 field set is exact, but Deployment/ObserverAuthority/ConfigurationIdentity/OperatingEnvelope/CaptureMethod/LedgerEvent targets are OPEN-G4/G6",
    "Binding": "spec 3.4 field set is exact, but authority_ref/producer targets are OPEN-G4/G6; excluded from G5 closed registry",
    "Stage": "spec 3.4 field set is exact, but authority_ref/producer targets are OPEN-G4/G6; excluded from G5 closed registry",
    "Connection": "G6 successor payload codec exists, but listener/process/namespace/loopback/route-isolation evidence capture schemas and authority are OPEN-G4 (spec 2.4); excluded from G5 closed registry",
    "ByteMapping": "nested RequestPreparation value for capture/authority OPEN-G4; successor payload only, excluded from G5 closed registry",
    "RequestPreparation": "G6 successor payload for section 4.2 step 5; capture method/authority remains OPEN-G4 and this payload is excluded from the G5 closed registry",
    "Mapping": "G6 successor payload codec exists, but exact byte mapping remains OPEN-G6; excluded from G5 closed registry",
    "Literal": "G6 successor payload codec exists, but exact byte capture remains OPEN-G6; excluded from G5 closed registry",
    "Transformation": "G6 successor payload codec exists, but transformation proof and authority remain OPEN-G6; excluded from G5 closed registry",
    "RegionEvidence": "G6 successor payload codec exists, but capture and transformation evidence remain OPEN-G6; excluded from G5 closed registry",
    "ReviewReceipt": "G6 successor payload codec exists, but independent-review authority remains OPEN-G6; excluded from G5 closed registry",
    "Observation": "G6 successor payload codec exists, but observation capture authority and producer authentication remain OPEN-G4/G6; excluded from G5 closed registry",
    "Verification": "G6 successor payload codec exists, but evaluator authority, evidence readback and acceptance semantics remain OPEN-G6; excluded from G5 closed registry",
    "StageDecision": "G6 successor payload codec exists, but decision authority and evidence semantics remain OPEN-G6; excluded from G5 closed registry",
    "IntegrityDecision": "G6 successor payload codec exists, but diagnostic evidence authority remains OPEN-G6; excluded from G5 closed registry",
    "Gate": "G6 successor payload codec exists, but gate authority and evidence semantics remain OPEN-G6; excluded from G5 closed registry",
    "RunDecision": "G6 successor payload codec exists, but aggregate decision authority and acceptance semantics remain OPEN-G6; excluded from G5 closed registry",
    "ClaimReferences": "G6 successor payload codec exists, but claim authority, subset/findings/report semantics remain OPEN-G6/G7; excluded from G5 closed registry",
    "StageSubset": "G6 successor payload codec exists, but subset mapping recomputation and producer authority remain OPEN-G6; excluded from G5 closed registry",
    "SubmittedSubset": "G6 successor payload codec exists, but common-intersection recomputation and release authority remain OPEN-G6/G7; excluded from G5 closed registry",
    "Disclosure": "G6 successor payload codec carries typed references only; consent authority and release semantics remain OPEN-G7; excluded from G5 closed registry",
    "ConsentEvent": "G6 successor payload codec carries typed references only; consent authority and authentication remain OPEN-G7; excluded from G5 closed registry",
    "ConsentLedger": "G6 successor payload codec carries event references only; chain ordering and current-head authority remain OPEN-G7; excluded from G5 closed registry",
    "ReleasedRecord": "G6 successor payload codec carries typed references only; acceptance and release recheck remain OPEN-G7; excluded from G5 closed registry",
    "DeliveryPayload": "G6 successor payload codec carries a report BlobRef only; delivery and publication remain OPEN-G7; excluded from G5 closed registry",
    "RegistryEvent": "G6 successor payload codec carries typed references only; acceptance computation and authority remain OPEN-G6; excluded from G5 closed registry",
    "LBSRegistry": "G6 successor payload codec carries event and trusted-root references only; chain ordering, anchoring and acceptance computation remain OPEN-G6; excluded from G5 closed registry",
    "ObserverAuthorization": "G6 successor payload codec carries typed references only; observer approval remains OPEN-G4/G5/G6; excluded from G5 closed registry",
    "TrustRules": "G6 successor payload codec carries digest/interval only; rules adoption remains OPEN-G4/G5/G6; excluded from G5 closed registry",
    "ValidityRules": "G6 successor payload codec carries digest/interval only; rules adoption remains OPEN-G4/G5/G6; excluded from G5 closed registry",
    "QualificationEvidence": "G6 successor payload codec exists; authority/producers/root remain OPEN-G2-G6; excluded from G5 closed registry",
    "RevocationRules": "G6 successor payload codec exists; authority/producers/root remain OPEN-G2-G6; excluded from G5 closed registry",
    "AuthorityGrant": "G6 successor payload codec exists; authority/producers/root remain OPEN-G2-G6; excluded from G5 closed registry",
    "ConsentAuthority": "G6 successor payload codec exists; authority/producers/root remain OPEN-G2-G6; excluded from G5 closed registry",
    "EmergencyAuthority": "G6 successor payload codec exists; authority/producers/root remain OPEN-G2-G6; excluded from G5 closed registry",
    "Deployment": "G6 successor payload codec exists; authority/producers/root remain OPEN-G2-G6; excluded from G5 closed registry",
    "WorkerLease": "G6 successor payload codec exists; authority/producers/root remain OPEN-G2-G6; excluded from G5 closed registry",
    "ModelAccessBlockEvent": "G6 successor payload codec exists; authority/producers/root remain OPEN-G2-G6; excluded from G5 closed registry",
    "ProviderStopRequestEvent": "G6 successor payload codec exists; authority/producers/root remain OPEN-G2-G6; excluded from G5 closed registry",
    "CompatibilityPolicy": "G6 successor payload codec exists; authority/producers/root remain OPEN-G2-G6; excluded from G5 closed registry",
    "MigrationAuthority": "G6 successor payload codec exists; authority/producers/root remain OPEN-G2-G6; excluded from G5 closed registry",
    "TransportHandoff": "G6 successor payload codec exists, but DispatchAuthorization/AdmissionEvent/LedgerEvent targets are not recursively closed and atomic local acceptance/anchor evidence is runtime OPEN-G3/G6; excluded from G5 closed registry",
    "RawResponseExtraction": "G6 successor payload codec exists, but capture authority and digest/extraction recomputation remain OPEN-G4/G6; excluded from G5 closed registry",
    "HandoffResponseProof": "G6 successor payload codec exists, but capture format and producer authentication remain OPEN-G4/G6; excluded from G5 closed registry",
    "Result": "G6 successor payload codec exists, but capture authority, producer authentication, digest/blob recomputation and extraction recomputation remain OPEN-G4/G6; excluded from G5 closed registry",
    "RoundTripProof": "G6 successor payload codec exists, but capture authority, producer authentication and digest/prompt recomputation remain OPEN-G4/G6; excluded from G5 closed registry",
    "Submission": "G6 successor payload codec exists, but capture method/authority, producer authentication, send evidence validity, digest/blob and prompt/entity recomputation, deployment qualification and provider receipt/completion remain OPEN-G4/G6; excluded from G5 closed registry",
    "Attempt": "G6 successor payload codec exists, but submission/history binding, history chain, prior-attempt retention, capture/producer authority and provider receipt/completion remain OPEN-G4/G6; excluded from G5 closed registry",
    "HistoryEvent": "G6 successor payload codec exists, but actor authority, evidence meaning, chain binding, prior-attempt retention, invalidation effect and replacement validity remain OPEN-G4/G6; excluded from G5 closed registry",
    "ObserverAuthority": "G6 successor payload codec exists, but approval/trust/rules validity, implementation/configuration measurement, scope matching and producer authentication remain OPEN-G4/G5/G6; excluded from G5 closed registry",
    "IssuerAuthority": "G6 successor payload codec exists, but approval and authority validity remain OPEN-G4/G5/G6; excluded from G5 closed registry",
    "ObservedIdentity": "G6 successor payload codec exists, but it is a runtime-view snapshot and provenance remains OPEN-G4/G5/G6; excluded from G5 closed registry",
    "RevocationEvent": "G6 successor payload codec exists, but signed revocation and producer authentication remain OPEN-G4/G5/G6; excluded from G5 closed registry",
    "RevocationLog": "G6 successor payload codec exists, but seal-chain recomputation and current status remain OPEN-G4/G5/G6; excluded from G5 closed registry",
    "SourceReceipt": "spec 4.2 field set is exact, but admission_ref/observation_ref bind AdmissionEvent/BindingObservation, which are not recursively closed (above)",
    "RoleKeyEvent": "G6 successor payload codec carries exact spec 9 fields; genesis/root verification and custody remain OPEN-G5; excluded from G5 closed registry",
    "ProcessingEvent": "instance-ledger internal record (w1/lbs/recovery.py, instance LEDGER_RECORD_TYPES); not a consolidated-design B/E payload in spec sections 2-9",
    "ReconciliationEvent": "code field set in w1/lbs/recovery.py differs from the spec 5.2 field set; reconciling them here would invent semantics",
    "Endpoint": "runtime endpoint check struct (w1/lbs/isolation.py), not a B/E record payload",
    "Component": "installed-service spec struct with a different version family (lbs-installed-service/v*); authority_ref targets OPEN AuthorityGrant",
    "InstalledServiceSpec": "installed-service pin (lbs-installed-service/v*), not a consolidated-design-v1 B/E payload",
}

# Types named with exact payloads in spec sections 3-6 but with no closed
# Value codec in w1/lbs at the base commit, plus OPEN reference targets
# named in spec 2.4/10.4. Listed so omission from this registry is explicit.
EXCLUDED_SPEC_ONLY = {
    "ConsentDecision": "spec 5 payload exact, but authority_ref targets OPEN ConsentAuthority (OPEN-G2) and no Value codec exists at base",
    "EmergencyStop": "spec 5 payload exact, but EmergencyAuthority/WorkerLease/model-access/provider-stop targets are OPEN-G3/G6; no Value codec exists at base",
    "DispatchAuthorization": "spec 5.2 payload exact, but BindingObservation/ConsentDecision targets are not recursively closed; no Value codec exists at base",
    "AttemptStarted": "spec 5.2 payload exact, but worker_lease_ref targets OPEN WorkerLease; no Value codec exists at base",
    "AttemptOutcomeEvent": "spec 5.2 payload exact, but provider evidence payloads are OPEN-G3; no Value codec exists at base",
    "CancellationEvent": "spec 5.2 payload exact, but admission_event_ref binds AdmissionEvent (not recursively closed); no Value codec exists at base",
    "LeaseRevocationEvent": "spec 5.2 payload exact, but prior_lease_ref targets OPEN WorkerLease; no Value codec exists at base",
    "MigrationRecord": "spec 6 payload fields are listed, but OldRecord/new seal types and CompatibilityPolicy/MigrationAuthority are OPEN-G5 (spec 10.4)",
    "ObserverAuthority": "successor schema OPEN-G4/G5/G6 (spec 10.4); only the legacy lbs-schema-v1 class exists in evidence.py",
    "ConfigurationIdentity": "producer fields OPEN-G4 (spec 2.4); referenced as a seal target only",
    "OperatingEnvelope": "producer fields OPEN-G4 (spec 2.4); referenced as a seal target only",
    "ListenerEvidence": "capture schema OPEN-G4 (spec 2.4); referenced as a seal target only",
    "ProcessEvidence": "capture schema OPEN-G4 (spec 2.4); referenced as a seal target only",
    "NetworkNamespaceEvidence": "capture schema OPEN-G4 (spec 2.4); referenced as a seal target only",
    "RouteIsolationEvidence": "capture schema OPEN-G4 (spec 2.4); referenced as a seal target only",
    "CaptureMethod": "capture method/freshness policy OPEN-G4 (spec 3.4); referenced as a seal target only",
    "LedgerEvent": "reference union over concrete E types, OPEN-G6 (spec 10.4); never a self-describing payload",
    "InvocationIdentityEvidence": "spec 3.4 payload exact, but identity_rules_ref/binding targets are not recursively closed and no Value dataclass exists at base",
    "ProviderAcceptanceEvidence": "payload schema OPEN-G3 (spec 5.2); referenced as a seal target only",
    "ProviderCompletionEvidence": "payload schema OPEN-G3 (spec 5.2); referenced as a seal target only",
    "ProviderCancellationEvidence": "payload schema OPEN-G3 (spec 5.2); referenced as a seal target only",
    "InvocationIdentityRules": "payload listed in spec 2.4, but capture semantics OPEN-G4; no codec at base beyond the listed fields",
    "ObserverScopeTerms": "payload listed in spec 2.4, but no producer/codec at base; observer successor schema OPEN-G4/G6",
    "RootContext": "runtime context struct (w1/lbs/rolekeys.py), not a B/E payload; root provisioning OPEN-G5",
    "AuthorizationClosure": "runtime result struct (w1/lbs/provenance.py), not a B/E payload",
    "DeployedIdentity": "runtime supplied-bytes struct (w1/lbs/service_spec.py), not a B/E payload",
}

INCLUDED_NAMES = {t.__name__ for t in PURE_TYPES} | {t.__name__ for t in c.SIGNED_TYPES}


def _fail(msg):
    raise SystemExit(f"schema registry generation failed: {msg}")


def _render(hint):
    origin, args = get_origin(hint), get_args(hint)
    if origin is tuple:
        return f"List[{_render(args[0])}]"
    if hint is str:
        return "Text"
    if hint is int:
        return "U"
    if hint is bool:
        return "Bool"
    if origin in (Union, types.UnionType):
        parts = [a for a in args if a is not type(None)]  # noqa: E721
        if len(args) == 2 and type(None) in args and len(parts) == 1:
            return f"{_render(parts[0])}?"
        _fail(f"unsupported type hint {hint!r}")
    if isinstance(hint, type) and is_dataclass(hint):
        return hint.__name__
    _fail(f"unsupported type hint {hint!r}")


def _canonical_ast():
    return ast.parse((ROOT / "w1/lbs/canonical.py").read_text(encoding="utf-8"))


def _expect_pairs(tree):
    """Map class name -> {(field_or_None, target)} from expect() patterns."""
    out = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        field_names = {n.target.id for n in ast.walk(node)
                       if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name)}
        pairs = set()
        for sub in ast.walk(node):
            if (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name)
                    and sub.func.id == "expect" and len(sub.args) == 2
                    and isinstance(sub.args[1], ast.Constant)
                    and isinstance(sub.args[1].value, str)):
                first = sub.args[0]
                field = first.attr if (isinstance(first, ast.Attribute)
                                       and isinstance(first.value, ast.Name)
                                       and first.value.id == "self") else None
                pairs.add((field, sub.args[1].value))
            if isinstance(sub, (ast.Tuple, ast.List)) and len(sub.elts) == 2:
                a, b = sub.elts
                if (isinstance(a, ast.Attribute) and isinstance(a.value, ast.Name)
                        and a.value.id == "self" and isinstance(b, ast.Constant)
                        and isinstance(b.value, str)):
                    pairs.add((a.attr, b.value))
                elif (isinstance(a, ast.Constant) and isinstance(a.value, str)
                        and a.value in field_names and isinstance(b, ast.Constant)
                        and isinstance(b.value, str)):
                    # (field_name, target) table rows, e.g. Registration's
                    # (name, target) loop consumed via getattr(self, name).
                    pairs.add((a.value, b.value))
        out[node.name] = pairs
    return out


def _class_string_constants(tree, class_name):
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            return {n.value for n in ast.walk(node)
                    if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    return set()


def _class_names(tree, class_name):
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
    return set()


def _check_ref_targets(tree):
    pairs_by_class = _expect_pairs(tree)
    # Transitive evidence: a class that constructs another included value
    # class with self.<field> for a keyword inherits that keyword's pinned
    # target (e.g. Run constructs RunIdentity(run_id=self.run_id), and
    # RunIdentity.run_id -> RunID is pinned in RunIdentity.__post_init__).
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef) or node.name not in INCLUDED_NAMES:
            continue
        for sub in ast.walk(node):
            if (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name)
                    and sub.func.id in INCLUDED_NAMES):
                for kw in sub.keywords:
                    if kw.arg and isinstance(kw.value, ast.Attribute) \
                            and isinstance(kw.value.value, ast.Name) \
                            and kw.value.value.id == "self":
                        target = REF_TARGETS.get((sub.func.id, kw.arg))
                        if target is not None:
                            pairs_by_class.setdefault(node.name, set()).add((kw.value.attr, target))
    for (cls, field), target in REF_TARGETS.items():
        pairs = pairs_by_class.get(cls, set())
        if (field, target) not in pairs and (None, target) not in pairs:
            _fail(f"ref target for {cls}.{field} -> {target} not found via expect() in canonical.py")
    for cls, pairs in pairs_by_class.items():
        if cls not in INCLUDED_NAMES:
            continue
        for field, target in pairs:
            if field is not None and REF_TARGETS.get((cls, field)) != target \
                    and (cls, field) not in DYNAMIC_ID_FIELDS:
                _fail(f"unexpected expect() pair in {cls}: {field} -> {target} not in REF_TARGETS")


def _check_validated_fields(tree):
    by_name = {t.__name__: t for t in list(PURE_TYPES) + list(c.SIGNED_TYPES)}
    for fields_set, want, label in ((HEX32_FIELDS, str, "Hex32"),
                                    (NAMESPACE_FIELDS, str, "namespace"),
                                    (TIME_FIELDS, int, "T")):
        for cls_name, field_name in fields_set:
            cls = by_name.get(cls_name)
            if cls is None or field_name not in get_type_hints(cls) \
                    or get_type_hints(cls)[field_name] is not want:
                _fail(f"{label} field {cls_name}.{field_name} does not exist as {want.__name__} in code")
    for cls_name, field_name in HEX32_FIELDS:
        if "hex32" not in _class_names(tree, cls_name):
            _fail(f"{cls_name}.{field_name}: hex32 validation not found in class body")
    for cls_name, field_name in NAMESPACE_FIELDS:
        if "namespace" not in _class_names(tree, cls_name):
            _fail(f"{cls_name}.{field_name}: namespace validation not found in class body")


def _check_fixed_values(tree):
    for (cls, field_name), value in FIXED_VALUES.items():
        if value == "ENCODING":
            if "ENCODING" not in _class_names(tree, cls):
                _fail(f"{cls}.{field_name}: ENCODING reference not found in class body")
        elif value not in _class_string_constants(tree, cls):
            _fail(f"{cls}.{field_name}: fixed value {value!r} not found in class body")


def _scan_value_types():
    """All c.Value/Value subclasses in w1/lbs, as {class_name: module}."""
    found = {}
    for path in sorted((ROOT / "w1/lbs").glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            for base in node.bases:
                if (isinstance(base, ast.Name) and base.id == "Value") or \
                        (isinstance(base, ast.Attribute) and base.attr == "Value"):
                    found.setdefault(node.name, f"w1.lbs.{path.stem}")
                    break
    return found


def _check_closed():
    included = list(PURE_TYPES) + list(c.SIGNED_TYPES)
    by_name = {}
    for cls in included:
        by_name.setdefault(cls.__name__, cls)
    if set(by_name) != INCLUDED_NAMES:
        _fail("duplicate included type names")
    for cls in included:
        for hint in get_type_hints(cls).values():
            stack = [hint]
            while stack:
                h = stack.pop()
                if is_dataclass(h) and isinstance(h, type):
                    if h.__name__ not in INCLUDED_NAMES:
                        _fail(f"{cls.__name__} field type {h.__name__} is not in the closed registry")
                    if h not in included:
                        _fail(f"{cls.__name__} field type {h.__name__} resolves to a foreign class")
                stack.extend(get_args(h))
    scanned = _scan_value_types()
    unclassified = set(scanned) - INCLUDED_NAMES - {"Value"} - set(EXCLUDED_VALUE_TYPES)
    if unclassified:
        _fail(f"unclassified Value subclasses in w1/lbs: {sorted(unclassified)}; classify in the generator")
    stale = set(EXCLUDED_VALUE_TYPES) - set(scanned)
    if stale:
        _fail(f"EXCLUDED_VALUE_TYPES entries with no Value subclass at base: {sorted(stale)}")
    for name in INCLUDED_NAMES & set(EXCLUDED_SPEC_ONLY):
        _fail(f"{name} is both included and spec-only excluded")
    return scanned


class _IntrospectionSignatures:
    """Synthetic deterministic port used only to inspect envelope shape.

    This is not Ed25519 and makes no trust claim; it exists so the
    generator can verify the module's own issue() envelope construction.
    """

    def sign(self, ctx, message):
        return hashlib.sha512(ctx.issuer_namespace.encode() + message).digest()

    def verify(self, ctx, message, signature):
        if signature != self.sign(ctx, message):
            raise ValueError("introspection signature mismatch")


def _empirical_envelope():
    ns = "lbs:" + "0" * 64 + ":registration:introspection"
    ctx = c.SigningContext(
        issuer_namespace=ns, role_key_id="introspection-only",
        authority_ref=c.SealRef(record_type="AuthorityGrant", issuer_namespace=ns,
                                digest="0" * 64),
        policy_digest="1" * 64)
    sig = _IntrospectionSignatures()
    b_record = ctx.issue(c.Reason(reason_code="introspection", explanation="shape only"), sig)
    b_env = json.loads(b_record.encoded)
    auth = c.SealingComponentAuthorization(
        party_id="introspection", component_id="introspection", component_version="0",
        code_hash="2" * 64, config_hash="3" * 64, allowed_operations=c.OPERATIONS,
        effective_from=0, expires_at=1,
        review_refs=(c.BlobRef(record_type="IntrospectionReview", issuer_namespace=ns,
                               digest="4" * 64, size_bytes=1),))
    e_record = ctx.issue(auth, sig, event=dict(
        event_id=c.IDRef(record_type="IntrospectionEventID", issuer_namespace=ns,
                         value="introspectioneventid:1"),
        occurred_at=1, sequence=1,
        previous_head_ref=c.SealRef(record_type="IDAllocation", issuer_namespace=ns,
                                    digest="5" * 64)))
    e_env = json.loads(e_record.encoded)
    fixed = {"schema_version": c.SCHEMA_VERSION, "standard": "LBS-1.0.0",
             "boundary_basis": "loopback-http-submission-v1",
             "evidence_version": "lbs-consolidated-evidence-design-v1",
             "verifier_version": "lbs-consolidated-evaluator-design-v1",
             "limitation": c.A3_LIMITATION}
    for env, is_event in ((b_env, False), (e_env, True)):
        if set(env) != {"codec", "core", "signature", "seal"} or env["codec"] != c.CODEC:
            _fail("empirical envelope keys/codec mismatch")
        for key, value in fixed.items():
            if env["core"].get(key) != value:
                _fail(f"empirical core marker mismatch: {key}")
        if set(env["signature"]) != {"algorithm", "value"} \
                or env["signature"]["algorithm"] != "Ed25519" \
                or not re.fullmatch(r"[0-9a-f]{128}", env["signature"]["value"]):
            _fail("empirical signature shape mismatch")
        if env["seal"] != {"algorithm": "sha256",
                           "digest": c.seal_digest(env["core"], env["signature"])}:
            _fail("empirical seal mismatch")
    b_core = {"record_type", "schema_version", "standard", "boundary_basis",
              "policy_digest", "evidence_version", "verifier_version", "limitation",
              "issuer_namespace", "role_key_id", "authority_ref", "payload"}
    if set(b_env["core"]) != b_core:
        _fail(f"empirical B core fields mismatch: {sorted(set(b_env['core']))}")
    e_core = b_core | {"event_id", "occurred_at", "sequence", "previous_head_ref"}
    if set(e_env["core"]) != e_core:
        _fail(f"empirical E core fields mismatch: {sorted(set(e_env['core']))}")
    return fixed, sorted(b_core), sorted(e_core - b_core), sorted(b_env)


def _check_prefixes():
    sig = {"algorithm": "Ed25519", "value": "0" * 128}
    for cls in c.SIGNED_TYPES:
        name = cls.__name__
        core = {"record_type": name}
        want_sig = c.PREFIX + b"signature/" + name.encode() + b"\x00"
        if not c.signature_input(core).startswith(want_sig):
            _fail(f"signature prefix mismatch for {name}")
        want_seal = hashlib.sha256(
            c.PREFIX + b"seal/" + name.encode() + b"\x00"
            + c.canonical_json({"core": core, "signature": sig})).hexdigest()
        if c.seal_digest(core, sig) != want_seal:
            _fail(f"seal prefix mismatch for {name}")


def _field_entry(cls, field, hint):
    entry = {"name": field.name, "type": _render(hint)}
    if (cls.__name__, field.name) in HEX32_FIELDS:
        entry["type"] = "Hex32"
    if (cls.__name__, field.name) in NAMESPACE_FIELDS:
        entry["format"] = "namespace"
    if entry["type"] == "U" and (cls.__name__, field.name) in TIME_FIELDS:
        entry["spec_type"] = "T"
    target = REF_TARGETS.get((cls.__name__, field.name))
    if target is not None:
        rendered = entry["type"]
        if rendered == "SealRef" or rendered == "List[SealRef]":
            entry["type"] = rendered.replace("SealRef", f"S[{target}]")
        elif rendered == "IDRef":
            entry["type"] = f"I[{target}]"
        else:
            _fail(f"ref target recorded for non-reference field {cls.__name__}.{field.name}: {rendered}")
    if (cls.__name__, field.name) in DYNAMIC_ID_FIELDS:
        entry["type"] = "I[*]"
        entry["note"] = "allocated ID token chosen by the allocator (spec 2.1)"
    fixed = FIXED_VALUES.get((cls.__name__, field.name))
    if fixed is not None:
        entry["fixed_value"] = c.ENCODING if fixed == "ENCODING" else fixed
    if field.default is not MISSING:
        entry["default"] = field.default
    return entry


def build_registry():
    tree = _canonical_ast()
    _check_ref_targets(tree)
    _check_validated_fields(tree)
    _check_fixed_values(tree)
    _check_closed()
    _check_prefixes()
    fixed, b_fields, e_extra, storage_fields = _empirical_envelope()
    # Canonical-JSON empirical spot checks (spec 10.1).
    if c.canonical_json({"b": 1, "a": 2}) != b'{"a":2,"b":1}':
        _fail("canonical_json key-order spot check failed")
    if c.canonical_json({"x": "a/b\x00\x1f"}) != '{"x":"a/b\\u0000\\u001f"}'.encode():
        _fail("canonical_json escaping spot check failed")

    event_names = {t.__name__ for t in c.EVENT_TYPES}
    types = []
    for cls in list(c.SIGNED_TYPES) + list(PURE_TYPES):
        hints = get_type_hints(cls)
        field_entries = [_field_entry(cls, f, hints[f.name]) for f in fields(cls)]
        if cls in c.SIGNED_TYPES:
            kind = "signed-E" if cls.__name__ in event_names else "signed-B"
            prefixes = {
                "seal": c.PREFIX.decode("ascii") + "seal/" + cls.__name__,
                "signature": c.PREFIX.decode("ascii") + "signature/" + cls.__name__,
                "separator": "NUL byte (0x00) after the prefix, before canonical core bytes",
            }
        else:
            kind = "pure-value"
            prefixes = None
        types.append({
            "name": cls.__name__,
            "kind": kind,
            "module": "w1.lbs.canonical",
            "spec_section": SPEC_SECTION[cls.__name__],
            "fields": field_entries,
            "prefixes": prefixes,
        })
    types.sort(key=lambda t: t["name"])

    scanned = _scan_value_types()
    excluded = []
    for name, reason in EXCLUDED_VALUE_TYPES.items():
        excluded.append({"name": name, "module": scanned.get(name),
                         "reason": reason, "disposition": "excluded"})
    for name, reason in EXCLUDED_SPEC_ONLY.items():
        excluded.append({"name": name, "module": None, "reason": reason,
                         "disposition": "excluded"})
    excluded.sort(key=lambda e: e["name"])

    return {
        "artifact": "lbs-schema-registry",
        "artifact_version": 1,
        "generated_by": "scripts/generate_lbs_schema_registry.py",
        "source_of_truth": {
            "code_module": "w1.lbs.canonical",
            "specification": SPEC_DOC,
            "note": "Fields, kinds, constants, envelope markers and prefixes are derived from w1/lbs/canonical.py at generation time; regenerate with scripts/generate_lbs_schema_registry.py and compare with --check.",
        },
        "scope": {
            "gap": "G5 (schema-registry slice only)",
            "included_rule": "exact field set in spec sections 2-9 AND implemented as a closed c.Value codec in w1.lbs.canonical AND recursively closed over included types",
            "limitations": [
                "No root-custody, key-provisioning, anchor, authority or operational claim is made by this artifact.",
                "Referenced OPEN types (see excluded) are reserve tokens only; this registry assigns them no fields or codec.",
                "The synthetic signature port used during generation only inspects envelope shape; it is not Ed25519 verification.",
            ],
        },
        "constants": {
            "schema_version": c.SCHEMA_VERSION,
            "codec": c.CODEC,
            "prefix": c.PREFIX.decode("ascii"),
            "encoding": c.ENCODING,
            "operations": list(c.OPERATIONS),
            "limitation_sha256": hashlib.sha256(c.A3_LIMITATION.encode()).hexdigest(),
            "u_max": 2**63 - 1,
        },
        "canonical_json": {
            "encoding": "UTF-8 JSON, lexicographically sorted keys, no insignificant whitespace, no BOM, no duplicate keys, no NaN/Infinity, no floats",
            "string_escaping": "quote/backslash escaped; U+0008/0009/000A/000C/000D as \\b \\t \\n \\f \\r; other U+0000-U+001F as lowercase \\u00xx; slash and other scalars emitted literally as UTF-8 (empirically spot-checked against w1.lbs.canonical.canonical_json)",
            "integers": "decimal, no leading zeros or plus sign; every int-typed field is U (0..2^63-1) per canonical.uint, including T-typed time fields per spec 2.1",
        },
        "envelope": {
            "storage_fields": storage_fields,
            "fixed_core_markers": {k: fixed[k] for k in
                                   ("schema_version", "standard", "boundary_basis",
                                    "evidence_version", "verifier_version", "limitation")},
            "b_core_fields": b_fields,
            "e_core_extra_fields": e_extra,
            "signature": {"algorithm": "Ed25519", "value": "128 lowercase hex characters (64 raw bytes)"},
            "seal": {"algorithm": "sha256", "digest": "Hex32 (64 lowercase hex characters)"},
            "authority_ref": "S[AuthorityGrant] for every type in this registry (genesis null exception applies only to the excluded RoleKeyEvent, spec 9/10.1)",
        },
        "types": types,
        "excluded": excluded,
        "counts": {
            "pure_value": sum(1 for t in types if t["kind"] == "pure-value"),
            "signed_b": sum(1 for t in types if t["kind"] == "signed-B"),
            "signed_e": sum(1 for t in types if t["kind"] == "signed-E"),
            "excluded": len(excluded),
        },
    }


def registry_bytes():
    text = json.dumps(build_registry(), sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    return text.encode("utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="compare the committed artifact with a fresh generation; exit 1 on drift")
    parser.add_argument("--artifact", type=Path, default=ROOT / ARTIFACT_REL,
                        help="artifact path (default: %(default)s)")
    args = parser.parse_args(argv)
    generated = registry_bytes()
    if args.check:
        try:
            committed = args.artifact.read_bytes()
        except OSError as exc:
            print(f"registry check failed: cannot read {args.artifact}: {exc}", file=sys.stderr)
            return 1
        if committed == generated:
            print(f"registry OK: {args.artifact} matches generated registry ({len(generated)} bytes)")
            return 0
        import difflib
        diff = list(difflib.unified_diff(
            committed.decode("utf-8", "replace").splitlines(),
            generated.decode("utf-8").splitlines(),
            fromfile=str(args.artifact), tofile="generated", lineterm=""))
        print("registry drift detected (committed artifact != generated):", file=sys.stderr)
        for line in diff[:200]:
            print(line, file=sys.stderr)
        if len(diff) > 200:
            print(f"... ({len(diff) - 200} more diff lines)", file=sys.stderr)
        return 1
    args.artifact.parent.mkdir(parents=True, exist_ok=True)
    args.artifact.write_bytes(generated)
    print(f"wrote {args.artifact} ({len(generated)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
