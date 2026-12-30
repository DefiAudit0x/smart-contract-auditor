"""Closure Batch 1: deterministic contracts and policy definitions.

Three definition-only pieces, no authority created by any of them:

- K13 provider MATCH contract: typed MATCH / MISMATCH / INCONCLUSIVE
  evaluation of a provider response against required variants and
  constraints. The owner settled D-K13-STANDARD option A on
  2026-12-30; provider evidence is still required, and ambiguous
  or incomplete responses never
  become MATCH.
- G9 policy migration dry-run: versioned policy rules and a dry-run
  compatibility report over records. There is deliberately no apply
  function; a dry run mutates nothing and authorizes no migration.
  D-COMPAT-POLICY option A was settled 2026-12-30; the actual
  signed policy and independent review are still required.
- G6 successor envelope definitions: the header fields every successor
  envelope must carry, bound to producer namespace, policy version and
  source reference, with fail-closed header validation. This defines
  the envelope shape only; it signs nothing, proves no producer
  authority, and recomputes no digest. D-PRODUCERS option A was
  settled 2026-12-30; live producer evidence is still required.

G6, G9 and K13 remain OPEN. Q6 remains GATE FAIL / DO NOT QUALIFY.
Passing these local tests closes no gate and no closing step.
"""
from dataclasses import dataclass

# ---------------------------------------------------------------- K13

MATCH = "MATCH"
MISMATCH = "MISMATCH"
INCONCLUSIVE = "INCONCLUSIVE"
K13_OUTCOMES = (MATCH, MISMATCH, INCONCLUSIVE)


@dataclass(frozen=True)
class Constraint:
    name: str
    value: str


@dataclass(frozen=True)
class VariantRequirement:
    variant_id: str
    constraints: tuple = ()  # of Constraint


@dataclass(frozen=True)
class ProviderVariant:
    variant_id: str
    constraints: tuple = ()  # of Constraint


@dataclass(frozen=True)
class K13Contract:
    contract_version: str
    required: tuple = ()  # of VariantRequirement
    allow_extra_variants: bool = False
    require_evidence: bool = True


@dataclass(frozen=True)
class ProviderResponse:
    provider_id: str
    contract_version: str
    variants: tuple = ()  # of ProviderVariant
    complete: bool = False
    evidence_refs: tuple = ()


@dataclass(frozen=True)
class K13Decision:
    outcome: str
    reasons: tuple = ()
    missing_variants: tuple = ()
    extra_variants: tuple = ()


def _constraint_map(constraints):
    """name -> value, or None on duplicate names / malformed entries."""
    result = {}
    for item in constraints:
        if type(item) is not Constraint:
            return None
        if not item.name or item.name in result:
            return None
        result[item.name] = item.value
    return result


def _contract_problems(contract):
    problems = []
    if type(contract) is not K13Contract:
        return ["contract type required"]
    if not contract.contract_version:
        problems.append("contract version required")
    seen = []
    for req in contract.required:
        if type(req) is not VariantRequirement or not req.variant_id:
            problems.append("malformed variant requirement")
            continue
        if req.variant_id in seen:
            problems.append("duplicate required variant: " + req.variant_id)
        seen.append(req.variant_id)
        if _constraint_map(req.constraints) is None:
            problems.append("malformed constraints for: " + req.variant_id)
    return problems


def evaluate_k13(contract, response):
    """Evaluate a provider response under the proposed MATCH contract.

    MATCH requires: compatible contract version, a complete response,
    every required variant present with every required constraint
    satisfied, no extra variants unless allowed, no unknown
    constraints, and evidence references when the contract requires
    them. Incomplete or ambiguous input is INCONCLUSIVE, never MATCH.
    A complete response that contradicts the contract is MISMATCH.
    """
    problems = _contract_problems(contract)
    if problems:
        raise ValueError("invalid K13 contract: " + "; ".join(problems))
    if type(response) is not ProviderResponse:
        raise TypeError("ProviderResponse required")
    if not contract.required:
        return K13Decision(INCONCLUSIVE,
                           ("empty required set cannot prove MATCH",))
    if not response.provider_id:
        return K13Decision(INCONCLUSIVE, ("provider identity absent",))
    if response.contract_version != contract.contract_version:
        return K13Decision(MISMATCH, ("contract version incompatible",))
    if contract.require_evidence and not response.evidence_refs:
        return K13Decision(INCONCLUSIVE, ("evidence references absent",))

    offered = {}
    for variant in response.variants:
        if type(variant) is not ProviderVariant or not variant.variant_id:
            return K13Decision(INCONCLUSIVE, ("malformed provider variant",))
        if variant.variant_id in offered:
            return K13Decision(
                INCONCLUSIVE,
                ("duplicate provider variant: " + variant.variant_id,))
        offered[variant.variant_id] = variant

    required_ids = [req.variant_id for req in contract.required]
    missing = tuple(sorted(v for v in required_ids if v not in offered))
    extra = tuple(sorted(v for v in offered if v not in required_ids))
    reasons = []
    inconclusive = False

    if missing:
        reasons.append("required variants missing: " + ", ".join(missing))
        if not response.complete:
            inconclusive = True
    if extra and not contract.allow_extra_variants:
        reasons.append("extra variants not allowed: " + ", ".join(extra))

    for req in contract.required:
        variant = offered.get(req.variant_id)
        if variant is None:
            continue
        want = _constraint_map(req.constraints)
        have = _constraint_map(variant.constraints)
        if have is None:
            reasons.append("malformed constraints offered for: "
                           + req.variant_id)
            inconclusive = True
            continue
        for name in sorted(want):
            if name not in have:
                reasons.append("constraint absent: " + req.variant_id
                               + "/" + name)
                if not response.complete:
                    inconclusive = True
            elif have[name] != want[name]:
                reasons.append("constraint unsatisfied: " + req.variant_id
                               + "/" + name)
        for name in sorted(have):
            if name not in want:
                reasons.append("unknown constraint: " + req.variant_id
                               + "/" + name)
                inconclusive = True

    if not response.complete and not reasons:
        reasons.append("response not marked complete")
        inconclusive = True
    if not reasons:
        return K13Decision(MATCH, (), missing, extra)
    if inconclusive:
        return K13Decision(INCONCLUSIVE, tuple(reasons), missing, extra)
    return K13Decision(MISMATCH, tuple(reasons), missing, extra)


# Conformance matrix: every semantic choice above has a named case.
K13_CONFORMANCE_CASES = (
    "exact-match", "empty-required-set", "provider-identity-absent",
    "version-incompatible", "evidence-absent", "duplicate-variant",
    "missing-variant-complete", "missing-variant-incomplete",
    "extra-variant-allowed", "extra-variant-refused",
    "constraint-absent-complete", "constraint-absent-incomplete",
    "constraint-unsatisfied", "unknown-constraint",
    "incomplete-response", "malformed-variant",
)

# ----------------------------------------------------------------- G9

COMPATIBLE = "compatible"
MIGRATABLE = "migratable"
BLOCKED = "blocked"


@dataclass(frozen=True)
class FieldRename:
    old_name: str
    new_name: str


@dataclass(frozen=True)
class MigrationPolicy:
    from_version: str
    to_version: str
    required_fields: tuple = ()
    dropped_fields: tuple = ()
    renames: tuple = ()  # of FieldRename
    allow_unknown_fields: bool = False


@dataclass(frozen=True)
class PolicyRecord:
    record_id: str
    version: str
    fields: tuple = ()  # of Constraint-like (name, value) pairs


@dataclass(frozen=True)
class MigrationEntry:
    record_id: str
    disposition: str  # COMPATIBLE / MIGRATABLE / BLOCKED
    reasons: tuple = ()
    resulting_fields: tuple = ()


@dataclass(frozen=True)
class MigrationReport:
    dry_run: bool
    entries: tuple = ()

    def count(self, disposition):
        total = 0
        for entry in self.entries:
            if entry.disposition == disposition:
                total += 1
        return total


def validate_migration_policy(policy):
    """Fail closed on a self-contradictory policy. Returns problems."""
    if type(policy) is not MigrationPolicy:
        return ["MigrationPolicy required"]
    problems = []
    if not policy.from_version or not policy.to_version:
        problems.append("policy versions required")
    if policy.from_version == policy.to_version:
        problems.append("migration versions must differ")
    required = list(policy.required_fields)
    dropped = list(policy.dropped_fields)
    if len(set(required)) != len(required):
        problems.append("duplicate required field")
    if len(set(dropped)) != len(dropped):
        problems.append("duplicate dropped field")
    for name in dropped:
        if name in required:
            problems.append("field both required and dropped: " + name)
    rename_old = []
    rename_new = []
    for rename in policy.renames:
        if type(rename) is not FieldRename:
            problems.append("malformed rename")
            continue
        if not rename.old_name or not rename.new_name:
            problems.append("rename names required")
        if rename.old_name == rename.new_name:
            problems.append("rename to itself: " + rename.old_name)
        if rename.old_name in rename_old:
            problems.append("duplicate rename source: " + rename.old_name)
        if rename.new_name in rename_new:
            problems.append("duplicate rename target: " + rename.new_name)
        if rename.old_name in dropped:
            problems.append("renamed field also dropped: " + rename.old_name)
        rename_old.append(rename.old_name)
        rename_new.append(rename.new_name)
    return problems


def _record_entry(policy, record, seen_ids):
    if type(record) is not PolicyRecord or not record.record_id:
        return MigrationEntry("", BLOCKED, ("malformed record",))
    if record.record_id in seen_ids:
        return MigrationEntry(record.record_id, BLOCKED,
                              ("duplicate record id",))
    seen_ids.append(record.record_id)
    if record.version not in (policy.from_version, policy.to_version):
        return MigrationEntry(record.record_id, BLOCKED,
                              ("record version outside policy",))
    fields = _constraint_map(record.fields)
    if fields is None:
        return MigrationEntry(record.record_id, BLOCKED,
                              ("malformed or duplicate fields",))
    if record.version == policy.to_version:
        missing = tuple(sorted(n for n in policy.required_fields
                               if n not in fields))
        if missing:
            return MigrationEntry(record.record_id, BLOCKED,
                                  ("required fields missing: "
                                   + ", ".join(missing),))
        return MigrationEntry(record.record_id, COMPATIBLE, (),
                              tuple(sorted(fields)))

    renames = {}
    for rename in policy.renames:
        renames[rename.old_name] = rename.new_name
    known = list(policy.required_fields) + list(policy.dropped_fields)
    known = known + list(renames) + list(renames.values())
    reasons = []
    resulting = {}
    for name in sorted(fields):
        if name in policy.dropped_fields:
            continue
        target = renames.get(name, name)
        if target in resulting:
            reasons.append("rename collision on field: " + target)
            continue
        if name not in known and not policy.allow_unknown_fields:
            reasons.append("unknown field: " + name)
            continue
        resulting[target] = fields[name]
    missing = tuple(sorted(n for n in policy.required_fields
                           if n not in resulting))
    if missing:
        reasons.append("required fields missing after migration: "
                       + ", ".join(missing))
    if reasons:
        return MigrationEntry(record.record_id, BLOCKED, tuple(reasons))
    return MigrationEntry(record.record_id, MIGRATABLE, (),
                          tuple(sorted(resulting)))


def dry_run_migration(policy, records):
    """Dry-run report only. Mutates nothing; authorizes no migration.

    Records already at the target version with every required field
    are compatible; source-version records that survive drops and
    renames with every required field are migratable; everything else
    is blocked with reasons. Applying a migration is a separate,
    owner-authorized step that does not exist in this module.
    """
    problems = validate_migration_policy(policy)
    if problems:
        raise ValueError("invalid migration policy: " + "; ".join(problems))
    seen_ids = []
    entries = tuple(_record_entry(policy, record, seen_ids)
                    for record in records)
    return MigrationReport(True, entries)

# ----------------------------------------------------------------- G6

ENVELOPE_SCHEMA_VERSION = "lbs-envelope-v1"
_HEXDIGITS = "0123456789abcdef"


@dataclass(frozen=True)
class EnvelopeDefinition:
    record_type: str
    schema_version: str = ENVELOPE_SCHEMA_VERSION
    required_fields: tuple = ()
    optional_fields: tuple = ()
    source_ref_required: bool = True
    policy_ref_required: bool = True
    signature_ref_required: bool = True


# Successor envelope shape. Historical envelope families stay
# historical-only; these definitions invent no successor codec and
# claim no producer authority, signing, or recompute.
_HEADER_FIELDS = ("record_type", "schema_version", "producer_namespace",
                  "policy_version", "source_ref", "payload_digest",
                  "issued_at", "signature_ref")
ENVELOPE_DEFINITIONS = (
    EnvelopeDefinition("Stage", required_fields=_HEADER_FIELDS),
    EnvelopeDefinition("Binding", required_fields=_HEADER_FIELDS),
    EnvelopeDefinition("Attempt", required_fields=_HEADER_FIELDS),
    EnvelopeDefinition("Result", required_fields=_HEADER_FIELDS),
    EnvelopeDefinition("Disclosure", required_fields=_HEADER_FIELDS),
    EnvelopeDefinition("RegistryEvent", required_fields=_HEADER_FIELDS),
    EnvelopeDefinition("CompatibilityPolicy",
                       required_fields=_HEADER_FIELDS),
    EnvelopeDefinition("QualificationEvidence",
                       required_fields=_HEADER_FIELDS),
)


@dataclass(frozen=True)
class EnvelopeHeader:
    record_type: str
    schema_version: str
    producer_namespace: str
    policy_version: str
    source_ref: str
    payload_digest: str
    issued_at: int
    signature_ref: str = ""


def envelope_definition(record_type):
    for definition in ENVELOPE_DEFINITIONS:
        if definition.record_type == record_type:
            return definition
    return None


def validate_envelope_definitions(definitions=ENVELOPE_DEFINITIONS):
    problems = []
    seen = []
    for definition in definitions:
        if definition.record_type in seen:
            problems.append("duplicate envelope definition: "
                            + definition.record_type)
        seen.append(definition.record_type)
        if definition.schema_version != ENVELOPE_SCHEMA_VERSION:
            problems.append("unknown envelope schema: "
                            + definition.record_type)
        overlap = [n for n in definition.required_fields
                   if n in definition.optional_fields]
        if overlap:
            problems.append("field both required and optional: "
                            + definition.record_type)
    return problems


def _is_hex_digest(value):
    if type(value) is not str or len(value) != 64:
        return False
    for char in value:
        if char not in _HEXDIGITS:
            return False
    return True


def validate_envelope_header(header):
    """Fail-closed header shape check. Returns problems; empty is shape
    only -- it proves no producer authority, signature, or digest."""
    if type(header) is not EnvelopeHeader:
        return ["EnvelopeHeader required"]
    definition = envelope_definition(header.record_type)
    if definition is None:
        return ["unknown envelope record type: " + header.record_type]
    problems = []
    if header.schema_version != definition.schema_version:
        problems.append("envelope schema version mismatch")
    if not header.producer_namespace:
        problems.append("producer namespace required")
    if definition.policy_ref_required and not header.policy_version:
        problems.append("policy version required")
    if definition.source_ref_required and not header.source_ref:
        problems.append("source reference required")
    if not _is_hex_digest(header.payload_digest):
        problems.append("payload digest must be 64 lowercase hex chars")
    if type(header.issued_at) is not int or header.issued_at < 0:
        problems.append("issued_at must be a non-negative integer")
    if definition.signature_ref_required and not header.signature_ref:
        problems.append("signature reference required")
    return problems
