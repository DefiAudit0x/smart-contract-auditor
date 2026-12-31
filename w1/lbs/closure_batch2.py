"""Closure Batch 2: authority, consent fence, producer enforcement.

Local enforcement mechanisms only; no real authority is created:

- G5 scoped grants: an in-memory authority registry with scoped,
  expiring grants, revocation, and root-key rotation with a bounded
  overlap window. It holds no keys, signs nothing, and proves no
  custody. Root custody, real grant issuance and independent review
  remain OPEN-G5. D-ROOT-CUSTODY option A was settled 2026-12-30;
  it authorizes no key/signing operation and closes no step.
- G2 durable consent fence: a monotonic high-water fence whose state
  encodes to checksummed bytes the caller must persist atomically;
  restoring that state after restart keeps rollback rejection, unlike
  the in-process fence in stage_consent. It does not prove a trusted
  clock, coordinate writers, or authenticate consent. Consent
  identity/schema/UI evidence remain OPEN-G2. D-CONSENT-SEMANTICS
  option A was settled 2026-12-30 and closes no step.
- G6 producer enforcement: fail-closed checks that an envelope header
  (Batch 1 shape) comes from a registered, unexpired, unrevoked
  producer scoped to its record type, under the current policy
  version, with a payload digest equal to a caller-recomputed digest.
  When an authority registry is supplied, the producer's registered
  key_version must also be that authority's current root version, or
  its previous root version inside the bounded rotation overlap, so
  a producer registered under a retired root cannot ride on a grant
  issued under a newer root. It verifies no signature and recomputes
  no digest itself. Real
  producer evidence remains OPEN-G6. D-PRODUCERS option A was
  settled 2026-12-30 and closes no step.

G2, G5 and G6 remain OPEN. Q6 remains GATE FAIL / DO NOT QUALIFY.
Passing these local tests closes no gate and no closing step.
"""
from dataclasses import dataclass, replace

from .closure_crypto import sha256_digest, verify_signed_pinned
from .closure_batch1 import validate_envelope_header

ALLOWED = "ALLOWED"
DENIED = "DENIED"


@dataclass(frozen=True)
class Decision:
    outcome: str
    reasons: tuple = ()

    @property
    def allowed(self):
        return self.outcome == ALLOWED


def _is_uint(value):
    return type(value) is int and value >= 0


def _is_name(value):
    return type(value) is str and bool(value) and value == value.strip()


def _unique_names(values):
    if type(values) is not tuple or not values:
        return False
    seen = []
    for value in values:
        if not _is_name(value) or value in seen:
            return False
        seen.append(value)
    return True


# ------------------------------------------------------------------ G5

@dataclass(frozen=True)
class Grant:
    grant_id: str
    subject: str
    scopes: tuple
    issued_at: int
    expires_at: int
    key_version: int
    issuer: str


@dataclass(frozen=True)
class AuthorityRegistry:
    root_version: int = 1
    grants: tuple = ()
    revoked: tuple = ()
    # After rotation, grants under the previous root version stay valid
    # only until this instant (exclusive); None means no overlap.
    overlap_until: object = None
    previous_root_version: object = None


def grant_problems(grant):
    if type(grant) is not Grant:
        return ["Grant required"]
    problems = []
    if not _is_name(grant.grant_id):
        problems.append("grant_id required")
    if not _is_name(grant.subject):
        problems.append("subject required")
    if not _unique_names(grant.scopes):
        problems.append("scopes must be unique non-empty names")
    if not _is_uint(grant.issued_at) or not _is_uint(grant.expires_at):
        problems.append("issued_at/expires_at must be non-negative integers")
    elif not grant.issued_at < grant.expires_at:
        problems.append("grant must expire after issuance")
    if type(grant.key_version) is not int or grant.key_version < 1:
        problems.append("key_version must be a positive integer")
    if not _is_name(grant.issuer):
        problems.append("issuer required")
    return problems


def grant_signed_parts(grant):
    return (grant.grant_id, grant.subject, *grant.scopes, grant.issued_at, grant.expires_at, grant.key_version, grant.issuer) if type(grant) is Grant and type(grant.scopes) is tuple else ()


def issue_grant(registry, grant, *, issuer_public_key=None, issuer_signature=None, require_signed=False, issuer_pinned_public_key=None, issuer_pinned_fingerprint=None):
    """Return a new registry with the grant added, or raise ValueError.
    Issuance under a non-current root version is refused."""
    problems = grant_problems(grant)
    if require_signed or issuer_public_key is not None or issuer_signature is not None or issuer_pinned_public_key is not None or issuer_pinned_fingerprint is not None:
        if not verify_signed_pinned("grant", grant_signed_parts(grant), issuer_public_key, issuer_signature, issuer_pinned_public_key, issuer_pinned_fingerprint):
            problems.append("issuer signature invalid or key not pinned; label/caller key alone insufficient")
    if problems:
        raise ValueError("; ".join(problems))
    if grant.key_version != registry.root_version:
        raise ValueError("grant key_version is not the current root version")
    for existing in registry.grants:
        if existing.grant_id == grant.grant_id:
            raise ValueError("duplicate grant_id")
    if grant.grant_id in registry.revoked:
        raise ValueError("grant_id was revoked and cannot be reissued")
    return replace(registry, grants=registry.grants + (grant,))


def revoke_grant(registry, grant_id):
    if not _is_name(grant_id):
        raise ValueError("grant_id required")
    if grant_id in registry.revoked:
        return registry
    return replace(registry, revoked=registry.revoked + (grant_id,))


def rotate_root(registry, new_version, *, now, overlap_until=None):
    """Rotate to a strictly newer root version. Old-version grants are
    valid only inside the bounded overlap window, if one is given."""
    if type(new_version) is not int or new_version <= registry.root_version:
        raise ValueError("rotation requires a strictly newer root version")
    if not _is_uint(now):
        raise ValueError("now must be a non-negative integer")
    if overlap_until is not None:
        if not _is_uint(overlap_until) or overlap_until <= now:
            raise ValueError("overlap_until must be after now")
    return replace(registry, root_version=new_version,
                   previous_root_version=registry.root_version,
                   overlap_until=overlap_until)


def authorize(registry, subject, scope, now):
    """Fail-closed scoped authorization at instant ``now``."""
    if not _is_name(subject) or not _is_name(scope) or not _is_uint(now):
        return Decision(DENIED, ("invalid authorization request",))
    reasons = []
    for grant in registry.grants:
        if grant.subject != subject or scope not in grant.scopes:
            continue
        if grant.grant_id in registry.revoked:
            reasons.append("grant revoked: " + grant.grant_id)
            continue
        if now < grant.issued_at:
            reasons.append("grant not yet valid: " + grant.grant_id)
            continue
        if now >= grant.expires_at:
            reasons.append("grant expired: " + grant.grant_id)
            continue
        if grant.key_version == registry.root_version:
            return Decision(ALLOWED, ("grant " + grant.grant_id,))
        if (grant.key_version == registry.previous_root_version
                and registry.overlap_until is not None
                and now < registry.overlap_until):
            return Decision(ALLOWED, ("grant " + grant.grant_id
                                      + " in rotation overlap",))
        reasons.append("grant under retired root version: "
                       + grant.grant_id)
    if not reasons:
        reasons.append("no grant for subject and scope")
    return Decision(DENIED, tuple(reasons))


# ------------------------------------------------------------------ G2

_FENCE_MAGIC = "lbs-consent-fence-v1"


def _checksum(text):
    return sha256_digest("consent-fence-state", (text,))


@dataclass
class DurableConsentFence:
    """Monotonic consent time fence with restorable state.

    ``sample`` is gate semantics: a valid nondecreasing sample advances
    the mark even if the caller then denies consent, so an expired
    grant cannot revive by rolling time back. ``check`` plus
    ``commit`` is producer semantics: the mark advances only when the
    caller commits after a successful durable append. The caller must
    persist ``encode_state()`` atomically after every advance; without
    that persistence this is only as durable as the caller makes it.
    """
    high_water: object = None
    sequence: int = 0

    def check(self, now):
        if not _is_uint(now):
            raise ValueError("now must be a non-negative integer")
        if self.high_water is not None and now < self.high_water:
            raise ValueError("consent clock rollback rejected")

    def commit(self, now):
        self.check(now)
        self.high_water = now
        self.sequence += 1
        return self.encode_state()

    def sample(self, now):
        return self.commit(now)

    def encode_state(self):
        mark = "none" if self.high_water is None else f"{self.high_water}"
        body = _FENCE_MAGIC + "|" + mark + "|" + f"{self.sequence}"
        return (body + "|" + f"{_checksum(body)}").encode()

    @classmethod
    def decode_state(cls, raw):
        if type(raw) is not bytes:
            raise ValueError("fence state must be bytes")
        try:
            text = raw.decode()
        except UnicodeDecodeError:
            raise ValueError("fence state is not valid text")
        parts = text.split("|")
        if len(parts) != 4 or parts[0] != _FENCE_MAGIC:
            raise ValueError("unknown fence state format")
        body = "|".join(parts[:3])
        if _checksum(body) != parts[3]:
            raise ValueError("fence state checksum mismatch")
        if parts[1] == "none":
            high_water = None
        elif parts[1].isdigit():
            high_water = _parse_uint(parts[1])
        else:
            raise ValueError("invalid fence high-water mark")
        if not parts[2].isdigit():
            raise ValueError("invalid fence sequence")
        return cls(high_water=high_water, sequence=_parse_uint(parts[2]))


def _parse_uint(text):
    value = 0
    for char in text:
        value = value * 10 + (ord(char) - 48)
    return value


# ------------------------------------------------------------------ G6

@dataclass(frozen=True)
class ProducerRegistration:
    producer_namespace: str
    record_types: tuple
    key_version: int
    registered_at: int
    expires_at: int


@dataclass(frozen=True)
class ProducerRegistry:
    producers: tuple = ()
    revoked: tuple = ()
    current_policy_version: str = ""


def producer_problems(producer):
    if type(producer) is not ProducerRegistration:
        return ["ProducerRegistration required"]
    problems = []
    if not _is_name(producer.producer_namespace):
        problems.append("producer_namespace required")
    if not _unique_names(producer.record_types):
        problems.append("record_types must be unique non-empty names")
    if type(producer.key_version) is not int or producer.key_version < 1:
        problems.append("key_version must be a positive integer")
    if (not _is_uint(producer.registered_at)
            or not _is_uint(producer.expires_at)
            or not producer.registered_at < producer.expires_at):
        problems.append("producer must expire after registration")
    return problems


def register_producer(registry, producer):
    problems = producer_problems(producer)
    if problems:
        raise ValueError(problems[0])
    for existing in registry.producers:
        if existing.producer_namespace == producer.producer_namespace:
            raise ValueError("duplicate producer_namespace")
    if producer.producer_namespace in registry.revoked:
        raise ValueError("producer was revoked and cannot re-register")
    return replace(registry, producers=registry.producers + (producer,))


def revoke_producer(registry, producer_namespace):
    if not _is_name(producer_namespace):
        raise ValueError("producer_namespace required")
    if producer_namespace in registry.revoked:
        return registry
    return replace(registry, revoked=registry.revoked + (producer_namespace,))


def enforce_producer(registry, header, *, now, recomputed_digest,
                     authority=None, required_scope=None):
    """Fail-closed producer enforcement for one envelope header.

    ``recomputed_digest`` is the caller's independent recomputation of
    the payload digest; this function only compares it. When an
    AuthorityRegistry and required_scope are given, the producer
    namespace must also hold a live grant for that scope and the
    producer's registered key_version must be the authority's current
    root version (or its previous root version inside the bounded
    rotation overlap). Without an authority there is no root version
    to bind the producer key_version to, so that check cannot run.
    """
    problems = validate_envelope_header(header)
    if problems:
        return Decision(DENIED, tuple(problems))
    if type(registry) is not ProducerRegistry:
        return Decision(DENIED, ("ProducerRegistry required",))
    if not _is_uint(now):
        return Decision(DENIED, ("now must be a non-negative integer",))
    if header.issued_at > now:
        return Decision(DENIED, ("envelope issued in the future",))
    if not registry.current_policy_version:
        return Decision(DENIED, ("no current policy version configured",))
    if header.policy_version != registry.current_policy_version:
        return Decision(DENIED, ("policy version is not current",))
    if header.payload_digest != recomputed_digest:
        return Decision(DENIED, ("payload digest does not match "
                                 "recomputed digest",))
    if header.producer_namespace in registry.revoked:
        return Decision(DENIED, ("producer revoked",))
    producer = None
    for candidate in registry.producers:
        if (type(candidate) is ProducerRegistration
                and candidate.producer_namespace
                == header.producer_namespace):
            producer = candidate
    if producer is None:
        return Decision(DENIED, ("producer not registered",))
    producer_defects = producer_problems(producer)
    if producer_defects:
        return Decision(DENIED, tuple(producer_defects))
    if header.record_type not in producer.record_types:
        return Decision(DENIED, ("producer not scoped to record type",))
    if now < producer.registered_at:
        return Decision(DENIED, ("producer not yet registered",))
    if now >= producer.expires_at:
        return Decision(DENIED, ("producer registration expired",))
    if header.issued_at < producer.registered_at:
        return Decision(DENIED, ("envelope predates producer registration",))
    if authority is not None or required_scope is not None:
        if authority is None or required_scope is None:
            return Decision(DENIED, ("authority and required_scope "
                                     "must be given together",))
        if type(authority) is not AuthorityRegistry:
            return Decision(DENIED, ("AuthorityRegistry required",))
        if (type(authority.root_version) is not int
                or authority.root_version < 1
                or (authority.previous_root_version is not None
                    and (type(authority.previous_root_version) is not int
                         or authority.previous_root_version < 1))
                or (authority.overlap_until is not None
                    and not _is_uint(authority.overlap_until))):
            return Decision(DENIED, ("authority registry is not "
                                     "consistent",))
        for grant in authority.grants:
            if grant_problems(grant):
                return Decision(DENIED, ("authority registry is not "
                                         "consistent",))
        grant_decision = authorize(authority, header.producer_namespace,
                                   required_scope, now)
        if not grant_decision.allowed:
            return Decision(DENIED, grant_decision.reasons)
        if producer.key_version == authority.root_version:
            pass
        elif (producer.key_version == authority.previous_root_version
                and authority.overlap_until is not None
                and now < authority.overlap_until):
            pass
        else:
            return Decision(
                DENIED,
                ("producer key_version is not the current authority "
                 "root version",))
    return Decision(ALLOWED, ("producer " + header.producer_namespace,))
