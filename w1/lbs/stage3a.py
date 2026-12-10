"""Public additive Stage 3A surface; later stages are intentionally absent."""
from .canonical import (
    SCHEMA_VERSION, CODEC, OPERATIONS, IDRef, SealRef, BlobRef, RunIdentity,
    DeclaredArtifact, Region, Reason, DutyTerms, Obligation, StagePlan,
    PreworkTerms, Scope, Allocation, IDAllocation, NonceReservation,
    SourceCommitment, Run, SealingComponentAuthorization, IdentityAttestation,
    Registration, RecomputeCheck, SignedRecord, SigningContext, canonical_json,
    source_fingerprint, blob_digest, signature_input, seal_digest, read_record,
)
from .registration import Registrar, ReservationStore, ConstructionOrderError
from .sealing import SealingComponent, ImmutableSnapshot, COMPONENT_ID, COMPONENT_VERSION

__all__ = [name for name in globals() if not name.startswith("_")]
