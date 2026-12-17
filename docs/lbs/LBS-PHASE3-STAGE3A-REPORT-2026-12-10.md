# LBS Phase 3 — Stage 3A report (2026-12-10)

## Disposition and scope

This is the separately authorized Stage 3A implementation only. The operative
status remains **REQUEST MORE EVIDENCE — DO NOT QUALIFY**. W1 semantics are
unchanged; K13 remains UNRESOLVED, the model-analyzed subset remains UNKNOWN,
actual downstream preservation is unproven, and A3 remains mandatory. This
code creates no qualification, production permission, operational acceptance,
K13 closure, key material, independent anchor, or installed service route.

The adopted reference is REV1, SHA-256
`fb7658ce349e052e9900c242360a10456023c8252edec1f2b3d859701ca823b3`.

## Files

- `w1/lbs/canonical.py` — closed Stage 3A value records, exact field sets,
  strict canonical UTF-8 JSON, typed references, source-byte and BlobRef
  domain-separated SHA-256 recipes, signature/seal preimages, and strict
  signed-envelope readback. It is separate from historical `evidence.Run`.
- `w1/lbs/registration.py` — transactional local reservation store and
  `Registrar`. It allocates namespaced RunID/RegistrationID values without a
  caller RunID parameter, records IDAllocation and NonceReservation events,
  persists a single construction state machine, and seals one canonical Run.
- `w1/lbs/sealing.py` — pinned component identity/configuration and an
  immutable memfd snapshot capability. It exposes only fingerprint/size and
  declared metadata to the registrar.
- `w1/lbs/sealing_worker.py` — isolated worker used by the component. The
  worker has an empty environment, no standard input/error, a bounded source
  descriptor, a metadata-only output, and a default-deny seccomp policy.
- `w1/lbs/stage3a.py` — additive public re-export surface.
- `tests/test_lbs_stage3a.py` — synthetic fixtures using a deterministic
  signature port; they do not create or appoint real authority keys.

No tracked existing file was modified.

## REV1 portions implemented

The implementation covers the closed Q2 core in REV1 §§2.1–2.3, §2.2's
Stage 3A construction sequence, §4.1's component input/output contract, and
the canonical recipes in §10.1–10.2 as far as this stage's closed record set
allows:

- Registration carries the exact REV1 registration identity, allocation,
  nonce, canonical Run, commitment, Scope, source-holder, sealing-party,
  component/version/code/configuration, authority and attestation references.
- Run carries `registration_id_ref`; the historical `evidence.Run` and its
  mandatory `admission_ref` were not changed.
- The registrar allocates namespaced IDs and rejects foreign or caller-chosen
  IDs. IDs and nonce reservations are burned on failure; SQLite uniqueness
  rejects nonce reuse. NonceReservation is a separate signed event after
  allocation and before commitment, with fresh 32-byte CSPRNG data.
- SourceCommitment contains only identity, snapshot identifier, Scope and
  declared artifact metadata. Raw source octets never enter commitment, Run,
  attestation, or Registration records. Fingerprinting is exactly
  `SHA256(UTF8("LBS-CONSOLIDATED-DRAFT/v1/source-bytes") || 0x00 ||
  uint64be(len(b)) || b)`.
- The component pins exact package/config hashes, version, operations,
  immutable snapshot identity and isolation evidence. Recompute uses the same
  pinned component, same sealed snapshot and recorded nonce/IDs, and does not
  draw randomness or issue replacement signatures.
- Construction states fail closed on out-of-order calls. Direct value-record
  issuance for the ordered records requires the registrar's private construction
  capability. Registration is emitted only after attestation.

## Tests and validation

- Stage 3A: **13 passed**, `pytest tests/test_lbs_stage3a.py -q`.
- Full W1 suite baseline from the existing Stage 2D validation log:
  **501 tests, OK, skipped=2, 0 failures**. A post-change full W1 rerun was
  started with the same offline runner; the runner terminated during the long
  `test_w1_*.py` discovery run before producing a final count (the failure was
  in the test runner process, not an assertion). The unchanged W1 test files
  and production modules were not modified. This is recorded rather than
  presented as a new passing run.
- Syntax validation: `py_compile` passed for all Stage 3A modules and tests.

The test fixture also checks distinctive marker bytes and their hex encoding,
nonce freshness and SQLite uniqueness, ID namespace separation, caller RunID
rejection, order transitions and failures, exact digest vectors, strict
unknown-field/version/duplicate-key rejection, component hash/expiry/evidence
pinning, kernel snapshot seals, same-snapshot deterministic recomputation, and
attestation/Registration field bindings.

## Explicitly not built

Stages 3B–3D remain absent: post-Admission protected receiver and exact
source-byte verification; role-key infrastructure; Ed25519 implementation and
key custody; independent storage and anchors; qualification/decision tickets;
trusted provenance producers; consent/stop/retry/recovery; endpoint/service
gates; installed-service wiring; downstream records; and release/delivery.
The local SQLite store is only a Stage 3A reservation/state mechanism and is
not an independent anchor. The signature and dependency interfaces require a
later authorized authority implementation; the tests use synthetic fixtures.

## Deviations and underspecified points

- REV1 specifies Ed25519 envelopes but Stage 3A authorization explicitly
  excludes Ed25519 and role-key infrastructure. Therefore signing is an
  external required port, and no default or unsigned path exists. The test
  double is clearly synthetic and is not an Ed25519 claim.
- REV1 calls for independent durable anchoring; this stage excludes it. The
  local SQLite transaction supplies atomic local ordering and uniqueness only.
- REV1's `NonceReservation` payload has no `allocation_ref` field. The prior
  IDAllocation is represented by the event head plus the registrar's persisted
  candidate edge, without adding an unreviewed field.
- REV1 leaves concrete immutable-snapshot and isolation evidence schemas OPEN.
  The component enforces a local Linux memfd/seccomp boundary and requires
  externally supplied evidence references; it does not manufacture independent
  proof of those controls.
- REV1's exact field tables use signed envelopes for all named records. This
  stage provides the closed Stage 3A record set and strict codec machinery only;
  downstream OPEN record families are rejected by the decoder.

No deviation changes W1 behavior or W1 field meanings.
