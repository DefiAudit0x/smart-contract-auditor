# LBS specification amendments — 2026-12-31

Status: DRAFT — UNSIGNED — NOT ADOPTED — NOT IN EFFECT.
Q6: GATE FAIL / REQUEST MORE EVIDENCE — DO NOT QUALIFY. 0/10 branches,
0/35 steps closed. This document amends nothing by itself; it records
proposed corrections for independent review and separate owner adoption.
The original specification bytes are unchanged:
`LBS-CONSOLIDATED-SPEC-REV2-2026-12-11.md`, SHA-256
`bb6c99f8237a729b48ca0f0bd8333cd49133c5cc217baac37914f9a58673d752`.

## A1. REV2 title

Line 2 of the REV2 file still reads "design-only draft REV1" while the
filename and line 1 say REV2. Correcting the title changes the file
bytes and therefore its SHA-256; any correction must be issued as a new
revision with a newly recorded digest, and reviewer sign-off must bind
that new digest. No sign-off may be carried over from `bb6c99f8...d752`.

## A2. Offline root custody vs section 9

Section 9 describes the root as an owner-controlled protected server
secret file (mode 0600). Settled decision D-ROOT-CUSTODY option A
(2026-12-30) requires the root off-server permanently (paper/offline).
The decision governs; section 9 must be rewritten to offline/air-gapped
custody with short-lived scoped grants issued to the server, and every
server-file root reference removed. No key generation, signing,
transfer, or other key operation is authorized by this amendment.

## A3. LedgerEvent union tagging

For `previous_head_ref: S[LedgerEvent]`, `record_type` carries the
concrete prior event type (for example `NonceReservation`), never the
union name `LedgerEvent`. Decoders must reject `record_type:
"LedgerEvent"` and any type outside the enumerated union members.

## A4. Trusted-clock bound and recovery

A capture reading is admissible only from an authenticated source with
stated uncertainty; uncertainty is charged against freshness. The
maximum accepted uncertainty and maximum future jump must be numeric
policy values, not caller choice. A poisoned future-reading fence is
recovered only by an externally anchored reset record signed under a
scoped grant, naming the poisoned high-water mark; local state edits
never reset the fence. First reading without an external reference
remains untrusted and cannot close G4.

## A5. Consent anti-rollback

Consent grant/deny/withdraw ordering must be anchored externally:
each consent state transition binds the previous externally pinned head
digest, and verifiers reject any snapshot whose head is not the pinned
latest head. Restoring an older snapshot must not revive consent.

## A6. Revocation delivery

Offline-root revocations must reach separated verifiers before the
shortest outstanding grant expires: grants carry expiry, verifiers
fail closed when their revocation view is older than a numeric policy
bound, and revocation records are anchored externally (A5 mechanism).

## A7. K13 nonce binding

Implemented in code (PR #206): K13 contract and response bind
`stage_id`, `subject_id`, and `nonce`; cross-stage replay is MISMATCH,
malformed binding INCONCLUSIVE. The contractual MATCH standard must
require this binding and cannot be weakened locally.

## A8. Leaf schemas status

The section 2.4/10.4 leaf types (AuthorityGrant, ConsentAuthority,
EmergencyAuthority, MigrationAuthority, CompatibilityPolicy,
LedgerEvent, WorkerLease, ModelAccessBlockEvent,
ProviderStopRequestEvent, QualificationEvidence, TrustRules,
ValidityRules, RevocationRules) remain OPEN: no complete field sets or
codecs are defined here. `w1/lbs/closure_schema_registry.json`
enumerates closure-module types/fields/prefixes and lists these leaf
schemas as OPEN; it does not close them. Adoption remains blocked
until each leaf schema is closed and independently reviewed.

## A9. Digests and signatures

Closure digests are SHA-256 over domain-separated canonical framing
(`LBS-CLOSURE/v2/<domain>\0`, length-prefixed parts). Ed25519
verification is available fail-closed via
`w1.lbs.closure_crypto.verify_ed25519` (64-hex public key, 128-hex
signature); the in-repo verifier is pure Python, not constant-time,
and is not production custody. A digest is not a signature.
