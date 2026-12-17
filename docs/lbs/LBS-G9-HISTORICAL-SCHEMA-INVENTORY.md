# LBS G9 historical schema/byte inventory — DRAFT

> **DRAFT — UNSIGNED — NOT ADOPTED.** This inventory is an unsigned
> preparation artifact. It claims no owner approval, no signature, and no
> policy in effect. **Q6 remains GATE FAIL. G8 and G9 remain OPEN** until
> the owner actually reviews and signs the corresponding records.

Base commit (generation source): `7f27ea3c5de3ae3565c38ccc8a78dd2442759f40`
(short `7f27ea3`, merge of PR #89), the deployed commit at preparation time.
Generated from repository code at that commit only. No deployed-instance
database was read to build this inventory (see "Not determinable" below).

## Generation method (reproducible, code-only)

All counts below were derived mechanically from the source tree at the base
commit, with no instance/B2/service access:

1. **Class census (AST):** parsed each defining module with Python `ast`
   (`ast.ClassDef` walk) and counted classes by base class. This yields the
   type lists and counts in Tables A, C and D.
2. **Version constants (regex):** matched module-level
   `NAME = '<value>'` assignments for `VERSION`/`STANDARD`/`BOUNDARY`/
   `PROFILE`/`VARIANT` names in the defining files.
3. **Tuple censuses (regex):** extracted the literal tuples
   `EVENT_TYPES`, `LEDGER_RECORD_TYPES`, and `GATES` and counted elements.
4. **Event-type call sites (regex):** counted `.append('<type>')` /
   `.events('<type>')` string literals across `w1/lbs/*.py`.
5. **File sizes:** `st_size` (bytes) of each defining `.py` file.

Per-record *encoded byte sizes* are **not determinable from code alone**:
they depend on the field values of each instance, and no canonical example
instances with fixed sizes exist in the repo. No per-record byte size is
invented anywhere in this inventory. Deployed-instance byte/record counts
were likewise **not** derived (the instance directory is service-owned
state, not repo code); they are out of scope for this code-only inventory.

## Table A — Legacy v1 evidence record types (`w1/lbs/evidence.py`)

Schema identifiers (module constants, `evidence.py:15-20`):
`STANDARD = 'LBS-1.0.0'`, `BOUNDARY = 'loopback-http-submission-v1'`,
`SCHEMA_VERSION = 'lbs-schema-v1'`, `EVIDENCE_VERSION = 'lbs-evidence-v1'`,
`VERIFIER_VERSION = 'lbs-stage2a-v1'`.

Canonical encoding for every type in this table: canonical JSON via
`evidence.py` `_canonical` (line 42), under `lbs-schema-v1`.
AST census: **13 classes** in `evidence.py` (12 `Record` subclasses + the
`Record` base), file size **13,093 bytes / 366 lines** (derived by method
step 5). Per-type encoded size: **n/d** (not determinable from code; see
method note).

| Type | Defining file:line | Disposition |
|---|---|---|
| `Record` (base) | `w1/lbs/evidence.py:64` | historical-only |
| `Snapshot` | `w1/lbs/evidence.py:119` | historical-only (embeds `source_bytes`, line 121) |
| `Run` | `w1/lbs/evidence.py:125` | historical-only |
| `Stage` | `w1/lbs/evidence.py:137` | historical-only |
| `Binding` | `w1/lbs/evidence.py:151` | historical-only |
| `ObserverAuthority` | `w1/lbs/evidence.py:157` | historical-only |
| `Deployment` | `w1/lbs/evidence.py:171` | historical-only |
| `Connection` | `w1/lbs/evidence.py:198` | historical-only |
| `HistoryEvent` | `w1/lbs/evidence.py:227` | historical-only |
| `Result` | `w1/lbs/evidence.py:253` | historical-only |
| `RoundTripProof` | `w1/lbs/evidence.py:284` | historical-only |
| `Submission` | `w1/lbs/evidence.py:295` | historical-only |
| `Attempt` | `w1/lbs/evidence.py:342` | historical-only |

Note: `Run` here (legacy `lbs-schema-v1`) is a **different type** from the
successor-design `Run` in `canonical.py` (Table D). Same name, different
schema; neither decodes as the other.

## Table B — Installed-instance artifacts

| Artifact | Identifier | Defining file | Disposition |
|---|---|---|---|
| Instance bundle version | `BUNDLE_VERSION = 'lbs-local-instance/v1'` (`instance.py:33`) | `w1/lbs/instance.py` | historical-only (persisted bundles retain this version) |
| Instance profile | `PROFILE = 'lbs-local-instance'` (`instance.py:32`) | `w1/lbs/instance.py` | historical-only |
| Bundle field set | exactly **13 fields**: version, profile, service, context, root_public_key, root_fingerprint, policy_digest, role_history, run, scope, terms, initial_heads, ollama (derived: element count of the `set(bundle)` literal, `instance.py:201-204`) | `w1/lbs/instance.py` | historical-only |
| Policy digest | `POLICY_DIGEST = sha256(POLICY_TEXT)` derivation (`instance.py:34-40`) | `w1/lbs/instance.py` | historical-only |
| Service spec version | `spec_version` default `'lbs-installed-service/v1'` (`service.py`, `ServiceConfig`) | `w1/lbs/service.py` | historical-only for pinned instances |
| Service variant | `VARIANT = 'single-sol'` (`service_spec.py:13`) | `w1/lbs/service_spec.py` | historical-only |
| Component pins | `COMPONENTS` = `w1.lbs.service`, `w1.lbs.gates`, `w1.lbs`, `w1.lbs.service_spec` (4 modules) | `w1/lbs/service.py:56` | historical-only |
| Gate set | `GATES` = upload, dispatch, preparation, invocation, acceptance, release (**6**, derived tuple count) | `w1/lbs/service_spec.py:12` | historical-only |

Defining-file sizes (method step 5): `instance.py` 11,786 bytes/293 lines;
`service.py` 10,947 bytes/234 lines; `service_spec.py` 5,725 bytes/142 lines;
`provision_instance.py` 10,409 bytes/214 lines. Per-bundle encoded sizes:
**n/d** (depend on bundle field values; not in repo).

## Table C — Ledger and event record types

| Family | Types (derived count) | Defining file | Encoding / version | Disposition |
|---|---|---|---|---|
| Live-instance ledger grants | `ProcessingEvent`, `IDAllocation` (**2**) — `LEDGER_RECORD_TYPES` | `w1/lbs/instance.py:41` | instance ledger canonical records | historical-only |
| Appended/event-queried record-type strings across `w1/lbs/*.py` | **9 distinct**: emergency-stop (1 call site), gate-permit (3), gate-refusal (1), invocation-use (3), run-end (1), runtime-boundary (3), spec-supersession (2), stage-consent (1), transport-handoff (2) — call-site counts derived by method step 4 | `w1/lbs/*.py` (multiple) | per-module canonical records | historical-only |
| Spec supersession events | `spec-supersession` appends new/old digest+version (`service_spec.py:136-142`) | `w1/lbs/service_spec.py` | `lbs-installed-service/v*` chain | historical-only |

Call-site counts above count **code occurrences**, not deployed records.
Actual deployed record counts/bytes are **n/d** from code (see method note).

## Table D — Successor-design types (NOT historical-deployed)

Listed only to prevent confusion with Table A. These are the
`lbs-consolidated-design-v1` types of `LBS-CONSOLIDATED-SPEC-REV2-2026-12-11.md`
(design-only, NOT ADOPTED — spec line 6). AST census: **24 classes** in
`w1/lbs/canonical.py` (22 `Value` subclasses + `Value` + `SignedRecord`),
file size **22,621 bytes / 615 lines**.

`Value`, `IDRef`, `SealRef`, `BlobRef`, `RunIdentity`, `DeclaredArtifact`,
`Region`, `Reason`, `DutyTerms`, `Obligation`, `StagePlan`, `PreworkTerms`,
`Scope`, `Allocation`, `IDAllocation`, `NonceReservation`, `SourceCommitment`,
`Run`, `SealingComponentAuthorization`, `IdentityAttestation`, `Registration`,
`RecomputeCheck`, `SignedRecord`, `SigningContext`.

`EVENT_TYPES` (successor event union, `canonical.py`):
`IDAllocation`, `NonceReservation`, `SealingComponentAuthorization`,
`Registration` (**4**). `SCHEMA_VERSION = 'lbs-consolidated-design-v1'`
(`canonical.py`). Disposition: **design-only successor; not historical,
not deployed semantics, not adopted.**

Other defining-file sizes (method step 5): `recovery.py` 20,385 bytes/365
lines; `registry.py` (LBS registry helpers) 9,106 bytes/174 lines;
`boundary.py` 4,636 bytes/79 lines.

## Not determinable from repo code (explicitly not invented)

- Per-record encoded byte sizes for any type (value-dependent; no fixed
  example instances in repo).
- Deployed-instance record counts or byte totals (service-owned state;
  deliberately not read for this inventory).
- Historical byte counts on any external store (no repo artifact records
  them; deriving them would require B2/instance reads, out of scope here).

## Status

DRAFT — UNSIGNED. Q6 remains GATE FAIL. G9 remains OPEN pending owner
review/signature of the companion draft CompatibilityPolicy and this
inventory. No migration is authorized or described as in effect by
this document.
