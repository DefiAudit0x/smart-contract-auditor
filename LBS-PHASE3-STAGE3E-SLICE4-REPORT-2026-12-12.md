# LBS Phase 3 Stage 3E slice 4 — simulated remote object-lock anchor

Date: 2026-12-12. Base: main 1df2a8f. Owner selection: Backblaze B2,
with a separate bucket/key for LBS. This slice supplies an injected-client
simulation adapter, not a B2 network binding or a deployed anchor.

## Changes and counts

- New w1/lbs/anchor_remote.py: 179 lines. ObjectStore protocol and
  RemoteAnchor implementing persist, confirm, confirm_ledger, initial_head.
- Appended tests/test_lbs_stage3e.py: 279 lines, including an in-memory
  conditional-write/version-retaining/delete-marker store and 20 new tests.
  Stage 3E now contains 51 test methods (31 existing + 20 new).
- This report is new. No existing production files changed. No commits,
  pushes, network calls, dependency installs, keys, or credentials added.

Record keys contain namespace, sequence, record type, and seal digest. Exact
original bytes are stored and read back before publishing the immutable head
object for that sequence. Sequence-zero head is provisioned explicitly from
the supplied pinned base; reopening never provisions or repairs missing state.
Every read validates the namespace's complete record/head chain from that pin.
The latest validated head, rather than historical membership, determines
confirm_ledger. Historical records remain independently confirmable by bytes.

Duplicate/conflicting sequence writes, including exact duplicate persist,
are refused as explicitly requested for slice 4. Use confirm for read-only
verification. This differs from the slice 3 process port's idempotent exact
persist: normal Stage 3D append/replay is supported, but the existing explicit
reconcile path re-persists historical records and is not supported unchanged.
No reconciliation behavior was modified in this new-files/tests-only slice.

All operation exceptions latch the instance closed. Conditional puts require
literal True and exact readback. Unknown outcomes never trigger retry, head
completion, deletion, or other repair. A retained orphan record blocks reopening.
If both objects committed but the head acknowledgement was lost, a fresh
adapter can validate those bytes; the existing Stage 3D durable uncertainty
flag still blocks ledger replay until owner reconciliation. The adapter itself
has no durable incident journal and cannot infer a past lost acknowledgement
from an otherwise complete object chain.

## Verification

- git diff --check: PASS.
- Static inspection/count: 20 added tests, 51 total Stage 3E methods.
- Sol ran 0 tests (Python 3.10 unavailable in its sandbox). Muse
  reran the full Stage 3E suite independently (Python 3.12.3 venv):
  **51 tests, OK**. CI runs Python 3.10.

Tests cover exact bytes/publication order, current versus stale head,
duplicate/conflicting sequences, version retention/delete markers, replayed
head objects, orphan/missing heads, observed-head regression, main ledger
rollback, uncertain record/head writes, no automatic repair, durable Stage 3D
uncertainty after adapter restart, restart continuation, pins/provisioning,
read/list failures, readback drift, literal acknowledgements, forks, tampering,
sequence gaps/previous-head mismatch, and namespace separation.

## Residuals and live-test gate

**Write-once is UNVERIFIED. The live duplicate-write test gates every
write-once claim. Adapter tests cannot discharge that gate.** Before claiming
write-once, live-test the selected Backblaze B2 binding with the actual separate
LBS bucket/key, conditional-write behavior, object-lock/retention settings,
retained versions, delete markers, exact readback, and restart head continuity.
The binding must refuse same-key duplicates/conflicts without replacing or
masking retained originals, including keys with delete markers. Capture actual
provider evidence and owner review. This work performed no live provider test.

The injected store contract requires strongly consistent, complete listings
that include historically retained keys hidden by delete markers. get returns
current exact bytes or None. A simple current-object listing is insufficient:
the future provider binding must implement the version/delete-marker contract.
This contract is an assumption of the simulation, not an established B2 fact.

The adapter detects retained inconsistencies, missing/deleted objects, and
regression from a head observed by the same instance. A new instance pinned
only to sequence zero cannot distinguish a completely concealed coherent suffix
from a legitimate older store. External durable checkpoints or independently
verified provider retention/listing guarantees are required for that threat.
A provider that returns a coherent dishonest view can defeat these checks.

Record/head publication spans two conditional writes and is not atomic.
Use one serialized writer per namespace. A competing writer can leave a fork
or orphan and stop progress; full chain validation fails closed, but distributed
writer coordination and automatic recovery are not supplied. Full-chain reads
also have linear cost and assume a stable, complete provider view during
validation; they are not an atomic distributed snapshot. Client timeouts and
transport behavior belong to the future binding. The adapter verifies canonical
bytes/seals and chain position, while signature/authority checks remain with
the Stage 3D caller.

The adapter alone makes **no independence claim**. Off-host placement,
credential/control separation, provider conditional-write and object-lock
behavior remain deployment/evidence obligations. Q6 remains GATE FAIL;
REQUEST MORE EVIDENCE — DO NOT QUALIFY. K13 is not resolved by simulation.
