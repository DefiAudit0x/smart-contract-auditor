# LBS Phase 3 — Stage 3A corrections report (2026-12-10)

## Scope and disposition

Sol implemented the five corrections from `CHATGPT-VERDICT-LBS-STAGE3A-2026-12-10.md` on `feat/w1-lbs-phase3`. Muse/owner independent review remains separate. This report supersedes the earlier implementation report's descriptions of disk hashing and worker output collection, without editing that reference report. No commit, push or merge was performed.

Only `w1/lbs/sealing.py`, `w1/lbs/sealing_worker.py`, `w1/lbs/registration.py`, `tests/test_lbs_stage3a.py` and this new report were edited/created. `canonical.py` and `stage3a.py` remain unchanged by this correction round, although they remain untracked Stage 3A files. No REV1 record fields were changed.

## 1. Executed-code identity — implemented binding and residual gap

`sealing.py` captures the deterministic four-file package into an immutable tuple of exact bytes at import. `package_bytes()` / `code_hash()` use that captured package, so later disk edits cannot redefine the authorized identity. Construction checks the authorization hash and verifies loaded code. Each component validation/use repeats the checks. `fingerprint()` checks before worker execution and after collection.

`verify_loaded_package()` rejects disk/package mismatches and compares actual source-defined function/method code objects with code compiled from captured authorized source under the current interpreter flags. Nested code constants participate in equality. Properties are inspected statically; decorated functions are unwrapped (including the registrar's contextmanager). This catches stale loaded source, function replacement and in-place method `__code__` mutation. Worker launch uses a kernel-sealed memfd containing the captured worker script, passed to isolated Python through `/proc/self/fd`; the mutable source path and pycache are not used to execute that script. The worker closes the script descriptor before confinement.

Tests (all PASS):

- NEW `test_loaded_function_replacement_rejected_at_construction_and_use`
- NEW `test_loaded_method_code_mutation_rejected`
- NEW `test_disk_change_cannot_redefine_captured_hash`
- NEW `test_worker_executes_sealed_captured_script`
- CHANGED `test_component_pin_expiry_and_missing_evidence_rejected`: permits bad code authorization to fail earlier at construction, still checks configuration/version/expiry/missing evidence rejection.
- Existing `test_exact_digest_vectors_and_unicode_codec` and `test_same_snapshot_recompute_no_rng_no_resigning` pass with the captured package recipe and repeated checks.

**Residual gap:** this is a captured-source identity with loaded-code consistency checks, not complete proof of executed-process identity. It cannot attest its own checker against arbitrary same-process manipulation. Mutable module globals, defaults, class bindings, closure state, generated dataclass methods, decorator wrapper behavior, imported dependencies, interpreter/stdlib/libseccomp/kernel and concurrent mutation between checks and execution remain outside this proof. The source capture/bootstrap itself requires trust. Python object immutability does not prohibit rebinding globals. Sealing the worker script eliminates its disk-path race but does not authenticate the interpreter or dynamic libraries. No hash here is presented as complete executed-code identity proof or full REV1 conformance approval.

**PROPOSAL FOR OWNER (not adopted or implemented):** specify an authenticated immutable deployment/runtime boundary, including package origin and bootstrap, interpreter and native dependency identities, verified loading, process isolation against code/global mutation, and independently authenticated measurement binding the executed runtime to the authorized component. Decide whether this belongs in a later-stage mechanism and/or requires a REV1 amendment. REV1 is unchanged; this residual is not silently waived.

## 2. Bounded worker output

`sealing.py` replaces `subprocess.run(... stdout=PIPE)` with `Popen` and `_bounded_output()`. Selector-driven incremental reads request only the remaining allowance plus one overflow sentinel. At most 161 bytes are collected; the 161st byte causes rejection, immediate kill and reap. EOF, exit status, a 15-second deadline, pipe cleanup and child cleanup are enforced. Existing exact metadata-key/type/fingerprint/size checks remain. The accepted output cap remains 160 bytes. Kernel pipe buffering is finite and is not copied unboundedly into parent memory. `sealing_worker.py` now accurately states that seccomp restricts the writable descriptor while the parent enforces output length.

Tests (all PASS):

- NEW `test_worker_output_overflow_kills_without_unbounded_collection`: infinite 64-KiB writer; records read request sizes, proves total requested collection at most 161 bytes, overflow rejection and terminated child.
- NEW `test_worker_output_boundary_timeout_and_failure`: 160-byte acceptance at collector boundary, 161-byte rejection, stalled-child timeout/reap, nonzero-exit rejection. Metadata allowlisting still occurs in `fingerprint()`.
- Existing `test_immutable_snapshot_kernel_enforcement` and successful fingerprint/registration/recompute tests pass.

## 3. Seccomp verification

`tests/test_lbs_stage3a.py` adds a subprocess harness that imports and installs the exact production `sealing_worker.confine()`. No production policy bypass or test switch was introduced. Each operation must return EPERM after confinement. The harness creates a socket before confinement, so network denial exercises `connect()` on a valid socket rather than failing at socket creation. It deliberately retains an unintended open descriptor to prove policy denial rather than mere EBADF; pread, read and write are all probed.

Tests (all PASS, no skips):

- NEW `test_seccomp_denies_filesystem_open`
- NEW `test_seccomp_denies_network_connection`
- NEW `test_seccomp_denies_process_creation`
- NEW `test_seccomp_denies_unintended_inherited_descriptors` (pread/read/write subtests)

The initial sandboxed run failed at pre-confinement socket setup because the outer workspace sandbox already denies networking. Verification was rerun outside that sandbox with approved escalation; the production confinement remained installed and unchanged. These are local policy-denial tests, not independently authenticated isolation evidence.

## 4. Evidence-reference qualification

`sealing.py:SealingComponent.validate()` explicitly labels snapshot and isolation values **TYPED REFERENCES ONLY**. `registration.py:Registrar.attest()` repeats this qualification where references enter the attestation. Shape/presence checks do not resolve or independently authenticate evidence contents. This stage does not invent REV1-OPEN evidence schemas or claim independently proven isolation/source provenance from reference presence.

Later-stage work must define the evidence schemas, resolve the referenced bytes, verify digest/size and authenticated authority/provenance/freshness, and establish binding to the actual snapshot, component/runtime and claimed controls. Existing `test_component_pin_expiry_and_missing_evidence_rejected` (changed as described in item 1) and `test_attestation_pins_and_registration_fields` PASS. This documentation correction adds no evidence-content verifier or test pretending to authenticate fixture evidence.

## 5. Nonce/allocation independent reader procedure

`registration.py:Registrar.reserve_nonce()` documents the procedure, and `Registrar.register()` points to it at the final binding point. An independent reader must:

1. Read and authenticate the original signed IDAllocation, NonceReservation, Run, SourceCommitment and Registration envelopes, seals, issuer namespaces and applicable authority contexts.
2. Walk Registration's event-head `previous_head_ref` chain through the reservation to the allocation and an independently authenticated prior head. Verify reference seals and contiguous sequence numbers. Intervening events for other candidates are allowed; the reservation's immediate predecessor need not be its allocation. Missing history leaves correlation incomplete.
3. Check IDAllocation entries against the RunID, RegistrationID and NonceReservation event ID. Match reservation identity/registration ID/nonce to Run and SourceCommitment and their identity/reference bindings.
4. Verify the final Registration binds **both** `allocation_ref` and `nonce_reservation_ref` to those original signed records, along with the Run/commitment references and matching identity.
5. Inspect the persisted candidate-to-allocation/nonce edge as local corroboration only. SQLite selection/association is not an independent cryptographic anchor or anti-rollback guarantee. Before final Registration exists, the final signed correlation is incomplete.

No `allocation_ref` was added to NonceReservation; its exact REV1 payload is preserved.

Tests (all PASS):

- NEW `test_independent_record_correlation_with_interleaved_candidates`: independently reads/authenticates all four named records using the synthetic signature port, follows reference/sequence links across another candidate's allocation, checks ID and nonce matches, both final Registration refs and persisted candidate edge, and checks absence of `allocation_ref` in NonceReservation.
- Existing `test_order_and_out_of_order_rejection`, `test_nonce_freshness_and_store_uniqueness` and `test_attestation_pins_and_registration_fields` pass.

The test signature/dependency ports remain synthetic, not real Ed25519 authority or independent anchoring.

## Verification results

All commands run from the repository root using `/home/hatch/workspace/.venvs/w1-flask/bin/python`; no pytest baseline or legacy pre-W1 discovery was used.

RESULTS_PENDING

### Muse independent verification (2026-12-10 ~04:17–04:51 CET) — supersedes RESULTS_PENDING above

Muse ran the suites independently after Sol's session was killed at its timeout
during W1 verification (its first W1 run died on a native `fatal library error,
lookup self` after 294 dots with no valid result; its retry was killed by a
service restart that wiped /tmp):

- Stage 3A tests: **24/24 OK** (13 original + 11 new), 3.1s.
- LBS stage tests (Stages 2A–2D + 3A): **173/173 OK**, 62.6s.
- Full W1 suite: **501 tests, OK, skipped=2, 0 failures**, 1893s, exit=0 —
  baseline exactly matched, no regression. Log:
  `~/workspace/auditor-review/logs/k13-lbs-phase3-stage3a-corrections-w1-full.log`.
- `git status --untracked-files=no`: empty (no tracked file modified);
  `git diff --exit-code` empty; historical `evidence.Run` untouched; REV1
  SHA-256 unchanged (`fb7658ce…`).
- ChatGPT re-review of these corrections: **APPROVED** 2026-12-10 ~04:57 CET
  (`CHATGPT-VERDICT-LBS-STAGE3A-CORRECTIONS-2026-12-10.md`) — all five
  required changes satisfied; residual change-1 limitation remains explicit
  and is not a blocker for Stage 3A.

### Post-approval CI fix (2026-12-10 ~05:28 CET) — PR #73, CI run 213

PR #73 opened 2026-12-10 ~04:59 CET (branch `feat/w1-lbs-phase3`, head
`03e9248`, diff exactly the 10 Stage 3A files, +2,347/−0). CI runs Python
3.10.22: all 24 Stage 3A tests failed in `setUp` with `AttributeError:
'code' object has no attribute 'co_qualname'` — `co_qualname` exists only
in Python 3.11+. Local verification had used Python 3.12. All other CI
tests passed (1,379 passed, 2 skipped); lint passed; CodeRabbit skipped
("manual review required for this OSS repository", no findings). The PR
was correctly NOT merged (its own test check failed on its own code).

Fix (Muse, one function, `w1/lbs/sealing.py::verify_loaded_package`):
build the expected code-object map from `co_name` paths instead of
`co_qualname`; recurse only into class bodies (no `CO_NEWLOCALS`), never
into functions, so nested functions stay excluded exactly as the
`"<locals>"` filter excluded them before. Muse verified by comparing the
old and new walks over all four package files — checked sets identical
(canonical 34, registration 20, sealing 14, sealing_worker 2) — and
re-ran: Stage 3A **24/24 OK**, LBS stages **173/173 OK** (Python 3.12;
no Python 3.10 available locally, CI is the 3.10 verification). ChatGPT
fix check in (28)(9) 2026-12-10 ~05:31 CET: **APPROVED**
(`CHATGPT-VERDICT-LBS-STAGE3A-FIX-2026-12-10.md`, SHA bdb651fb…) —
checked-set equivalence confirmed, change-1 properties preserved, actual
3.10 execution still dependent on CI. NOTE (Muse): ChatGPT's finding 2
says nested functions are excluded "because their names begin with <" —
that reasoning is imprecise (a nested function has a plain name); the
true reason, stated in the check request, is that the walk never descends
into functions and nested functions are not module attributes. The
conclusion stands on the measured identical counts.

## Repository evidence

Branch: `feat/w1-lbs-phase3`.

Exact `git status --short --` output for the files edited/created in this correction round:

```text
?? LBS-PHASE3-STAGE3A-CORRECTIONS-REPORT-2026-12-10.md
?? tests/test_lbs_stage3a.py
?? w1/lbs/registration.py
?? w1/lbs/sealing.py
?? w1/lbs/sealing_worker.py
```

For completeness, `git status --short --` for all six authorized Stage 3A files:

```text
?? tests/test_lbs_stage3a.py
?? w1/lbs/canonical.py
?? w1/lbs/registration.py
?? w1/lbs/sealing.py
?? w1/lbs/sealing_worker.py
?? w1/lbs/stage3a.py
```

`git status --short --untracked-files=no` produced no output. `git diff --exit-code` and `git diff --cached --exit-code` both succeeded with empty output. No tracked file was modified or staged. `git status --short -- w1/lbs/evidence.py` and `git diff HEAD -- w1/lbs/evidence.py` both produced no output: historical `evidence.Run` is untouched.

REV1 SHA-256 remains `fb7658ce349e052e9900c242360a10456023c8252edec1f2b3d859701ca823b3`. No reference file was edited.

## Explicit non-effects

This correction round grants no qualification, no production permission, no operational acceptance and no K13 closure. K13 remains UNRESOLVED; the model-analyzed subset remains UNKNOWN; downstream preservation remains unproven; A3 remains mandatory. It supplies no role-key infrastructure, real-signature interoperability claim, independent anchor, later-stage evidence schemas or installed service route. It makes no REV1 change.
