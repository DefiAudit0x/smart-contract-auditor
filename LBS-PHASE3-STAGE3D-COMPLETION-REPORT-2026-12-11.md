# LBS Phase 3 Stage 3D Completion — Continuation Chains

Date: 2026-12-11  
Branch: `feat/w1-lbs-phase3d`  
Base: `0dd24f95bdec9ff11a189c0aab2ebc74fdf6a5f0`

## Implemented contract

`w1/lbs/gates.py` now permits a continuation dispatch to use the durable,
issued initial upload permit as its predecessor. `ProcessingGates.gate` counts
prior dispatches seeded by that upload and writes `chain_index` (initial chain
0, each continuation the next index) and `continuation_of` (the upload permit
seal) to continuation dispatch permits. The same metadata is propagated through
preparation, invocation, acceptance, and release permits. Continuations perform
no upload and consume no additional Admission claim.

The predecessor single-use check remains in `ProcessingGates.gate`: only the
upload permit can seed multiple dispatches. Dispatch, preparation, invocation,
acceptance, and release predecessors remain single-use; invocation consumption
also remains once-only. The predecessor chain order is enforced, downstream
permits must match exact stage and envelope, and acceptance still requires the
invocation-use record.

Each dispatch calls the existing `StageConsent.fresh_retry` and allocates a
fresh `AttemptID` and `DispatchID` via `EventLog.allocate`. `StageConsent.current`
continues to reject missing, denied, withdrawn, or expired stage grants; its
existing `fresh_retry` method rejects a consent reference previously used by a
dispatch. Release still requires separate current release consent.

`ProcessingGates._current` now accepts `check_consent`. For a continuation
dispatch only, predecessor validation omits currency of the upload chain's
original consent because the dispatch's own fresh current grant authorizes that
chain. `_current` still verifies permit issuance/durability, time, deployed and
current spec, current Admission and ticket decision, Run, endpoint identity,
and the live fence/lease/revocation/drift state. Initial dispatches and every
other boundary retain the consent-currency check. Gate entry continues to
verify the current Admission and ticket decision, Run, exact scope and fixed
stage roster; `StageConsent._base` rejects stage, scope, or profile changes that
require a new Run. Gate decisions/refusals remain signed append-only events.

The eight contract rules are enforced as follows:

1. `ProcessingGates.gate` permits only the upload permit to seed multiple
   dispatches; every other predecessor is rejected after its first use.
2. The continuation dispatch path calls `EventLog.allocate` for fresh
   `AttemptID` and `DispatchID` values.
3. `StageConsent.fresh_retry` is called for every dispatch, requiring a fresh
   signed stage grant for a retry or second stage.
4. `gate` records `continuation_of` and `chain_index` on dispatch and copies
   them to all downstream permits; the initial dispatch has index zero.
5. `ProcessingGates._current(..., check_consent=False)` is used only for a
   continuation's upload predecessor. It still performs durability, expiry,
   Admission/ticket, identity, spec, endpoint, and live-fence checks.
6. `StageConsent._base` and the Admission checks in `gate` preserve roster,
   scope, profile, Run, and Admission binding; changes fail with `NEW Run`.
7. `gate`, `consume_invocation`, and `isolation.model_access` retain ordered
   predecessor, exact-envelope, single-use invocation, consumed-invocation,
   separate-release-consent, and signed-event checks.
8. `StageConsent.stopped` is consulted by `current` and `decide`, so emergency
   stop and Run end prevent new initial or continuation dispatches and further
   work.

## Tests added

The new `ContinuationTests` methods in `tests/test_lbs_stage3d.py` are:

- `test_second_stage_completes_under_one_admission_with_fresh_ids_and_chain_index`
- `test_same_run_retry_completes_with_new_signed_grant_and_never_reuses_ids`
- `test_continuation_rejects_used_consent_via_fresh_retry`
- `test_continuation_rejects_stage_without_current_fresh_consent`
- `test_dispatch_and_preparation_predecessors_remain_single_use`
- `test_continuation_rejects_stage_scope_or_profile_change_requiring_new_run`
- `test_emergency_stop_blocks_continuation_dispatch_and_active_chain`
- `test_continuation_uses_own_consent_after_original_upload_grant_withdrawal`
- `test_initial_dispatch_still_requires_original_upload_consent_current`
- `test_continuation_rechecks_upload_durability_and_live_fence`
- `test_continuation_requires_its_own_exact_stage_envelope_and_consumed_invocation`

The existing `GateTests.test_missing_or_reordered_predecessors_fail_every_boundary`
also now verifies that a reused upload predecessor reaches the freshness check
and is rejected because its original grant was already used. The second-stage
test counts one upload, verifies no receiver call during continuation, checks the
full five-boundary chain and distinct allocated IDs. The retry test completes a
freshly authorized same-stage continuation and checks the attempts and dispatch
IDs across chains are all distinct. Negative tests assert the named refusal
condition and unchanged permit history where applicable.

## Verification

- Stage 3D: **43 tests, 144 subtests, 0 failures** (`unittest`
  output: `Ran 43 tests in 289.628s`, `OK`).
- All LBS stage tests: **301 tests, all OK** outside the restricted sandbox
  (`Ran 301 tests in 331.005s`, `OK`). The restricted sandbox attempt had the
  six documented seccomp-probe failures across four Stage 3A methods because
  sandbox policy blocked operations before worker confinement; the unrestricted
  rerun passed.
- Python 3.10 AST parse: **passed** for `w1/lbs/gates.py` and
  `tests/test_lbs_stage3d.py` using `feature_version=(3, 10)`.
- Git status/file-scope check: no tracked file is modified. The only files
  changed by this round are `w1/lbs/gates.py`, `tests/test_lbs_stage3d.py`, and
  this report; the repository also contains pre-existing untracked Stage 3D
  artifacts from the implementation round.

All eight continuation-chain requirements were implemented and verified. No
required continuation-chain item remains unimplemented. The open deployment,
transport, authority, and integration items below are explicitly outside this
round's implementation boundary.

## Open boundaries

The stronger change-1 physical-transfer-after-anchor transport ordering remains
open. Atomic local custody and anchored visibility do not establish that stronger
contract; it requires a trusted transactional transport adapter and owner review.
Real owner key/principal/authority provisioning, independent anchor
infrastructure and custody, and live service installation remain open. W1
wiring and Muse's Q6 re-check remain pending. REV1 is not amended. This work
does not provide production service installation, production transport, or W1
runtime integration. The required continuation-chain behavior was implemented
in the gate and covered by the tests listed above.
