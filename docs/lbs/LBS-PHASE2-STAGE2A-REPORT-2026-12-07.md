# LBS Phase 2 — Stage 2A implementation report

Date: 2026-12-07. Scope: offline evidence schema, observer integration, and
outcome/decision model only. This implementation supplies no deployment
qualification, operational acceptance, release grant, or W1/K13 closure.

## Authority and unchanged references

Read the complete design (838 lines), approval record (98 lines), and W1
contract (823 lines). The implementation authority is the Stage 2A user
instruction; design approval alone does not authorize implementation or operation.

Reference SHA-256 identities verified locally:

- Approved LBS design: `96b2b840e5a0ac5d32ec895ab1c5bcf61ed29d169f25721147e392c571ea0bb0`.
- Approval record: `40c2c53310d7ea795e8a8119f106c89fe4928f05a18c5ebdcf5726cf1cc6b8cd`.
- Unchanged W1 contract: `37066ca5794413d9f677e4855996be1c83a974c608fb4fa99871b513264c0205`.

No existing source, test, reference document, W1 module, or registry was edited.
No deletion, commit, push, PR, production run, model invocation, provider call,
or successful network operation was performed.

## New files

| File | Implementation |
|---|---|
| `w1/lbs/__init__.py` | Separate namespace, no activation or application work. |
| `w1/lbs/evidence.py` | Frozen typed records, canonical content SHA-256, recursive integrity and chain validation, exact approved policy binding, implementation version identities, single A3 limitation constant. |
| `w1/lbs/observer.py` | Frozen observer authority holder and offline per-attempt observation assembler; no transport, W1 imports, callbacks, mutable sinks, consent manipulation, or acceptance issuer. |
| `w1/lbs/outcomes.py` | Client-submission binding checks, namespaced stage decisions, integrity-failure diagnostics, six explicit acceptance gates, two-stage run decision model, fail-closed A6 claim rendering. |
| `tests/test_lbs_stage2a.py` | Pure stdlib deterministic synthetic fixtures and 23 tests. |
| `LBS-PHASE2-STAGE2A-REPORT-2026-12-07.md` | This report. |

## Design clauses covered

**A1 evidence structure:** Snapshot, Run, Stage, Binding, Attempt, ObserverAuthority,
Deployment, Connection, Submission, RoundTripProof, Result, and HistoryEvent records
preserve the per-attempt chain. Stage duties and source/context/upstream obligation
references remain attached through the same immutable stage/run/snapshot binding.
Disclosure, pre-work election, selection explanation, retained attempts, and ordered
history are explicit. History supports change, supersession, failure, partial send,
timeout, retry, cancellation, revocation, and re-evaluation, with actor, timestamp,
reason, previous-event, prior-attempt, and invalidated-grant references. Retry
events require retained prior-attempt references; a failed/partial/timed-out send
cannot become a successful retry under the same attempt identity.

Prepared prompt bytes, prepared serialization, and transport-delivered entity bytes
are distinct fields. An unexplained prepared/delivered serialization difference is
rejected. A documented serialization change does not waive strict prepared-prompt
versus decoded delivered-prompt equality. PREPARED capture, missing proof, incomplete
or uncertain send, unsuccessful response, and cache reuse cannot establish verified
submission. Capture identity/method, send evidence and ordering are explicit.

Raw received response bytes and their SHA-256 are preserved separately from stored
extracted result text and its SHA-256. Both bind the delivered entity, stage/attempt,
run/snapshot, and correlated connection. The supported offline check independently
decodes strict UTF-8 JSON, rejects duplicate keys, compares requested model and
non-streaming request shape, verifies prompt equality and extraction, and recomputes
the round-trip proof. This intentionally implements the local binding relation
without importing W1 transport or any W1 evaluator.

Configured URL, requested destination, and actual peer are separate identities.
The schema requires the specified direct loopback endpoint, listener, process,
network namespace, same-host/loopback-only evidence, actual attempt handoff/response
correlation, and disabled proxy/redirect/DNS-alias/fallback controls with evidence.
Deployment requires explicit runtime/configuration, requested tag, resolved manifest,
nonempty full weight-blob digests, complete inventory evidence, tokenizer/template/
adapters/quantization, qualification/envelope, invocation identity and drift controls.
None of these deployment identities or approvals is supplied by production defaults.

Records reject unknown/mixed standards, policy digests, evidence/schema/verifier
versions, invalid references, mutable nested containers, and cross-attempt links.
Integrity verification does not rewrite or re-seal records. Digests authenticate
content identity, not the truth, authority, completeness, or freshness of an assertion.

**A5:** Observer authority explicitly records identity, implementation version/digest,
configuration digest, evidence method, scope, trust basis, approval, and effective/
revocation rules. Observation records bind that authority. The observer accepts only
LBS evidence and returns an immutable LBS Attempt. AST/import and attribute tests
check isolation from W1 evaluators, acceptance, consent, registry, Match, subset, and
preservation writers. No observer authority is inferred from endpoint or model tag.

**A6:** Stage decisions carry standard/boundary/policy/version and immutable evidence
references. Valid supported client bindings yield SUBMISSION_VERIFIED; demonstrable
content conflicts or integrity corruption yield MISMATCH; missing/unsupported proof
yields INCONCLUSIVE. Neither negative decision can yield LBS_ACCEPTED.

Run decisions require both fixed stages plus exactly one gate each for qualification,
context, completion, integrity, governance, and independent acceptance. Each gate is
PASS, FAIL, or UNKNOWN; known results need evidence references. Any missing stage,
failed gate or unknown gate prevents LBS_ACCEPTED. Positive gate values in the tests
are synthetic checklist inputs, not issued acceptance or verified owner decisions.

A6 rendering requires an accepted checklist, immutable per-stage/common-subset,
findings/report and acceptance references, and both stage/attempt identities. It
includes policy, qualification, runtime, model/manifest/complete weights, endpoint,
envelope, `Model-analyzed subset: UNKNOWN`, and the full A3 limitation. Unresolved
references/placeholders fail closed. A3 exists as one code constant and is shared
by records and rendering; a test compares it verbatim with the design. The mandatory
A3 negative W1/K13 statement is retained. No affirmative W1 label is generated.
Rendering is a pure formatter and does not grant permission to publish or release.

## Validation

Interpreter: `/home/hatch/workspace/.venvs/w1-flask/bin/python` (the shell has
`python3`, but no default `python` command). The existing environment provides
Flask for genuine in-process Flask client tests. No dependency installation occurred.

Commands used, with that environment's bin directory prepended to PATH:

```sh
PYTHONPATH=/tmp/lbs-stage2a-offline:$PWD PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -p 'test_lbs_stage2a.py'
PYTHONPATH=/tmp/lbs-stage2a-offline:$PWD PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -p 'test_w1*.py'
```

The external `/tmp/lbs-stage2a-offline/sitecustomize.py` guard clears
OPENROUTER_API_KEY and installs a Python audit hook that raises PermissionError
before `socket.connect`, `socket.getaddrinfo`, `socket.gethostbyname`,
`socket.gethostbyaddr`, `socket.sendto`, `socket.sendmsg`, or `socket.bind` can execute.
The guard counts blocked operations without logging credentials or destinations.
It changes no repository file or W1 test. Fixture transport mocks remain offline.

- **Stage 2A:** 23 tests run; 23 passed, 0 failures, 0 errors, 0 skipped.
  Final execution: 4.220 seconds. Offline guard: 0 blocked network operations.
- **Full W1:** Results to be recorded after the active offline suite completes.

The W1 suite contains an import-time Ollama reachability probe and two real-provider
acceptance tests. The guard prevents the probe from reaching the network and disables
credential-gated real-provider execution. The historical baseline is 501 tests with
1 honest positive Ollama acceptance failure and 1 skipped OpenRouter test; this
report will explicitly distinguish the offline result from that historical baseline.

`git diff --check` and `git diff --exit-code` were clean. Initial untracked files
(the three supplied reference documents and an unrelated historical benchmark JSON)
were left untouched. Only the six deliverable files above were added.

## Deviations and work left for stages 2B–2D

No normative deviation is intended. The necessary validation adjustment is an
external offline network guard: reproducing a real Ollama acceptance failure would
violate this stage's explicit prohibition on production/network/model calls.
Implementation version labels (`lbs-evidence-v1`, `lbs-schema-v1`, `lbs-stage2a-v1`)
identify these code formats only; operational approval of exact versions and
implementation identities remains a separate requirement.

This stage provides structural validation and the supported local JSON/result
binding check, not the complete independent A1 verifier or authority system. Later
stages must independently resolve/read back external evidence references; authenticate
observer approval, qualification and scope; verify effective/revocation intervals,
complete manifest/weight inventories, invocation drift controls, actual connection
attestations and envelope compliance; reconcile original source/context/upstream
regions and the complete first-stage report; and independently establish analytical
completion. A reference or boolean here is not a substitute for those checks.

Also deliberately left for stages 2B–2D are the separate registry and independent
acceptance wiring; submitted-subset mapping and intersection; immutable disclosures;
authenticated pre-work election and final scope/profile release grants; material-change
invalidation and cancellation enforcement; evidence persistence/read-back, retention
and governance; release dependency rechecks and delivery/export integration. No live
transport observer is installed into an application or W1 hook. The observer's scope
is the producer HTTP-client send boundary only; server receipt, parsing, token
admission, actual model input, model-analyzed subset, and weights execution remain
unobserved. Any future real validation, deployment qualification or operation requires
its separate authorization and evidence. W1 semantics and K13 remain unchanged.

## Muse independent verification (2026-12-07)

Sol's run was killed by the 2400-second runner timeout while the full W1 suite
was still running; the deliverables above are the recovery state. Muse verified
independently from disk:

- No tracked file was modified (`git diff --stat` empty); only the six
  deliverable files above are new.
- Read `w1/lbs/evidence.py` (363 lines), `w1/lbs/observer.py` (33 lines),
  and `w1/lbs/outcomes.py` (233 lines) in full. Imports in `w1/lbs/` are
  stdlib plus relative only; no W1 evaluator/acceptance/consent/registry
  import exists. `POLICY_DIGEST` is the approved design SHA-256
  `96b2b840e5a0...`; the `A3_LIMITATION` constant matches the design's
  verbatim A3 text line for line.
- **CI hazard found and fixed by Muse:** `test_full_a3_and_a6_claim`
  read the uncommitted repo-root design file — it would pass locally
  and fail in CI after the reference file is removed (same hazard as
  the Phase 6 hash test). Fixed by pinning the approved A3 text as a
  literal (`APPROVED_A3`) in the test and comparing against it.
- Re-ran the LBS file after the fix: **23 tests, 23 passed, 0 failures,
  0 errors, 0 skipped** (3.960s).
- Full W1 suite re-run by Muse from the main shell (offline, keys
  unset): result recorded below once complete.
- **Full W1 suite result (final): 501 tests, OK, skipped=2, 0 failures,
  1787.680s (~29m48s), exit=0.** Log:
  `~/workspace/auditor-review/logs/k13-lbs-phase2-stage2a-w1-full.log`.
  The 2 skips were identified individually (re-ran
  `test_w1_k13_evidence.py -v`): `test_k13_passes_with_real_local_ollama_pipeline_evidence`
  skipped 'Ollama loopback 127.0.0.1:11434 unavailable' (the manual
  Ollama server does not survive VM restarts, and the runtime restarted
  during this round), and `test_k13_passes_with_real_pipeline_evidence`
  skipped 'OPENROUTER_API_KEY absent: real provider evidence
  unavailable' (keys unset by design for the offline run). No
  regression: the earlier baseline (1 honest Ollama failure + 1 skip)
  differs only because Ollama was running then, so its positive test
  ran and honestly failed; now it skips instead. Neither skip is a
  pass claim.
- LBS Stage 2A file after the A3 fix: **23 tests, 23 passed** (3.960s).
