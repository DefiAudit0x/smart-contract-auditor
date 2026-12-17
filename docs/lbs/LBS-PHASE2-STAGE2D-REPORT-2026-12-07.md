# LBS Phase 2 — Stage 2D implementation report

Report identity/date: 2026-12-07, as requested. Implementation and validation
performed 2026-12-08 UTC. Scope: offline qualification/revocation, durable
storage, authenticated ingestion, atomic check-and-return, and excerpts/exports.

## Authority and reference identities

Implementation authority is the owner's explicit Stage 2D instruction in this
session under the Phase 2 authorization named
`LBS-PHASE2-AUTHORIZATION-2026-12-07.md`. That authorization file is not present
in this checkout; its contents or digest are not invented here. Design approval
alone grants neither implementation nor operational authority.

The approved design, approval record and unchanged W1 contract were consulted
in the requested order, followed by the merged Stage 2A/2B/2C reports, modules
and tests. Reference SHA-256 values independently computed from supplied bytes:

| Reference | SHA-256 |
|---|---|
| Approved design | `96b2b840e5a0ac5d32ec895ab1c5bcf61ed29d169f25721147e392c571ea0bb0` |
| Design approval record | `40c2c53310d7ea795e8a8119f106c89fe4928f05a18c5ebdcf5726cf1cc6b8cd` |
| Unchanged W1 contract | `37066ca5794413d9f677e4855996be1c83a974c608fb4fa99871b513264c0205` |
| Stage 2A report | `7f647ffaa61586b4870234c14a2aa2baeebfc524d6f72dda20d4f1a98e464f6a` |
| Stage 2B report | `11e9b1b796db30a1e73fd90b7d80a4d254851695a11ab94842599a2a8e429b99` |
| Stage 2C report | `24d5c09e3ebe7073b5016b1e5319b2e8665f1d21ee9baefa8219117a2ff626f1` |

Starting HEAD: `0302704` (merged Stage 2C); earlier stage merge references supplied
by the owner: `381f741` and `2afcf7a`. No existing file was changed.

## New files and implemented clauses

| File | Implementation |
|---|---|
| `w1/lbs/qualification.py` | Frozen owner-input qualification record; exact admission binding; explicit decision, evidence, issuer, preparation/configuration, endpoint, scope, envelope and validity/revocation references. |
| `w1/lbs/revocation.py` | Explicit issuer trust roots; immutable observed identities; MATCH/DRIFT detection; sequenced previous-ref revocation history, effective times/reasons and affected claims; fail-closed current status and appended withdrawal markings. |
| `w1/lbs/store.py` | Allowlisted canonical codecs, recursive seal comparison, explicit namespaced record identities, append-only journal, independently persisted anchor, durable file writes, thread/process transaction lock. |
| `w1/lbs/ingest.py` | Explicit issuer/key authentication covering event content and chain position, qualification/issuer binding, monotonic order, duplicate/stale-head rejection, authenticated history readback. |
| `w1/lbs/delivery.py` | One locked check-and-return operation; freshly loaded qualification, authenticated revocations and consent; Stage 2C rechecks; persisted attempts; report integrity; final observer/issuer/trust-root refresh; complete immutable payload or Held. |
| `w1/lbs/export.py` | Fixed plain-text and structured excerpt renderers retaining complete A3, standard/policy, qualification, source-subset evidence, unknown model coverage, and current revocation status. |
| `tests/test_lbs_stage2d.py` | Focused synthetic negative/positive and concurrency validation, strict codecs/anchors, history retention, import isolation and pinned unchanged W1 Python-source manifest. |
| This report | Authority, validation, interpretations and remaining work. |

The binding design clause is §3, “Qualification, revocation and later work.”
Qualification is represented as an explicit attributable decision supported by
references to evidence. A trusted issuer root pins the complete approved
qualification record digest: merely resealing or changing an identifier cannot
create owner approval. No qualification/deployment/issuer root is installed by
default, and no supporting evidence or approval is manufactured by production
code. All test identities, decisions, digests, operating facts and keys are
explicitly synthetic fixtures.

Full deployment identities include the earlier-stage complete weights/build/
configuration references. Observer, endpoint/process, preparation and envelope
are compared independently. Drift or an effective revocation suspends further
claims/releases. Revocation events identify affected claim references and are
themselves appended withdrawal/invalidity markings with reasons and times.
Old attempts, decisions and grants remain readable with their original seals.
There is no event that silently re-enables a revoked or drifted qualification.
A new qualification/re-evaluation requires new explicit owner inputs and grants.

A1/A5 preservation and authority checks extend the existing isolated LBS chain.
The journal and revocation log follow Stage 2B's sequence/previous-ref and
external-head comparison pattern; existing acceptance registry behavior is not
reimplemented or changed. Stage 2C remains responsible for two separate
scope/profile decisions, material-change invalidation, cancellation and exact
result/disclosure/dependency rechecks. Delivery calls that implementation and
adds durable state and final authority checks; it does not replace its consent
semantics with a release boolean.

A3/A6 presentation always retains Stage 2A's complete literal A3 and policy digest.
No code/test reads a design document. Export accepts no custom title, shortened
limitation or affirmative coverage/W1 claim. Unknown, expired, revoked or drifted
exports are historical presentations with explicit current status, never renewed
release permission. Exported source scope is interface-submitted scope only;
model-analyzed scope remains UNKNOWN.

## Deliberate choices and interpretations

1. **Authentication interpretation:** offline HMAC-SHA-256 authenticates event
   content using explicit private issuer keys (minimum 32 bytes), supplied by the
   trusted host separately from events. Issuer roots explicitly bind approved
   qualification record hashes and effective/revocation intervals. Hashes, names,
   URLs, approval labels and bare booleans do not authenticate an event. Key
   provisioning, host authentication and protection of these roots remain owner/
   operator obligations; no default key, issuer or approval is provided.
2. **Identity interpretation:** new qualification/issuer/log/store/record identities
   require `lbs:` and restricted printable identifier characters. Existing Stage
   2A evidence labels and SHA-256 reference fields are preserved byte-for-byte;
   legacy evidence is not renamed or historical observations rewritten. The
   externally supplied qualification decision reference is distinct from its
   content seal, avoiding a circular deployment/qualification digest dependency.
   The exact run/scope binding preserves Stage 2B's intentionally narrow model.
3. **Storage interpretation:** a single store is one ordered consent/revocation
   context; qualification and attempt entries may be interleaved. Logical
   qualification identities cannot be overwritten by appending another record
   under a different storage key. Journals are append-only logically; whole-file
   atomic replacement preserves every earlier entry. Journal and anchor are
   separate fsynced files. A crash between their commits causes a hard mismatch,
   with no automatic repair, rollback, or reinitialization of partial state.
   Protection/backup of an independent anchor is essential: simultaneous rollback
   of both files cannot be detected by hashes alone.
4. **Atomicity interpretation:** `deliver()` returns data, with no transport or
   publication side effect. Its successful return inside the shared transaction
   is the linearization point. Ingestion and persisted consent writers use that
   same file/thread/process lock. A revocation committed earlier blocks return;
   one serialized later withdraws the historical claim. The concurrency test
   verifies that a writer cannot commit during rechecking. Hosts must refresh
   external observed facts/trust roots under this coordination boundary; this
   offline library cannot lock arbitrary external processes or future service
   code. No application/service/UI integration is claimed.
5. **Historical-export interpretation:** exports after revocation remain possible
   for audit history with full A3 and WITHDRAWN/REVOKED/EXPIRED/DRIFT/unknown-authority
   status. Unknown qualification or unverifiable persisted event authentication
   raises instead. Neither a historical export nor an earlier successful payload
   authorizes a later delivery.
6. **Change-control interpretation:** authenticated drift/withdrawal events carry
   the owner-supplied affected-claim set. Detection also immediately blocks a
   release even before an operator submits that marking event. This does not
   invent a decision-maker or automatically issue a replacement qualification.
   Stage 2C material-change invalidation remains append-only and per dimension;
   revocation suspension cannot be overridden by renewed consent alone.

## Validation

Interpreter: `/home/hatch/workspace/.venvs/w1-flask/bin/python`.
No dependencies installed. Both runner forms used:

```sh
PYTHONPATH=/tmp/lbs-stage2d-offline:$PWD PYTHONDONTWRITEBYTECODE=1 \
  /home/hatch/workspace/.venvs/w1-flask/bin/python -m pytest \
  tests/test_lbs_stage2a.py tests/test_lbs_stage2b.py \
  tests/test_lbs_stage2c.py tests/test_lbs_stage2d.py -q
PYTHONPATH=/tmp/lbs-stage2d-offline:$PWD PYTHONDONTWRITEBYTECODE=1 \
  /home/hatch/workspace/.venvs/w1-flask/bin/python -m unittest discover \
  -s tests -p 'test_lbs_stage2[abcd].py' -v
```

The combined run passed 144 tests under each runner (pytest additionally reported
138 passing subtests). It contained 111 unchanged Stage 2A/2B/2C regressions and
33 Stage 2D tests. After final review added observer/trust-root refresh checks and
five further Stage 2D tests, only the changed Stage 2D suite was rerun under both
runners using `tests/test_lbs_stage2d.py` and discovery pattern
`test_lbs_stage2d.py` respectively. Final counts are recorded below.

| Test file | pytest passed | pytest passing subtests | unittest discover passed |
|---|---:|---:|---:|
| Stage 2A regression | 23 | 31 | 23 |
| Stage 2B regression | 39 | 30 | 39 |
| Stage 2C regression | 49 | 36 | 49 |
| Final Stage 2D | 38 | 42 | 38 |
| Final validated coverage across these runs | 149 | 139 | 149 |

All listed runs exited 0 with no failures, errors or skips. The combined run
completed in 78.62s (pytest) / 77.537s (unittest). The final Stage 2D runs completed
in 42.55s (pytest) / 42.342s (unittest). The final total is the 111 regressions from
the combined run plus the final 38-test Stage 2D rerun, not a claim that one runner
invocation executed 149 tests. The final Stage 2D reruns include all added
final-refresh, duplicate-qualification, observer-export and reopened-store checks.

The external `/tmp/lbs-stage2d-offline/sitecustomize.py` guard removes provider
API-key environment variables and blocks socket connect, resolution, datagram
send and bind operations before execution. Every guarded completed run reported
zero blocked operations. No network, provider/model, live transport, production,
service route or UI operation was performed. Sibling fixtures use package imports.

The initial unguarded focused pytest run exposed a test-helper defect: a boolean
negative case dereferenced `.sequence` before reaching ingestion. That fixture
was corrected; it was not a production acceptance. Review of the new code also
added final-refresh observer revocation and verifier-root comparisons and their
negative tests. No genuine defect requiring an existing-file change was found;
no existing module or test was edited.

`git diff --check` and `git diff --exit-code` pass. The unchanged W1 source manifest
and production AST isolation checks pass under both runners. The three supplied
untracked reference documents and unrelated pre-existing benchmark JSON remain
untouched. Only the eight requested deliverables were added. No commit, push,
PR, merge, full W1 suite, production run or operational integration was performed;
the coordinator owns broader verification and git operations.

## Work left and authority not granted

Phase 3 requires a separate evidenced owner qualification decision and approved
concrete deployment, observer, configuration, service scope and operating limits.
Operational validation, real-run validation, protected host trust/key provisioning,
anchor protection/recovery and application-level coordination need their own
authorization/evidence. No current runtime/model/weights combination, capacity,
latency, supported variant or deployment is qualified by this stage.

This stage grants no deployment qualification, operational acceptance, actual
consent, production permission, W1 change, broad acceptance, Option B authority,
or K13 closure. Interface-only downstream preservation remains unknown. K13
remains UNRESOLVED under unchanged W1.

## Independent verification by Muse (2026-12-08)

Sol's run completed rc=0 in ~8.5 minutes with all eight deliverables on
disk (after one earlier attempt was cut by a runtime restart ~3 minutes in
with nothing delivered; the run was re-dispatched from scratch on the same
branch). Muse verified independently from disk:

- No tracked file was modified (`git diff --stat` empty); only the eight
  deliverable files are new.
- Read `w1/lbs/qualification.py` (55 lines), `revocation.py` (122),
  `store.py` (191), `ingest.py` (70), `delivery.py` (107) and `export.py`
  (68) in full. Production imports are stdlib plus relative LBS imports
  only; no W1 evaluator/acceptance/consent/registry import exists. No
  design-file read exists in the new code or tests; A3 is reused from the
  Stage 2A constant and the policy digest is pinned as a literal.
  Sibling-test fixtures use package imports (`from tests import ...`),
  not bare top-level imports (the CI failure mode from PR #70 run #206).
- Read `tests/test_lbs_stage2d.py` (461 lines) in full. Negative cases
  cover forged/altered qualification identities, expired/revoked/unknown
  authority, drift in weights/endpoint/observer/envelope/preparation,
  codec mutation/truncation/foreign content, anchor/journal tampering,
  unauthenticated/out-of-order/duplicate/stale ingestion, future and
  backdated events, history preservation with appended withdrawal,
  delivery atomicity (including revocation and drift injected during
  recheck), and export with full A3 and rejection of shortening.
- Focused re-runs by Muse from the main shell, both runners:
  pytest `tests/test_lbs_stage2a.py tests/test_lbs_stage2b.py
  tests/test_lbs_stage2c.py tests/test_lbs_stage2d.py`:
  **149 passed, 139 subtests passed**; unittest discover
  `test_lbs_stage2*.py`: **149 tests, OK**. Matches Sol's counts
  exactly (23/31 subtests, 39/30, 49/36, 38/42).
- Full W1 suite by Muse from the main shell (offline, keys unset):
  **501 tests, OK, skipped=2, 0 failures, 1772.582s (~29m33s),
  exit=0**. Log:
  `~/workspace/auditor-review/logs/k13-lbs-phase2-stage2d-w1-full.log`.
  The 2 skips are the known positive acceptance tests (Ollama loopback
  unavailable; OPENROUTER_API_KEY absent) — the same offline baseline
  as Stages 2A/2B/2C, no regression.
