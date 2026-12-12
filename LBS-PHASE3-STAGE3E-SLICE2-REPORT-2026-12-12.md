# LBS Phase 3 Stage 3E slice 2 — W1 wiring

Authorization: LBS-STAGE3E-AUTHORIZATION-2026-12-12.md, slice 2.
No commits, pushes, installs, external network requests or live Ollama calls.

## Call-site inventory

- `w1/api.py`: `W1Service.execute` invokes `agents.pipeline.analyze_code`
  with an `ExecutionContext`. `ExecutionContext.analyze` calls `stage(0)`;
  `validate_report(..., execution_context=self)` returns through
  `ExecutionContext.validate` and `stage(1)`. Both stages converge on `_call`.
- `_call` formerly sent through `_call_groq` or `call_model` (including
  Ollama and other provider paths). Those calls remain exclusively in the
  clearly commented legacy non-LBS branch. LBS mode returns through its
  injected gate coordinator before importing provider configuration.
- `w1/cli.py`: Standard `execute` uses `service.submit` and therefore the same
  API/context chain. Other profiles use `dispatch_analysis` or
  `run_parallel_analysis` with profile-specific contexts; they are refused
  in LBS mode before creating those contexts. Excluded flag handlers formerly
  delegated to `main.cli_mode`, and unhandled menu choices returned False to
  the legacy dispatcher. Both fallthroughs are blocked in LBS mode.
- Follow-up inspection found AutoPoC reuses `ExecutionContext._call` via a
  small namespace; it now passes the actual service so routing cannot lose
  the mode. `ParticipantExecutionContext` rejects LBS mode at construction,
  also covering direct non-CLI Multi/Parallel/Hierarchical/AutoPoC contexts.

## Wiring design

`W1Service(lbs_mode=True, lbs_factory=...)` requires a trusted deployment
factory accepting `(run, snapshot, declaration)` and returning a fresh
`LBSInvocation` bound to an admitted matching LBS Run. Missing factories,
wrong/freshness-invalid coordinators and missing gate clients fail closed.
The compatibility default is named `LEGACY NON-LBS` in `execution_mode`;
merely supplying a factory never selects or disables LBS mode. Request JSON
and CLI inputs do not select the mode, authority ports or factory.

The LocalService client is injected directly. The deployment supplies signed
Admission, Scope, profile, endpoint reference, observation reference and clock.
Endpoint listener/process/namespace identity is constructed from EndpointProbes
pins; LocalService's configured attestation port remains responsible for
checking the actual pins on every gate and invocation consumption.

The coordinator serializes exactly one UTF-8 Ollama generate/chat JSON entity
per stage. The envelope contains original snapshot bytes, the complete first
stage result for stage two, and the exact serialized request bytes. Request
size/hash remain measurements of the wire entity; source/report offsets refer
to its single decoded user prompt, accounting for JSON escaping. Full source
and report must occur in separate ranges. A report quoting source is accounted
separately from the source section. LBS validation replaces the legacy
3000-character source section with the full original source. Audit preparation
that omits or changes original bytes fails closed; it is never silently
accepted as the LBS full-source variant.

Stage one follows upload → dispatch → preparation → invocation → consume once
→ one send → acceptance → release. Stage two follows dispatch → preparation
→ invocation → consume once → one send → acceptance → release, with its
first predecessor equal to stage one's exact release permit. The shared
upload/intake is not repeated. ProcessingGates permits only the forward
first-stage release → second-stage dispatch transition, once per predecessor;
existing upload retry rules are preserved. Every stage still needs its own
current work/release consents and all existing verifier/qualification checks.

Immediately before transport, `send` checks the signed permit's invocation
boundary, endpoint digest and exact request digest, then calls
`LocalService.consume_invocation`. Missing, mismatched, replayed, expired or
stopped permits prevent the transport call. Failure is sticky for the run
coordinator; there is no automatic retry, cache or provider fallback.
The default transport uses `http.client` directly with fixed numeric-loopback
Ollama routes, one request, no environment proxy handling and no redirects.
Injected model transports are trusted deployment ports; tests supply a stub.

Existing W1 AttemptSeries observations still bind the serialized request and
result. No W1 verifier, acceptance, round-trip, evidence-readback or release
assertion was relaxed. The LBS acceptance/release gates supplement those
checks; they do not replace W1's evidence-based delivery decision.

## Validation

- Stage 3D: `/home/hatch/workspace/.venvs/w1-flask/bin/python -m unittest tests.test_lbs_stage3d`:
  **53 tests, OK**, 0 failures/errors, 1239.872 seconds.
- Stage 3E: `/home/hatch/workspace/.venvs/w1-flask/bin/python -m unittest tests.test_lbs_stage3e`:
  **20 tests, OK**, 0 failures/errors, 371.882 seconds. This is the final
  complete run: 12 slice 1 tests plus 5 gate-backed wiring tests and 3 policy,
  transport and JSON envelope tests. Existing local socket fixtures ran with
  approved loopback access; no live Ollama was used.
- W1 full suite (Muse parallel module run, 2026-12-12): **501 tests, OK (skipped=2)**, 0 failed modules.
- The five new gate-backed wiring tests passed in a targeted run (87.714
  seconds). Three lightweight wiring policy/transport/envelope tests passed;
  the final policy recheck including direct participant-context refusal was
  **3 tests, OK** (1.453 seconds).
- AutoPoC's existing `test_production_model_call_carries_observation` passed
  after adding the actual service to its `_call` namespace: **1 test, OK**
  (3.980 seconds). The initial full W1 run exposed this issue and was stopped;
  the full corrected suite was restarted.
- The first restricted Stage 3E run was **17 tests, 8 errors**, all existing
  HTTP/probe fixtures denied socket creation by the outer sandbox. A subsequent
  approved run was **20 tests, 1 error**: the existing six-gate HTTP fixture's
  10-second client timeout under concurrent suite load. The unchanged fixture
  then passed individually: **1 test, OK** (61.790 seconds). No timeout,
  assertion or socket/proc test was weakened. The final complete rerun uses
  approved local socket access and follows completion of Stage 3D.
- Runtime is Python 3.12; Python 3.10 grammar/API compatibility is checked, but
  an actual Python 3.10 interpreter was not used. All seven changed Python
  files passed Python 3.10 grammar parsing; `git diff --check` passed.
  No dependency installation.

## Residuals and disposition

- No persistent deployment, authentic production adapters, live Ollama model
  identity/outcome or qualification evidence was installed or collected here.
  Non-Standard profiles are blocked in LBS mode, pending separately authorized
  gated variants. Explicit non-LBS operation remains available for compatibility.
- Deployment must bind the W1 run/snapshot/declaration to the correct admitted
  LBS Run and supply current work and release consents. There is no synthetic
  production authority or automatic consent in this adapter.
- Endpoint probes are point-in-time evidence. This slice does not claim an
  atomic OS network/process boundary, firewall enforcement, prevention of
  privileged process replacement or cancellation of already in-flight sends.
  Actual model identity and endpoint enforcement evidence remain slice 3 work.
- Existing component readback pins cover the four slice 1 modules, not this
  adapter's entire transitive dependency closure or loaded-memory integrity.
  Changed gate bytes require fresh installed-spec readback/pins on deployment.
- Anchor independence is NOT claimed. Fixtures use synthetic TEST authorities
  and local anchor ports. Independent anchor infrastructure remains slice 4
  and owner infrastructure work.
- Q6 remains **GATE FAIL** until re-check on evidence. Disposition remains
  **REQUEST MORE EVIDENCE — DO NOT QUALIFY**; no production qualification or
  K13 closure is claimed.
