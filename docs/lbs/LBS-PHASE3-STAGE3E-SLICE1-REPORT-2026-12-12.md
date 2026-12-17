# LBS Stage 3E slice 1 — service assembly and endpoint probes

Date: 2026-12-12. Scope: new files only; no W1 API changes, commit, push,
package installation, external network requests or qualification evidence collection.
Authorization: LBS-STAGE3E-AUTHORIZATION-2026-12-12.md.

## Implemented

- `w1/lbs/service.py`: explicit-port LocalService assembly instantiating
  EventLog, SpecRegistry, StageConsent, ProcessingGates and RuntimeBoundary.
  Missing/malformed required ports fail assembly. No keys, approving ports,
  owner identities, anchors or qualification records are invented.
- Four component identities use actual installed module files: handler
  `service.py`, preparer `gates.py`, package `__init__.py`, configuration
  `service_spec.py`. SHA-256 code pins come from fresh filesystem reads.
  Each config hash binds the actual canonical ServiceConfig bytes, including
  limits, stages, endpoint identity and local listener settings. Assembly
  re-reads component files and supplies all four byte/config pairs to
  verify_deployed; each service operation repeats readback and boundary
  recomputation and rejects supersession/drift.
- Single-threaded HTTPServer binds numeric 127.0.0.1 only, configurable port.
  GET `/health` returns exactly spec_digest and boundary_commitment_ref.
  POST `/lbs/gates/{upload,dispatch,preparation,invocation,acceptance,release}`
  passes through ProcessingGates; invocation additionally consumes its permit.
  Unknown routes fail, failures return empty JSON, and no source/body is logged.
  Caller-supplied clocks/adapters are refused. There is no model send route
  or model transport in this slice.
- `w1/lbs/probes.py`: socket connection plus /proc/net/tcp and tcp6 listener
  checks, rejecting wildcard/other-interface listeners at the pinned port;
  socket inode ownership in the pinned PID's descriptors; exact PID/start
  time/command-byte hash; target network namespace compared with the current
  process's namespace. Exceptions and missing evidence return literal False.
  These methods implement isolation.py's listener/process/namespace ports.
- Runnable entry: `python3 -m w1.lbs.service --factory module:callable`.
  The deployment-owned callable must return a fully assembled LocalService.
  Run assembly and serving on the same thread because the existing SQLite
  store is thread-affine. No insecure demonstration factory is supplied.

## Validation

- `python3 -m unittest tests.test_lbs_stage3e`: **12 passed**, 0 failures/errors.
  Real HTTP connections and local stub listeners; actual /proc observations;
  synthetic TEST keys and explicit TEST authority/anchor/validation ports.
- `python3 -m unittest tests.test_lbs_stage3d`: **53 passed**, 0 failures/errors
  (standalone run, 241.973 seconds). Total: **65 tests passed** across the suites.
- After strengthening wrong-port evidence coverage, the five ProbeTests were
  rerun: **5 passed**, 0 failures/errors. CLI `--help` also succeeded.
- Python 3.10 grammar parsing: all three new Python files passed. Runtime
  available here is Python 3.12; an actual Python 3.10 interpreter was not used.
- pytest is unavailable; no packages were installed. Initial sandboxed combined
  run executed 65 tests with 8 errors: 7 socket-permission errors and one drift
  test setup error. The drift test was corrected to mutate after bind; the
  complete Stage 3E suite then passed with approved local socket access.

## Residuals and claims

This is a runnable assembly and real local endpoint probing implementation,
not an installed persistent production service or a completed Q6 gate.
W1 integration, deployment authority/qualification/disclosure adapters, real
Ollama runtime, model transport and independent anchor infrastructure remain
external work. The installed-service schema still fixes Ollama URLs to port
11434; ephemeral ports are used only for direct probe stub tests. Service HTTP
port is separately configurable. Production should supply EndpointProbes with
explicit recorded serving-process pins through the attestations port.

No anchor independence is claimed. Test anchor storage is explicitly synthetic
and local. Component pins cover the four named module files, not a complete
transitive dependency closure, loaded-memory integrity, or independent trusted
installation approval. Readback and proc/socket probes are point-in-time checks;
they do not atomically pin an eventual outbound connection, prevent privileged
replacement, configure a firewall, or terminate external in-flight workers.
The service introduces no model network transport and makes no provider outcome
claim. Deployment factories and injected ports remain trusted integration code.
Loopback binding is not local-user authentication. Qualification evidence
collection remains stopped: REQUEST MORE EVIDENCE — DO NOT QUALIFY;
K13 unresolved and Q6 gate fail remain in force.
