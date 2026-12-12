# LBS Stage 3E authorization — live installation, W1 wiring, endpoint enforcement

Owner approval: 2026-12-12 ~02:28 CET ("حسن موافق قم بكل ذلك") in reply to
the Q6 re-check listing: live installation, W1 wiring, endpoint
enforcement, independent anchor infrastructure.

Scope (Stage 3E, slices):
1. Service assembly: a runnable local LBS service process binding
   loopback only, instantiating the Stage 3D machinery (spec registry,
   gates, consent, recovery log, boundary) with a pinned
   InstalledServiceSpec and real deployed-identity readback of its own
   component bytes.
2. W1 wiring: W1's analyze path calls w1/lbs gates; every model-bound
   route passes the six-boundary chain; no alternate send path.
3. Endpoint enforcement: real listener/process/namespace attestation
   probes (not allowlists) for the loopback Ollama endpoint; fail closed
   on drift. Ollama installation itself is environment setup, separately
   verified; model data already persists.
4. Anchor infrastructure: anchor port backed by a separately-owned store
   with its own credentials/process boundary as far as this machine
   allows; true independence (off-host/object-lock storage) remains an
   owner purchase decision and is NOT claimed until provisioned.

Excluded: qualification evidence collection (Q6 must pass first),
production claims, K13 closure, wallet/signing operations, purchases,
publishing outside scope. Disposition remains REQUEST MORE EVIDENCE —
DO NOT QUALIFY until Q6 re-check passes on evidence.
