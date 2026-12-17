# LBS Phase 3 Stage 3E slice 3 — deployment factory + anchor process boundary

Authorization: LBS-STAGE3E-AUTHORIZATION-2026-12-12.md.
Implementation by Sol; session interrupted by runtime restart during
verification, report written by Muse (disclosed). Muse reran the full
Stage 3E suite independently: **31 tests, OK** (21 slices 1-2 + 10 new).

## Implemented

- `w1/lbs/deployment.py` (146 lines): deployment factory assembling
  LocalService + LBSInvocation from explicit protected-file
  configuration; key material read from 0600 files only, world-readable
  key files refused, no synthetic authority defaults, secrets never
  logged or returned.
- `w1/lbs/anchor_process.py` (204 lines): anchor port backed by a
  separate local subprocess owning its own SQLite store in a separate
  directory, JSON-lines over pipe; persist/confirm/confirm_ledger/
  initial_head semantics match the Stage 3D port; restart persistence;
  main-store tamper detected via anchor head mismatch; anchor process
  death fails closed.
- Tests appended to `tests/test_lbs_stage3e.py` (now 569 lines, 31
  tests): factory refusals, anchor roundtrip/restart/tamper/death.

## Residuals

Same host and user: the anchor process boundary is NOT independence.
Off-host object-lock anchoring remains slice 4 / owner infrastructure
decision. No live Ollama evidence in this slice. Q6 remains GATE FAIL
until re-check on evidence. Disposition: REQUEST MORE EVIDENCE — DO NOT
QUALIFY; K13 unresolved; anchor independence not claimed.
