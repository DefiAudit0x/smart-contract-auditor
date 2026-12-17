<!-- VALIDITY HEADER (Muse, 2026-12-11)
Verdict: CHANGES NEEDED — F1-F5 all RESOLVED; one new MEDIUM finding
(reconcile() must independently confirm the new ledger head via
ports.confirm_ledger before clearing uncertainty).
Route: paste relay at owner decision 2026-12-11 17:54 CET after ChatGPT
free attachment quota blocked until Dec 12 17:21 CET. Chunks generated from
disk (relay-chunks-3d-corrections/, SHA-256 manifest); each chunk
acknowledged with first/last lines matching disk (chunk 2 echo named the
penultimate line; browser verified the final line was sent; chunk 12 echo
named the closing marker). Conversation:
https://chatgpt.com/g/g-p-6b09c747a414819193c0dd5d04452c8c-smart-contrarct-auditor/c/6b1c2af6-36c0-83ea-842b-b0859a18f019
New finding verified genuine against disk by Muse before acting
(recovery.py reconcile: anchor.persist/verify then _mark(False), no
confirm_ledger call). Fix implemented directly by Muse (same owner
decision pattern as the corrections round), disclosed.
-->

# LBS Phase 3 Stage 3D — Part A1 corrections re-review

## CHANGES NEEDED

**Scope:** Implementation conformance only, against the five findings from the original Part A1 verdict. I reviewed the supplied corrected code and corrections report. I did not access the repository or independently execute the tests. The reported test results are treated as verification evidence supplied by the owner, not as independently reproduced results.

## 1. Finding-by-finding verdict

### F1 — HIGH: Emergency-stop recorded accomplishments without established enforcement

**RESOLVED**

The original false accomplishment claims have been replaced with required control states.

Exact corrected code, `stage_consent.py`, `StageConsent.emergency_stop`:

```python
b = dict(run=c.primitive(self.run.ref), actor=actor, pending_cancel_required=True,
    worker_lease_revoke_required=True, model_access_block_required=True,
    inflight_stop_requested=True, outcome=outcome, evidence=c.primitive(evidence))
```

The outcome is also properly conditional on authenticated external evidence:

```python
if outcome != 'indeterminate':
    require(self.outcomes.confirm(self.run.ref, outcome, evidence, now),
        'attributable provider stop outcome evidence')
```

The implementation no longer claims that pending work was actually cancelled, an external worker lease revoked, or model access externally blocked.

The residual concerning already-running external workers is explicitly disclosed in the module docstring:

> Termination of an already in-flight external worker and lease revocation outside the facade remain a deployment residual, not claimed as implemented.

**Verdict:** The misleading accomplishment record is corrected. The remaining deployment limitation is accurately represented.

### F2 — HIGH: Reconciliation restored anchors but not published event history

**RESOLVED**

`recovery.py` now makes the recovered publication projection an explicit part of the owner-signed reconciliation payload.

Exact declaration:

```python
published_refs: tuple[c.SealRef, ...] = ()
issued_refs: tuple[c.SealRef, ...] = ()
```

The reconciliation validates that declared publication references correspond to actual recovered processing events:

```python
processing = {r.ref: r for r, p in history if type(p) is ProcessingEvent}
```

```python
declared_published = {processing[ref].encoded for ref in payload.published_refs
                      if ref in processing}
```

It rejects declarations that cannot be matched exactly:

```python
if len(declared_published) != len(payload.published_refs) \
        or len(declared_issued) != len(payload.issued_refs) \
        or not existing_published <= declared_published \
        or not existing_issued <= declared_issued:
    self._mark(True)
    raise ValueError('declared published/issued projection mismatch')
```

Most importantly, the declared projection is actually restored:

```python
with self.store.transaction():
    for encoded in declared_published:
        self.store.db.execute('INSERT OR IGNORE INTO stage3d_published VALUES(?)',
                              (encoded,))
    for encoded in declared_issued:
        self.store.db.execute('INSERT OR IGNORE INTO stage3d_issued VALUES(?)',
                              (encoded,))
```

The ordinary `events()` method subsequently filters by the publication index:

```python
and self.store.db.execute('SELECT 1 FROM stage3d_published WHERE event=?',
                          (r.encoded,)).fetchone() is not None)
```

**Verdict:** Recovered published processing history can become visible through the normal event interface, but only through an explicit owner-authorized declaration. Undeclared history remains invisible.

### F3 — HIGH: Replay did not enforce publication consistency

**RESOLVED**

`EventLog._replay` now invokes the publication invariant on every ordinary replay:

```python
if not reconciling:
    self._publication_invariant(result)
```

The invariant checks all three relevant relationships:

```python
if not published <= processing or not issued <= permits or not issued <= published:
    raise ValueError('publication state divergence requires owner reconciliation')
```

The sets are derived from authenticated processing history and the persisted publication and issued indexes.

Additionally, ordinary replay marks the ledger uncertain when replay fails:

```python
try:
    return self._replay()
except ValueError:
    self._mark(True)
    raise
```

The invariant therefore prevents ordinary replay from silently accepting inconsistent publication or issued-permit state.

**Verdict:** The missing replay enforcement is corrected.

### F4 — MEDIUM: `stopped()` was not explicitly consulted by gates

**RESOLVED**

`ProcessingGates._current` now checks the stop state directly:

```python
if self.consents.stopped():
    raise ValueError('stopped/ended Run')
```

`ProcessingGates.gate` independently performs the same check:

```python
if self.consents.stopped():
    raise ValueError('stopped/ended Run')
```

Invocation consumption calls `_current`:

```python
def consume_invocation(self, permit, endpoint, *, now):
    with self.log.serialized():
        b = self._current(permit,endpoint,now,boundary='invocation')
```

Consequently, enforcement does not depend on `live.validate` or consent currency rejecting a stopped Run.

**Verdict:** Explicit enforcement is present at gate entry and invocation consumption.

### F5 — MEDIUM: Publication/uncertainty/issued-permit consistency

**RESOLVED**

The implementation establishes a coherent fail-closed relationship:

- Published entries must correspond to processing events.
- Issued entries must correspond to gate-permit events.
- Every issued entry must also be published.

The exact invariant is:

```python
if not published <= processing or not issued <= permits or not issued <= published:
    raise ValueError('publication state divergence requires owner reconciliation')
```

The reconciliation payload additionally enforces:

```python
if not set(self.issued_refs) <= set(self.published_refs):
    raise ValueError('declared issued permits must be declared published')
```

This correctly permits a published-but-not-issued gate permit to remain unusable, while preventing an issued permit from existing outside the published projection.

`ProcessingGates._permit` independently checks both event publication and issued status:

```python
matches = [(r,b) for r,b in self.log.events('gate-permit') if r == permit]
if len(matches) != 1 or self.log.store.db.execute(
        'SELECT 1 FROM stage3d_issued WHERE permit=?',
        (permit.encoded,)).fetchone() is None:
    raise ValueError('unknown/non-durable/unissued gate permit')
```

**Verdict:** The required consistency rule is implemented across replay, reconciliation, event visibility and permit consumption.

## 2. New finding

### Finding 1 — MEDIUM: Reconciliation does not independently confirm the new ledger head before clearing uncertainty

**File:** `w1/lbs/recovery.py`

**Function:** `EventLog.reconcile`

The reconciliation procedure verifies the new reconciliation record:

```python
self.anchor.persist(record)
self.anchor.verify(record, self.namespace, record.ref)
```

It then restores publication state and clears the uncertainty barrier:

```python
self._mark(False)
return record.ref
```

However, the ordinary replay path has a separate independent ledger-head confirmation:

```python
if not reconciling:
    rk.require(self.ports.confirm_ledger(self.namespace, head),
               'current independent ledger head')
```

That check is deliberately skipped during `_replay(reconciling=True)`.

The reconciliation path does not subsequently call `self.ports.confirm_ledger(self.namespace, record.ref)` before clearing uncertainty.

**Why this matters:**

Verifying an individual reconciliation record's anchor is not demonstrably equivalent to independently confirming that the complete new ledger head is accepted by the independent ledger-head authority.

The reconciliation procedure should not clear the uncertainty barrier until that independent head confirmation has succeeded.

**Required correction:**

Before `self._mark(False)`, require successful independent confirmation of the new head, using the appropriate authenticated port:

```python
rk.require(
    self.ports.confirm_ledger(self.namespace, record.ref),
    'independent reconciled ledger head'
)
```

The existing failure behavior must remain fail-closed: unsuccessful confirmation must leave uncertainty asserted.

This finding concerns the distinction between individual record anchoring and independent confirmation of the complete reconciled ledger head. It does not invalidate the publication projection correction.

## 3. Verification evidence

The corrections report and subsequent owner update report:

| Verification | Reported result |
|---|---|
| Stage 3D tests | 52/52 OK |
| All LBS stage tests | 310/310 OK |
| Full W1 suite | 501 OK, skipped=2 |
| Python 3.10 AST parsing | Pass |
| Tracked files modified | None |

These results are consistent with the claimed correction work, but they do not independently establish the missing reconciliation-head confirmation identified above.

## 4. Final disposition

| Finding | Severity | Verdict |
|---|---|---|
| F1 — Truthful emergency stop | HIGH | RESOLVED |
| F2 — Recovery publication visibility | HIGH | RESOLVED |
| F3 — Replay publication invariant | HIGH | RESOLVED |
| F4 — Explicit stopped-state enforcement | MEDIUM | RESOLVED |
| F5 — Publication/issued consistency | MEDIUM | RESOLVED |
| New Finding 1 — Independent reconciliation-head confirmation | MEDIUM | NOT RESOLVED |

## CHANGES NEEDED

**Conclusion:** All five original findings are resolved in the supplied corrected implementation. One additional MEDIUM finding remains in `EventLog.reconcile`: independent confirmation of the new ledger head must precede clearing the uncertainty barrier.

This is a narrow correction, not a rejection of the broader recovery redesign.

No deployment qualification, production permission, operational acceptance or K13 closure is established or implied by this verdict. The stated disposition remains **REQUEST MORE EVIDENCE — DO NOT QUALIFY; K13 UNRESOLVED; Q6 GATE FAIL**.
