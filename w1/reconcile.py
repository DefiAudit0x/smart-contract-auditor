"""Conservative checks of supplied evidence; no runtime integration or acceptance.

The caller must supply attributable, trustworthy observations/declarations. This
checker verifies their bindings and exact content, not observer authenticity,
provider internals, analytical correctness, or semantic equivalence. Relationships
and summary sufficiency need independent methods and remain unproven here.
"""
from .models import Blocker, CheckResult, CompletionState, Evaluation, Kind, Region, Status
from .snapshot import digest, verify_snapshot


def _block(code, detail, obligation=None, region=None, loss=False):
    return Blocker(code, detail, obligation, region, loss)


def _result(blockers, refs=()):
    status = (Status.MISMATCH if any(b.proven_loss for b in blockers) else
              Status.INCONCLUSIVE if blockers else Status.MATCH)
    return CheckResult(status, tuple(blockers), tuple(refs))


def validate_record_structure(record):
    """Populated claims are not proof. This checks only the minimum declaration."""
    b = []
    if record.declared_scope != record.identity.snapshot.selection:
        b.append(_block("scope-binding", "scope differs from original snapshot declaration"))
    source_artifacts = {u.decoded.artifact_id: u.decoded for u in record.identity.snapshot.units}
    scope = record.declared_scope
    for region in scope.regions or ():
        if not _valid_region(region, source_artifacts):
            b.append(_block("invalid-scope", "declared region is outside original source"))
    if scope.regions is None or not scope.regions or scope.confirmation_ref is None:
        b.append(_block("unknown-scope", "identified pre-transformation scope/confirmation required"))
    snap = record.identity.snapshot
    if not snap.units or snap.inventory is None or snap.exclusions is None:
        b.append(_block("unknown-inventory", "source inventory or original exclusions unknown"))
    inventory = snap.inventory or ()
    if len({entry.entry_id for entry in inventory}) != len(inventory):
        b.append(_block("ambiguous-inventory", "inventory entries need separate identities"))
    for unit in snap.units:
        rows = [entry for entry in inventory if entry.unit_id == unit.unit_id]
        if len(rows) != 1 or rows[0].path != unit.path or rows[0].order != unit.order or rows[0].state is None:
            b.append(_block("unsupported-inventory", "source unit lacks a bound inventory entry: " + unit.unit_id))
    for exclusion in snap.exclusions or ():
        if exclusion not in (record.exclusions_truncation or ()):
            b.append(_block("exclusion-binding", "original exclusion missing from record"))
    if record.ordered_transformations is None or record.exclusions_truncation is None:
        b.append(_block("unknown-chain", "transformations and exclusions must be explicit"))
    for exclusion in record.exclusions_truncation or ():
        if any(v is None for v in (exclusion.region, exclusion.reason, exclusion.chain_point, exclusion.predeclared)):
            b.append(_block("unknown-exclusion", "exclusion extent/reason/point/classification unknown"))
    d = record.required_context
    if (d.run_id != record.identity.run_id or d.snapshot_digest != snap.digest or
            d.stage != record.stage_identity or d.fixed_before_execution is not True or d.evidence_ref is None):
        b.append(_block("stage-declaration", "stage obligations must be fixed and bound before execution"))
    if not d.obligations:
        b.append(_block("unknown-obligations", "no explicit stage input obligations"))
    obligations = d.obligations or ()
    if len({o.obligation_id for o in obligations}) != len(obligations):
        b.append(_block("duplicate-obligation", "obligation identities must be unique"))
    for o in obligations:
        deferred = (o.kind == Kind.UPSTREAM and o.role == "entire-producing-stage-result" and
                    o.region is None and o.upstream_stage is not None)
        if o.required and not deferred and (o.region is None or o.availability is None or o.used is None):
            b.append(_block("unknown-obligation", "required region/availability/use is unknown", o.obligation_id))
        if o.required and o.kind == Kind.UPSTREAM and o.upstream_stage is None:
            b.append(_block("unknown-upstream", "upstream result needs producing stage identity", o.obligation_id))
        if o.required and o.kind == Kind.SUMMARY and o.role is None:
            b.append(_block("unknown-summary-role", "summary role must be predeclared", o.obligation_id))
    if record.final_analyzer_input is None:
        b.append(_block("unknown-boundary", "no final analyzer input observation"))
    for name in ("provenance", "coverage_preservation"):
        if not getattr(record, name).references:
            b.append(_block("missing-proof-references", name + " references absent or empty"))
    decision = record.match_status
    if not decision.reasons or not decision.evidence_refs:
        b.append(_block("unsupported-decision", "claimed Match status requires reasons and evidence"))
    run = record.required_stage_coverage
    if not d.required_stages or run.required_stages != d.required_stages:
        b.append(_block("roster-binding", "required-stage roster differs from pre-execution declaration"))
    if not run.required_stages or run.record_refs is None or run.completions is None:
        b.append(_block("unknown-run-coverage", "required stage roster/records/completion states unknown"))
    else:
        if record.stage_identity not in run.required_stages:
            b.append(_block("stage-not-in-roster", "current stage absent from fixed roster"))
        if len(set(run.required_stages)) != len(run.required_stages):
            b.append(_block("duplicate-stage", "ambiguous required-stage roster"))
        for stage in run.required_stages:
            refs = [ref for s, ref in run.record_refs if s == stage]
            if len(refs) != 1 or not refs[0].strip():
                b.append(_block("missing-stage-record", f"missing/ambiguous record: {stage.stage}/{stage.participant}"))
    return _result(b)


def _artifacts(evidence):
    b, artifacts = [], {}
    for a in evidence.artifacts or ():
        if a.artifact_id in artifacts:
            b.append(_block("duplicate-artifact", "ambiguous artifact: " + a.artifact_id))
        if digest(a.text) != a.digest:
            b.append(_block("artifact-integrity", "content differs from digest: " + a.artifact_id))
        artifacts[a.artifact_id] = a
    for unit in evidence.snapshot.units:
        if artifacts.get(unit.decoded.artifact_id) != unit.decoded:
            b.append(_block("source-integrity", "original decoded artifact absent or changed: " + unit.unit_id))
    return artifacts, b


def _valid_region(region, artifacts):
    return (region is not None and region.artifact_id in artifacts and
            0 <= region.start < region.end <= len(artifacts[region.artifact_id].text))


def _chain(evidence, artifacts):
    """Verify every output character via mappings/literals; do not trust log labels."""
    b = []
    events = evidence.transformations
    if events is None:
        return [_block("unknown-transformations", "ordered transformation evidence unavailable")]
    if tuple(e.order for e in events) != tuple(range(len(events))):
        b.append(_block("chain-order", "events must be supplied in declared contiguous order"))
    outputs = {e.output for e in events}
    available = set(artifacts) - outputs
    seen = set()
    for e in events:
        if e.event_id in seen:
            b.append(_block("duplicate-event", "transformation identity reused"))
        seen.add(e.event_id)
        if e.operation not in ("exact-copy", "concatenate"):
            b.append(_block("unsupported-transformation", e.event_id + ": semantic preservation is unproven"))
            continue
        if (not e.actor or not e.evidence_ref or e.inputs is None or
                e.mappings is None or e.literals is None or e.output not in artifacts):
            b.append(_block("unsupported-event", e.event_id + ": incomplete supporting evidence"))
            continue
        if e.output in available or any(i not in available for i in e.inputs):
            b.append(_block("chain-link", e.event_id + ": missing, cyclic, or overwritten input/output"))
            continue
        source_order = {u.decoded.artifact_id: u.order for u in evidence.snapshot.units}
        input_orders = [source_order[i] for i in e.inputs if i in source_order]
        if input_orders != sorted(input_orders) or len(set(e.inputs)) != len(e.inputs):
            b.append(_block("unsupported-reordering", e.event_id + ": declared input order not preserved"))
        mapped_order = [(e.inputs.index(m.source.artifact_id), m.source.start, m.source.end)
                        for m in sorted(e.mappings, key=lambda m: m.target.start)
                        if m.source.artifact_id in e.inputs]
        for previous, current in zip(mapped_order, mapped_order[1:]):
            if current[0] < previous[0] or (current[0] == previous[0] and current[1] < previous[2]):
                b.append(_block("unsupported-reordering", e.event_id + ": mapped source order changes"))
        targets = []
        for m in e.mappings:
            if (m.source.artifact_id not in e.inputs or m.target.artifact_id != e.output or
                    not _valid_region(m.source, artifacts) or not _valid_region(m.target, artifacts)):
                b.append(_block("invalid-mapping", e.event_id + ": region identity/bounds invalid"))
                continue
            s, t = m.source, m.target
            if artifacts[s.artifact_id].text[s.start:s.end] != artifacts[t.artifact_id].text[t.start:t.end]:
                b.append(_block("changed-mapping", e.event_id + ": mapped content differs"))
            targets.append((t.start, t.end))
        for literal in e.literals:
            t = literal.target
            if (t.artifact_id != e.output or not _valid_region(t, artifacts) or
                    artifacts[t.artifact_id].text[t.start:t.end] != literal.text):
                b.append(_block("invalid-literal", e.event_id + ": inserted content is unsupported"))
            else:
                targets.append((t.start, t.end))
        cursor = 0
        for start, end in sorted(targets):
            if start != cursor:
                b.append(_block("output-map-gap", e.event_id + ": output mapping has gap/overlap"))
            cursor = end
        if cursor != len(artifacts[e.output].text):
            b.append(_block("output-map-gap", e.event_id + ": output tail not accounted for"))
        if e.operation == "exact-copy":
            if (len(e.inputs) != 1 or len(e.mappings) != 1 or e.literals or
                    not e.mappings or e.mappings[0].source.start != 0 or e.mappings[0].target.start != 0 or
                    e.mappings[0].source.end != len(artifacts[e.inputs[0]].text) or
                    e.mappings[0].target.end != len(artifacts[e.output].text)):
                b.append(_block("not-exact-copy", e.event_id + ": exact-copy claim not substantiated"))
        available.add(e.output)
    if len(outputs) != len(events):
        b.append(_block("output-reused", "transformation output identities must be unique"))
    return b


def verify_provenance(record, evidence):
    b = []
    if record.identity.snapshot != evidence.snapshot:
        b.append(_block("snapshot-binding", "record and supplied original snapshot differ"))
    b.extend(_block("snapshot-integrity", p) for p in verify_snapshot(evidence.snapshot))
    if record.required_context != evidence.declaration:
        b.append(_block("declaration-binding", "independent stage declaration differs"))
    if record.ordered_transformations != evidence.transformations:
        b.append(_block("transformation-binding", "record chain differs from supporting chain"))
    artifacts, problems = _artifacts(evidence)
    b.extend(problems)
    b.extend(_chain(evidence, artifacts))
    obs = evidence.boundary
    if obs is None or record.final_analyzer_input != obs:
        b.append(_block("boundary-binding", "actual final-boundary evidence absent or differs"))
    elif (obs.run_id != record.identity.run_id or obs.snapshot_digest != evidence.snapshot.digest or
          obs.stage != record.stage_identity or obs.artifact_id not in artifacts or obs.point != "final" or
          obs.after_controlled_limits is not True or obs.downstream_preserved is not True or
          not obs.observer or not obs.evidence_ref):
        b.append(_block("unproven-final-boundary", "actual availability after all controlled limits/downstream handling unproven"))
    required = {e.event_id for e in evidence.transformations or ()}
    required.add(evidence.snapshot.digest)
    if obs:
        required.add(obs.observation_id)
    if (record.provenance != evidence.provenance or
            not required.issubset(set(evidence.provenance.references or ()))):
        b.append(_block("unsupported-provenance-fields", "references do not support snapshot, chain, and final observation"))
    allowed = required | {e.evidence_ref for e in evidence.transformations or ()} | {
        evidence.declaration.declaration_id, evidence.declaration.evidence_ref}
    if obs:
        allowed.add(obs.evidence_ref)
    if set(record.provenance.references or ()) - allowed:
        b.append(_block("unresolved-provenance-reference", "populated reference has no supporting evidence"))
    return _result(b, tuple(sorted(required)))


def _reachable(region, events, final_id):
    """Return original-coordinate intervals surviving at final, independently of digests."""
    positions = [(region.artifact_id, region.start, region.end, region.start)]
    for e in events:
        additions = []
        for aid, start, end, origin in positions:
            for m in e.mappings or ():
                s, t = m.source, m.target
                if aid == s.artifact_id:
                    lo, hi = max(start, s.start), min(end, s.end)
                    if lo < hi:
                        additions.append((t.artifact_id, t.start + lo - s.start,
                                          t.start + hi - s.start, origin + lo - start))
        positions.extend(additions)
    return [(origin, origin + end - start) for aid, start, end, origin in positions if aid == final_id]


def _gaps(region, intervals):
    cursor, gaps = region.start, []
    for lo, hi in sorted(intervals):
        if lo > cursor:
            gaps.append((cursor, lo))
        cursor = max(cursor, hi)
    if cursor < region.end:
        gaps.append((cursor, region.end))
    return gaps


def reconcile_required_obligations(record, evidence):
    """Independent interval coverage. Untrusted chains never prove omissions."""
    b = []
    artifacts, integrity = _artifacts(evidence)
    chain_ok = (not integrity and not verify_snapshot(evidence.snapshot) and
                evidence.snapshot == record.identity.snapshot and
                evidence.transformations == record.ordered_transformations and not _chain(evidence, artifacts))
    obs = evidence.boundary
    derived_final = (obs is not None and (any(e.output == obs.artifact_id for e in evidence.transformations or ()) or
                                         any(u.decoded.artifact_id == obs.artifact_id for u in evidence.snapshot.units)))
    boundary_ok = (derived_final and obs is not None and obs == record.final_analyzer_input and obs.point == "final" and
                   obs.after_controlled_limits is True and obs.downstream_preserved is True and
                   obs.stage == record.stage_identity and obs.run_id == record.identity.run_id and
                   obs.snapshot_digest == record.identity.snapshot.digest and obs.artifact_id in artifacts and
                   obs.observer is not None and obs.evidence_ref is not None)
    refs = {evidence.declaration.declaration_id}
    if obs:
        refs.add(obs.observation_id)
    if (record.coverage_preservation != evidence.coverage_preservation or
            not refs.issubset(set(evidence.coverage_preservation.references or ())) or
            set(evidence.coverage_preservation.references or ()) - refs):
        b.append(_block("unsupported-coverage-fields", "independent reconciliation references unsupported"))
    obligations = record.required_context.obligations
    if not obligations:
        b.append(_block("unknown-obligations", "no declared obligations to reconcile"))
    for o in obligations or ():
        if not o.required:
            continue
        if (o.kind == Kind.UPSTREAM and o.role == "entire-producing-stage-result" and o.region is None):
            # Resolve only the fixed producing stage's unique completed result.
            # Its ENTIRE immutable content remains required, never a prefix.
            from dataclasses import replace
            producers = tuple(c for c in evidence.completions or () if
                              c.stage == o.upstream_stage and c.run_id == record.identity.run_id and
                              c.state == CompletionState.COMPLETE and c.evidence_ref and c.result_ref in artifacts)
            if len(producers) == 1:
                result = artifacts[producers[0].result_ref]
                o = replace(o, region=Region(result.artifact_id, 0, len(result.text)),
                            availability="available", used=True)
        if o.kind in (Kind.RELATIONSHIP, Kind.SUMMARY):
            b.append(_block("unsupported-role-proof", "text presence cannot establish relationship/summary sufficiency", o.obligation_id))
            continue
        if o.region is None or not _valid_region(o.region, artifacts):
            b.append(_block("unknown-required-material", "required content unavailable or invalid", o.obligation_id, o.region))
            continue
        if o.kind == Kind.SOURCE and not any(
                r.artifact_id == o.region.artifact_id and r.start <= o.region.start and r.end >= o.region.end
                for r in record.declared_scope.regions or ()):
            b.append(_block("undeclared-source", "source duty is outside original declared scope", o.obligation_id, o.region))
        if o.kind == Kind.UPSTREAM and (o.upstream_stage is None or not any(
                c.stage == o.upstream_stage and c.run_id == record.identity.run_id and
                c.state == CompletionState.COMPLETE and c.result_ref == o.region.artifact_id and c.evidence_ref
                for c in evidence.completions or ())):
            b.append(_block("unproven-upstream-result", "upstream artifact lacks attributable producing-stage result", o.obligation_id))
        if not chain_ok or not boundary_ok:
            b.append(_block("unknown-preservation", "chain or actual final availability unproven", o.obligation_id, o.region))
            continue
        intervals = _reachable(o.region, evidence.transformations or (), obs.artifact_id)
        for lo, hi in _gaps(o.region, intervals):
            missing = artifacts[o.region.artifact_id].text[lo:hi]
            # Missing attribution is not necessarily missing content: repeated or
            # inserted identical text needs an additional identity/region proof.
            proven_absent = missing not in artifacts[obs.artifact_id].text
            b.append(_block("required-loss" if proven_absent else "unmapped-required-region",
                            "required region absent from final content" if proven_absent else
                            "matching text exists but required region attribution is unproven",
                            o.obligation_id, Region(o.region.artifact_id, lo, hi), proven_absent))
        if o.availability != "available" or o.used is not True:
            b.append(_block("unresolved-availability-use", "required context/input availability or use unresolved", o.obligation_id))
    return _result(b, tuple(sorted(refs)))


def evaluate_match(record, evidence):
    """Return calculated status, preserving losses and unknowns; ignore claimed success.

    Failed work never changes delivery Match into completion. Missing downstream
    records remain blockers; this function never issues profile/route acceptance.
    """
    structure = validate_record_structure(record)
    provenance = verify_provenance(record, evidence)
    coverage = reconcile_required_obligations(record, evidence)
    blockers = list(structure.blockers + provenance.blockers + coverage.blockers)
    run_blockers = []
    run = record.required_stage_coverage
    for exclusion in record.exclusions_truncation or ():
        if exclusion in (evidence.snapshot.exclusions or ()):
            continue
        supported = (exclusion.chain_point in {e.event_id for e in evidence.transformations or ()} and
                     exclusion.region is not None and any(
                         b.proven_loss and b.region is not None and
                         b.region.artifact_id == exclusion.region.artifact_id and
                         b.region.start <= exclusion.region.start and b.region.end >= exclusion.region.end
                         for b in coverage.blockers))
        if not supported:
            blockers.append(_block("unsupported-exclusion", "populated exclusion lacks substantive loss evidence"))
    known_refs = set(provenance.evidence_refs + coverage.evidence_refs)
    if set(record.match_status.evidence_refs or ()) - known_refs:
        blockers.append(_block("unsupported-decision-evidence", "claimed decision cites unsupported evidence"))
    if run.record_refs != evidence.stage_records:
        blockers.append(_block("unsupported-stage-records", "required record references lack matching evidence"))
    if run.completions != evidence.completions:
        run_blockers.append(_block("unsupported-completions", "completion fields lack matching evidence"))
    completion = None
    for stage in run.required_stages or ():
        matches = [c for c in evidence.completions or () if c.stage == stage and c.run_id == record.identity.run_id]
        if len(matches) != 1:
            run_blockers.append(_block("missing-completion", f"missing/ambiguous completion: {stage.stage}/{stage.participant}"))
            continue
        c = matches[0]
        if stage == record.stage_identity:
            completion = c
        if (c.state != CompletionState.COMPLETE or not c.result_ref or not c.evidence_ref or not c.boundary_ref or
                (stage == record.stage_identity and (record.final_analyzer_input is None or
                 c.boundary_ref != record.final_analyzer_input.observation_id))):
            run_blockers.append(_block("incomplete-stage", f"completion not substantiated: {stage.stage}/{stage.participant}"))
    return Evaluation(_result(blockers, provenance.evidence_refs + coverage.evidence_refs),
                      structure, provenance, coverage, completion, tuple(run_blockers))
