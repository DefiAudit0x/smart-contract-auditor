"""G7 ready-step local exercise: bypass-route inventory enforcement.

Executes locally what can be executed without live delivery:
re-checks the pinned bypass/output/egress/spawn/dynamic/server/
response/console/logging inventories for unclassified sites and
boundary-order failures, and reports known bypasses honestly.

This is integration-kind local evidence only. Known legacy bypass
routes still exist, there is no live delivery, and no output
propagation proof: G7 remains OPEN, 0 steps close, Q6 remains
GATE FAIL / DO NOT QUALIFY. Nothing here can be submitted as
live evidence (see closure_batch7 intake, which rejects weaker
kinds for G7 steps).
"""
from dataclasses import dataclass

LOCAL_ONLY = "LOCAL_EXERCISE_ONLY"
ENFORCEMENT_OK = "ENFORCEMENT_OK_LOCAL"
ENFORCEMENT_FAIL = "ENFORCEMENT_FAIL_CLOSED"
EVIDENCE_KIND = "integration"  # never "live"

# Inventory keys that are routes around / out of the chain.
BYPASS_KEYS = (
    "direct_provider_calls",
    "output_callers",
    "egress_sites",
    "spawn_sites",
    "dynamic_sites",
    "server_bind_sites",
    "http_response_sites",
    "console_output_sites",
    "logging_output_sites",
)


@dataclass(frozen=True)
class RouteSummary:
    key: str
    total: int
    classified: int
    unclassified: int
    legacy_bypass: int


@dataclass(frozen=True)
class G7LocalResult:
    status: str
    enforcement: str
    evidence_kind: str
    summaries: tuple
    boundary_failures: int
    total_sites: int
    unclassified_sites: int
    known_legacy_bypasses: int
    steps_closed: int
    gates_closed: int
    q6: str
    reasons: tuple


def _summarize(key, sites):
    total = len(sites)
    unclassified = 0
    legacy = 0
    for site in sites:
        classification = getattr(site, "classification", None)
        if classification is None:
            unclassified += 1
        elif "legacy" in classification or "bypass" in classification:
            legacy += 1
    return RouteSummary(key, total, total - unclassified,
                        unclassified, legacy)


def evaluate_inventory(inventory):
    """Fail closed on any unclassified site or boundary failure.

    Known classified legacy bypasses do not fail enforcement
    (they are pinned), but they are counted and keep G7-1 open:
    pinning is not closing.
    """
    if type(inventory) is not dict:
        raise ValueError("inventory must be a dict")
    summaries = []
    for key in BYPASS_KEYS:
        sites = inventory.get(key)
        if sites is None:
            raise ValueError("missing inventory key: " + key)
        summaries.append(_summarize(key, sites))
    failures = inventory.get("boundary_order_failures")
    if failures is None:
        raise ValueError("missing boundary_order_failures")
    total = 0
    unclassified = 0
    legacy = 0
    for summary in summaries:
        total += summary.total
        unclassified += summary.unclassified
        legacy += summary.legacy_bypass
    reasons = []
    if unclassified > 0:
        reasons.append("unclassified bypass-route sites present")
    if len(failures) > 0:
        reasons.append("boundary-order failures present")
    if legacy > 0:
        reasons.append(
            "known legacy bypass routes remain pinned, not closed")
    reasons.append("no live delivery or output propagation proof")
    enforcement = ENFORCEMENT_OK
    if unclassified > 0 or len(failures) > 0:
        enforcement = ENFORCEMENT_FAIL
    return G7LocalResult(
        status=LOCAL_ONLY,
        enforcement=enforcement,
        evidence_kind=EVIDENCE_KIND,
        summaries=tuple(summaries),
        boundary_failures=len(failures),
        total_sites=total,
        unclassified_sites=unclassified,
        known_legacy_bypasses=legacy,
        steps_closed=0,
        gates_closed=0,
        q6="GATE FAIL / DO NOT QUALIFY",
        reasons=tuple(reasons),
    )


def run_local_exercise():
    """Run the real inventory locally (expensive; integration)."""
    from .g7_route_inventory import build_inventory
    return evaluate_inventory(build_inventory())
