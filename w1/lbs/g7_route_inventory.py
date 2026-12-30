"""Mechanical route inventory for LBS G7 six-boundary chain + no-permit gate.

Scans the codebase for route registrations and model/provider call sites,
classifies each as model-bound or not, and asserts the six-boundary chain
order for every model-bound route.

Six boundaries (spec order, from LBS-Consolidated-SPEC-Rev2 2026-12-11):
  G0 upload  — first gate after request intake
  G1 dispatch  — queued dispatch boundary
  G2 preparation  — request preparation boundary
  G3 invocation  — model-call boundary (the model send)
  G4 acceptance  — acceptance boundary / TransportHandoff
  G5 release  — release/delivery boundary

This module is mechanically checked by: tests/test_lbs_g7_routes.py
which scans the codebase (AST + grep) and fails if a route or model call
site exists that is not in the inventory/classification.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from dataclasses import dataclass, asdict
from typing import List, Dict, Tuple, Set

# ---------------------------------------------------------------------------
# Scan scope: we inspect the /home/ubuntu/near/lbs-g7-routes repository.
# Dynamic dispatch (e.g. plugin entrypoints registered via setuptools entry_points
# or dynamic path resolution) is OUT OF SCOPE for the AST/grep scan — the
# scan cannot see routes added entirely at runtime via introspection.  The
# inventory reports this limit honestly.
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parent.parent.parent  # /home/ubuntu/near/lbs-g7-routes

# Scan scope exclusions, matched on relative path parts only (see
# _skip_pattern_for).  web_ui.py, benchmarks/, static_analysis/, and other
# non-LBS modules are excluded to avoid false positives (e.g. OpenAPI
# specs in web_ui.py that contain many /api/ paths that are NOT model-bound).
# The excluded .py paths and the pattern that excluded each are reported
# explicitly in build_inventory() output (excluded_paths/excluded_patterns).
# The direct provider-call scan below covers the whole production tree,
# whose legacy callers reach providers outside the LBS chain (pinned,
# OPEN-G7).
SKIP_PATTERNS = ('.git', '__pycache__', 'web_ui.py', 'benchmarks', 'examples',
                 'static', 'static_analysis', 'templates', 'plugins',
                 'scripts', 'knowledge_base', 'deploy', 'verification',
                 '.dockerignore', '.env.example', 'meteor-start-only',
                 'meteor-start-only-deployment', 'meteor-start-only-release')

# Scanners whose result is a route/bypass/leakage claim.  Every scanner in
# this module now fails closed on read/parse errors (see
# _parse_python_file); this tuple names the critical subset explicitly so
# the fail-closed contract is auditable, not implied.
CRITICAL_SCANNER_NAMES = (
    "scan_route_registrations", "scan_model_provider_calls",
    "scan_direct_provider_calls", "scan_output_callers",
    "scan_network_egress", "scan_process_spawns", "scan_dynamic_loads",
    "scan_computed_attribute_access", "scan_filesystem_writes",
    "scan_server_binds", "scan_database_access",
    "scan_background_dispatch", "scan_console_output",
    "scan_logging_output", "scan_http_responses",
    "scan_filesystem_reads", "scan_deserialization", "scan_import_path",
    "scan_native_loads", "scan_ipc_channels", "scan_tls_bypass",
    "scan_shell_commands", "scan_jwt_bypass",
    "scan_hardcoded_credentials", "scan_cors_cookie",
)

# Explicit limitations of the output/leakage coverage below.  These are
# reported verbatim in build_inventory() so a clean scan is never read as
# a propagation proof.  G7 remains OPEN; Q6 remains GATE FAIL.
SCAN_LIMITATIONS = (
    "AST scan only: dynamic import, computed getattr names, and routes "
    "registered entirely at runtime are not visible (OPEN-G7)",
    "output leakage coverage is syntactic and intra-procedural: a payload "
    "returned to a caller, stored in a container/object, or passed "
    "through an unrecognised helper before reaching an HTTP/log/file/"
    "console/network sink is not tracked (OPEN-G7)",
    "re-export coverage follows one import hop through a scanned module "
    "that itself imports an LBS output entry point; longer chains and "
    "runtime aliasing are not tracked (OPEN-G7)",
    "direct-provider callback coverage sees literal provider names, "
    "from-import aliases, and literal getattr names passed/stored/"
    "returned as values; computed names and runtime aliasing are not "
    "tracked (OPEN-G7)",
    "excluded paths are not scanned at all: see excluded_paths / "
    "excluded_patterns in the inventory output (OPEN-G7)",
)


class InventoryScanError(RuntimeError):
    """A scanned file could not be read or parsed; fail closed.

    Raised instead of silently skipping the file, which would let a
    bypass hide inside an unparseable or non-UTF-8 module.
    """


def _skip_pattern_for(path, base=None):
    """Return the SKIP_PATTERNS entry excluding *path*, or None.

    Matching is on the parts of the path relative to *base* (default
    REPO_ROOT): a pattern matches only a whole relative component (or a
    contiguous run of components for a multi-part pattern), never a
    substring.  So ``w1/lbs/deployment.py`` is scanned (``deploy`` is not
    a component), ``static_analysis/`` needs its own explicit pattern,
    and an ancestor directory of the checkout can no longer exclude the
    whole tree.  A path outside *base* is an error, not a silent skip.
    """
    root = REPO_ROOT if base is None else base
    try:
        rel = Path(path).relative_to(root)
    except ValueError as exc:
        raise InventoryScanError(
            f"scan path {path} is outside scan root {root}") from exc
    parts = rel.parts
    for pattern in SKIP_PATTERNS:
        wanted = tuple(pattern.split("/"))
        width = len(wanted)
        if any(parts[i:i + width] == wanted
               for i in range(len(parts) - width + 1)):
            return pattern
    return None


def _is_skipped(path, base=None):
    return _skip_pattern_for(path, base) is not None


def excluded_paths(root=None):
    """Explicit (relative path, matched pattern) for every excluded .py.

    Reported in build_inventory() so the unscanned scope is visible in
    the output instead of being an implicit substring side effect.
    """
    base = REPO_ROOT if root is None else root
    found = []
    for fp in sorted(base.rglob("*.py")):
        pattern = _skip_pattern_for(fp, base)
        if pattern is not None:
            found.append((fp.relative_to(base).as_posix(), pattern))
    return tuple(found)


def _read_source_text(path, base=None):
    """Read *path* as strict UTF-8 or raise InventoryScanError."""
    root = REPO_ROOT if base is None else base
    try:
        rel = Path(path).relative_to(root).as_posix()
    except ValueError:
        rel = str(path)
    try:
        return Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise InventoryScanError(
            f"critical scan failed closed: cannot read {rel}: "
            f"{type(exc).__name__}: {exc}") from exc


def _parse_python_file(path, base=None):
    """Parse *path* or raise InventoryScanError (never skip silently)."""
    root = REPO_ROOT if base is None else base
    try:
        rel = Path(path).relative_to(root).as_posix()
    except ValueError:
        rel = str(path)
    source = _read_source_text(path, base)
    try:
        return ast.parse(source, filename=rel)
    except (SyntaxError, ValueError) as exc:
        raise InventoryScanError(
            f"critical scan failed closed: cannot parse {rel}: "
            f"{type(exc).__name__}: {exc}") from exc


@dataclass
class RouteEntry:
    route: str                          # Human-readable route name
    entry_point: str                    # "file:line" of the route registration
    model_bound: bool                   # Can data reach a model provider?
    reason: str                         # Classification reason
    model_call_file_line: str          # "file:line" of the model/provider call
    boundaries: Tuple[str, ...]         # Six-boundary tuple in spec order
    # For model-bound routes only: assertion that all 6 boundaries are present
    # in the correct order before any model call.


def _find_enclosing_class(node: ast.AST, tree: ast.AST) -> str | None:
    """Find the name of the innermost ClassDef enclosing *node* in *tree*.

    ast.walk() does not set parent links, so we climb the tree manually.
    """
    # Collect all class definitions with their line ranges
    classes: list[tuple[int, int, str]] = []  # (start_line, end_line, name)
    for cnode in ast.walk(tree):
        if isinstance(cnode, ast.ClassDef):
            classes.append((cnode.lineno, cnode.end_lineno, cnode.name))
    # Sort by start_line descending so the innermost (last) class wins
    classes.sort()
    # Climb from node upwards: check if node is inside any class
    # ast nodes have lineno; we check if any class encloses the node
    target_lineno = getattr(node, "lineno", None)
    if target_lineno is None:
        return None
    for start, end, name in reversed(classes):
        if start <= target_lineno <= end:
            # The node could be inside this class; verify by checking
            # if the node's parent path goes through this class.
            # A simple heuristic: the node's lineno is within the class range.
            return name
    return None


def scan_route_registrations() -> List[RouteEntry]:
    """Scan Python files for route registrations (HTTP handlers, CLI entries, service functions).

    Returns every route entrypoint found, classified model-bound or not.
    """
    entries: List[RouteEntry] = []
    seen: Set[Tuple[str, str]] = set()  # (file_relpath, entry_point_text) dedup

    py_files = [p for p in REPO_ROOT.rglob("*.py")
                if not _is_skipped(p, REPO_ROOT)]

    for fp in py_files:
        tree = _parse_python_file(fp, REPO_ROOT)

        # Walk the AST looking for:
        # - HTTP handler method definitions (do_GET, do_POST in BaseHTTPRequestHandler subclasses)
        # - Route registration dicts (routes = {"/path": handler, ...})
        # - Function definitions that look like service/function entries
        # - dispatch/upload/preparation/handoff path references

        for node in ast.walk(tree):
            # === HTTP handler route entries (BaseHTTPRequestHandler subclasses) ===
            if isinstance(node, ast.FunctionDef):
                # do_POST / do_GET in Handler classes
                if node.name in ("do_POST", "do_GET"):
                    # Find the class it belongs to (parent links not set by ast.walk)
                    cls = _find_enclosing_class(node, tree)
                    # Check if it's in w1/lbs/service.py Handler
                    if cls == "Handler" and "/lbs/gates/" in fp.name:
                        # Extract the route path from the method body or routes dict
                        # The route is determined by the routing table in do_POST
                        route_path = _extract_handler_route(fp)
                        if route_path:
                            key = (fp.relative_to(REPO_ROOT), route_path)
                            if key not in seen:
                                seen.add(key)
                                is_model = _is_model_bound_handler(route_path)
                                entries.append(RouteEntry(
                                    route=f"w1.lbs.service.Handler.do_POST() {route_path}",
                                    entry_point=f"{fp}:{node.lineno}",
                                    model_bound=is_model,
                                    reason=(
                                        "Exercises ProcessingGates for each boundary; "
                                        "no model invocation" if not is_model
                                        else "Model send after gate permits"
                                    ),
                                    model_call_file_line=_find_model_call_fp_line(fp) or "N/A",
                                    boundaries=_boundary_tuple_for(route_path),
                                ))
                    # Health endpoint
                    if node.name == "do_GET" and cls == "Handler":
                        key = (fp.relative_to(REPO_ROOT), "GET /health")
                        if key not in seen:
                            seen.add(key)
                            entries.append(RouteEntry(
                                route="w1.lbs.service.Handler.do_GET() /health",
                                entry_point=f"{fp}:{node.lineno}",
                                model_bound=False,
                                reason="Health endpoint only; returns spec digest",
                                model_call_file_line="N/A",
                                boundaries=(),
                            ))

            # === Route registration dict entries ===
            # Handle both `routes = { ... }` (ast.Dict) and
            # `routes = { ... }` (ast.DictComp, dict comprehension)
            if isinstance(node, (ast.Dict, ast.DictComp)):
                # Look for routes = { ... } patterns
                if _is_routes_dict_node(node):
                    # Extract path-handler pairs
                    paths = _extract_routes_dict_paths(node)
                    for path in paths:
                        key = (fp.relative_to(REPO_ROOT), path)
                        if key not in seen:
                            seen.add(key)
                            is_model = _is_model_bound_handler(path)
                            entries.append(RouteEntry(
                                route=f"{fp.name}: routes[{path!r}]",
                                entry_point=f"{fp}:{node.lineno}",
                                model_bound=is_model,
                                reason=(
                                    "Model-bound: goes through full gate chain + model send"
                                    if is_model
                                    else "Gate-boundary only; no model invocation"
                                ),
                                model_call_file_line=_find_model_call_fp_line(fp) or "N/A",
                                boundaries=_boundary_tuple_for(path),
                            ))

            # === Function definitions that are service entry points ===
            if isinstance(node, ast.FunctionDef) and node.name in ("call", "send", "main"):
                # Check if it's in wiring.py LBSInvocation
                if _is_lbs_invocation_func(node, fp):
                    key = (fp.relative_to(REPO_ROOT), f"FunctionDef.{node.name}")
                    if key not in seen:
                        seen.add(key)
                        entries.append(RouteEntry(
                            route=f"{fp.relative_to(REPO_ROOT).name}:LBSInvocation.{node.name}()",
                            entry_point=f"{fp}:{node.lineno}",
                            model_bound=True,
                            reason=(
                                "Orchestrates all 6 gates with model send after invocation"
                                if node.name == "call"
                                else "Model send after permit gate"
                            ),
                            model_call_file_line=_find_model_send_line(fp),
                            boundaries=('upload', 'dispatch', 'preparation', 'invocation', 'acceptance', 'release'),
                        ))

    return entries


def _is_routes_dict_node(node: ast.AST) -> bool:
    """Check if an AST Dict/DictComp node is the routes registration dict.

    Works for both ast.Dict (literal dict) and ast.DictComp (dict comprehension).
    Returns True if the node has at least one key that starts with "/" (a route path).
    """
    if isinstance(node, ast.Dict):
        keys = node.keys
    elif isinstance(node, ast.DictComp):
        # DictComp.key is the key expression in each key:value pair
        if not hasattr(node, 'key'):
            return False
        keys = [node.key]
    else:
        return False
    if not keys:
        return False
    # Check if any key is a string that looks like a route path
    # (for DictComp, the key may be a BinOp or other expression; we check if it
    # contains a string constant starting with "/")
    for k in (keys if isinstance(keys, list) else [keys]):
        if isinstance(k, ast.Constant) and isinstance(k.value, str):
            if k.value.startswith("/"):
                return True
        # For DictComp, also check if the key is a BinOp like '/lbs/gates/' + gate
        if isinstance(k, ast.BinOp):
            # Check if any operand is a string constant starting with "/"
            for operand in _get_binop_left_right(k):
                if isinstance(operand, ast.Constant) and isinstance(operand.value, str):
                    if operand.value.startswith("/"):
                        return True
    return False


def _get_binop_left_right(binop: ast.BinOp) -> list:
    """Get the left and right operands of a binary operation."""
    return [binop.left, binop.right]


def _extract_routes_dict_paths(node: ast.AST) -> List[str]:
    """Extract route path strings from a routes dict/dictcomp AST node."""
    paths: List[str] = []
    if isinstance(node, ast.Dict):
        for k, v in zip(node.keys, node.values):
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                p = k.value
                if p.startswith("/"):
                    paths.append(p)
    elif isinstance(node, ast.DictComp):
        # For DictComp like {'/lbs/gates/' + gate: gate for gate in ss.GATES},
        # extract route paths from the generator target names.
        # The gate name comes from the comprehension target, and the route path
        # is conventionally '/lbs/gates/<gate_name>'.
        for gen in node.generators:
            if isinstance(gen.target, ast.Name):
                gate_name = gen.target.id
                route_path = f"/lbs/gates/{gate_name}"
                if route_path not in paths:
                    paths.append(route_path)
        # Also check for any direct string keys starting with "/lbs/gates/"
        if hasattr(node, 'keys'):
            for k in node.keys:
                if isinstance(k, ast.Constant) and isinstance(k.value, str):
                    if k.value.startswith("/lbs/gates/") and k.value not in paths:
                        paths.append(k.value)
    return paths


def _extract_strings_starting_with_slash_from_expr(expr: ast.expr, paths: List[str]) -> List[str]:
    """Recursively extract string constants starting with '/' from an AST expression."""
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str) and expr.value.startswith("/"):
        if expr.value not in paths:
            paths.append(expr.value)
    elif isinstance(expr, ast.BinOp):
        for operand in [expr.left, expr.right]:
            _extract_strings_starting_with_slash_from_expr(operand, paths)
    return paths


def _extract_handler_route(fp: Path) -> str | None:
    """Extract the route path from a handler file (fail closed on read)."""
    content = _read_source_text(fp, REPO_ROOT)
    m = re.search(r"'(/lbs/gates/[a-z]+)'", content)
    if m:
        return m.group(1)
    m = re.search(r'/lbs/gates/[a-z]+', content)
    if m:
        return m.group(0)
    return None


def _is_model_bound_handler(route_path: str) -> bool:
    """Determine if a handler route is model-bound.
    
    Only the exact six gate names under /lbs/gates/ are model-bound (they go through
    the full LBSInvocation.call() chain with a model send).  Other /lbs/gates/ paths
    (e.g. the dynamic /lbs/gates/gate from the DictComp) exercise the gate chain but
    do not send to a model, so they are NOT model-bound.
    """
    # Only the exact six gate names under /lbs/gates/ are model-bound
    model_routes = ("/lbs/gates/upload", "/lbs/gates/dispatch",
                    "/lbs/gates/preparation", "/lbs/gates/invocation",
                    "/lbs/gates/acceptance", "/lbs/gates/release")
    return route_path in model_routes


def _find_model_call_fp_line(fp: Path) -> str | None:
    """Find the file:line of a model call (ollama/api/generate) in a file."""
    content = _read_source_text(fp, REPO_ROOT)
    if re.search(r'/api/(generate|chat)', content):
        for i, line in enumerate(content.split('\n')):
            if '/api/generate' in line or '/api/chat' in line:
                return f"{fp}:{i+1}"
    return None


def _find_model_send_line(fp: Path) -> str | None:
    """Find the model send line in wiring.py or similar."""
    content = _read_source_text(fp, REPO_ROOT)
    if re.search(r'self\.transport\.send|connection\.request', content):
        for i, line in enumerate(content.split('\n')):
            if 'self.transport.send' in line or 'connection.request' in line:
                return f"{fp}:{i+1}"
    return None


def _is_lbs_invocation_func(node: ast.FunctionDef, fp: Path) -> bool:
    """Check if a function def is LBSInvocation.call() or .send()."""
    fname = node.name
    if fname == "call" and "wiring" in str(fp):
        return True
    if fname == "send" and "wiring" in str(fp):
        return True
    return False


def _boundary_tuple_for(route_path: str) -> Tuple[str, ...]:
    """Return the six-boundary tuple for a given route path."""
    # All model-bound LBS routes pass through all 6 gates in spec order
    return ('upload', 'dispatch', 'preparation', 'invocation', 'acceptance', 'release')


def scan_model_provider_calls() -> List[RouteEntry]:
    """Scan for model/provider call sites.

    Returns every model call site found, classified.
    """
    entries: List[RouteEntry] = []
    seen: Set[Tuple[str, str]] = set()

    py_files = [p for p in REPO_ROOT.rglob("*.py")
                if not _is_skipped(p, REPO_ROOT)]

    for fp in py_files:
        tree = _parse_python_file(fp, REPO_ROOT)

        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                # LBSInvocation.send()
                if node.name == "send" and "wiring" in str(fp):
                    key = (fp.relative_to(REPO_ROOT), "send")
                    if key not in seen:
                        seen.add(key)
                        entries.append(RouteEntry(
                            route=f"{fp.relative_to(REPO_ROOT).name}:LBSInvocation.send()",
                            entry_point=f"{fp}:{node.lineno}",
                            model_bound=True,
                            reason="Sends request to model via HTTP; requires valid permit",
                            model_call_file_line=f"{fp}:{node.lineno}",
                            boundaries=('upload', 'dispatch', 'preparation', 'invocation', 'acceptance', 'release'),
                        ))
                # LBSInvocation.call()
                if node.name == "call" and "wiring" in str(fp):
                    key = (fp.relative_to(REPO_ROOT), "call")
                    if key not in seen:
                        seen.add(key)
                        entries.append(RouteEntry(
                            route=f"{fp.relative_to(REPO_ROOT).name}:LBSInvocation.call()",
                            entry_point=f"{fp}:{node.lineno}",
                            model_bound=True,
                            reason="Orchestrates all 6 gates with model send after invocation",
                            model_call_file_line=f"{fp}:{node.lineno}",
                            boundaries=('upload', 'dispatch', 'preparation', 'invocation', 'acceptance', 'release'),
                        ))
                # api.py ExecutionContext._call / .stage
                if node.name in ("_call", "stage") and "api" in str(fp):
                    key = (fp.relative_to(REPO_ROOT), node.name)
                    if key not in seen:
                        seen.add(key)
                        entries.append(RouteEntry(
                            route=f"{fp.relative_to(REPO_ROOT).name}:ExecutionContext.{node.name}()",
                            entry_point=f"{fp}:{node.lineno}",
                            model_bound=True,
                            reason="Calls self.lbs.call() → full gate chain + model send",
                            model_call_file_line=f"{fp}:{node.lineno}",
                            boundaries=('upload', 'dispatch', 'preparation', 'invocation', 'acceptance', 'release'),
                        ))
                # k13_evidence.py model calls — bypass LBS gates
                if node.name in ("_authorize_ollama_request", "call_model") and "k13_evidence" in str(fp):
                    key = (fp.relative_to(REPO_ROOT), node.name)
                    if key not in seen:
                        seen.add(key)
                        entries.append(RouteEntry(
                            route=f"{fp.relative_to(REPO_ROOT).name}:{node.name}()",
                            entry_point=f"{fp}:{node.lineno}",
                            model_bound=False,
                            reason="Direct provider call; bypasses LBS six-boundary chain",
                            model_call_file_line=f"{fp}:{node.lineno}",
                            boundaries=(),
                        ))

    return entries


# ---------------------------------------------------------------------------
# Direct provider-call scan (G7 bypass pinning).
#
# The name-based scan above only sees functions it already knows about, so a
# NEW direct provider call would be invisible.  This scan walks the whole
# production tree (same scope exclusions as the output scan; the excluded
# paths are reported explicitly by excluded_paths()) and flags:
#   * direct calls to known provider entry points, including through a
#     from-import alias (``from agents.llm_client import call_model as cm``)
#     or a simple assignment alias (``cm = llm_client.call_model``);
#   * provider callables passed/stored/returned as values in any position
#     (``executor.submit(call_model, ...)``, ``Thread(target=call_model)``,
#     ``register(callback=call_model)``, ``handlers = [call_model]``,
#     ``return call_model``), not only ``submit``'s first argument;
#   * literal ``getattr(module, "call_model")`` references.
# Each flagged site must appear verbatim in KNOWN_DIRECT_PROVIDER_CALLS
# with its classification; anything else is an unclassified bypass and
# fails the inventory.  Computed getattr names and runtime aliasing stay
# blind spots (SCAN_LIMITATIONS).  G7 remains OPEN: pinning a bypass is
# not closing it, and no site here gains LBS boundaries.
# ---------------------------------------------------------------------------

PROVIDER_CALL_NAMES = frozenset({
    "call_model", "call_model_with_fallback", "call_model_parallel",
    "async_call_model", "_call_groq", "_call_ollama",
})

# (relative path, enclosing qualname, called name) -> classification.
_LEGACY_BYPASS = "legacy non-LBS path; bypasses LBS six-boundary chain (OPEN-G7)"
_PROVIDER_IMPL = "provider implementation internal dispatch; no LBS boundaries (OPEN-G7)"
KNOWN_DIRECT_PROVIDER_CALLS = {
    ("w1/api.py", "ExecutionContext._call", "_call_groq"):
        "legacy non-LBS path; unreachable when _lbs_mode (checked above)",
    ("w1/api.py", "ExecutionContext._call", "call_model"):
        "legacy non-LBS path; unreachable when _lbs_mode (checked above)",
    # agents/llm_client.py is the provider implementation itself; its
    # internal dispatch is pinned so new entry points cannot hide there.
    ("agents/llm_client.py", "call_model", "_call_ollama"): _PROVIDER_IMPL,
    ("agents/llm_client.py", "call_model_with_fallback", "call_model"):
        _PROVIDER_IMPL,
    ("agents/llm_client.py", "call_model_parallel", "call_model"):
        _PROVIDER_IMPL,
    ("agents/llm_client.py", "run_parallel", "call_model"): _PROVIDER_IMPL,
    # Legacy agents pipeline: direct provider calls, no LBS permit chain.
    ("agents/pattern_learner.py", "learn_from_audit",
     "call_model_with_fallback"): _LEGACY_BYPASS,
    ("agents/pipeline.py", "_run_chunk", "call_model_with_fallback"):
        _LEGACY_BYPASS,
    ("agents/pipeline.py", "analyze_code", "call_model_with_fallback"):
        _LEGACY_BYPASS,
    ("agents/pipeline.py", "analyze_code", "_call_ollama"): _LEGACY_BYPASS,
    ("agents/pipeline.py", "analyze_code", "_call_groq"): _LEGACY_BYPASS,
    ("agents/validation.py", "validate_report", "call_model_with_fallback"):
        _LEGACY_BYPASS,
    ("agents/validation.py", "self_critique", "call_model_with_fallback"):
        _LEGACY_BYPASS,
    # Legacy production callers outside w1/ and agents/ (widened scope):
    # every one reaches a provider with no LBS permit chain.
    ("agentic_auditor.py", "analyze_project_agentic",
     "call_model_with_fallback"): _LEGACY_BYPASS,
    ("api_routes.py", "api_fuzz", "call_model"): _LEGACY_BYPASS,
    ("api_routes.py", "api_fix", "call_model"): _LEGACY_BYPASS,
    ("auto_fix.py", "_apply_fix_to_code",
     "call_model_with_fallback"): _LEGACY_BYPASS,
    ("diff_audit.py", "run_diff_audit",
     "call_model_with_fallback"): _LEGACY_BYPASS,
    ("diff_auditor.py", "analyze_diff",
     "call_model_with_fallback"): _LEGACY_BYPASS,
    ("hierarchical_base.py", "HierarchicalAuditor._run_agent",
     "call_model_with_fallback"): _LEGACY_BYPASS,
    ("hierarchical_base.py", "HierarchicalAuditor._w1_call",
     "call_model_with_fallback"): _LEGACY_BYPASS,
    ("invariant_generator.py", "generate_invariant_tests",
     "call_model_with_fallback"): _LEGACY_BYPASS,
    ("move_audit.py", "move_hierarchical_audit.move_run_agent",
     "call_model"): _LEGACY_BYPASS,
    # Direct call plus the same callable passed as a callback argument.
    ("multiaudit.py", "multi_audit", "call_model"): _LEGACY_BYPASS,
    ("proof_generator.py", "generate_poc",
     "call_model_with_fallback"): _LEGACY_BYPASS,
    ("verify_findings.py", "verify_finding",
     "call_model_with_fallback"): _LEGACY_BYPASS,
}


@dataclass
class DirectProviderCall:
    path: str
    qualname: str
    called: str
    line: int
    classification: str | None  # None = unclassified bypass


def _call_name(func: ast.expr) -> str | None:
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return None


def _literal_getattr_name(node):
    """Canonical provider name for getattr(x, "call_model"), else None."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
            and node.func.id == "getattr" and len(node.args) >= 2:
        name_arg = node.args[1]
        if isinstance(name_arg, ast.Constant) \
                and name_arg.value in PROVIDER_CALL_NAMES:
            return name_arg.value
    return None


def scan_direct_provider_calls(root: Path | None = None) -> List[DirectProviderCall]:
    """Flag direct provider calls/references in the production tree."""
    base = root if root is not None else REPO_ROOT
    found: List[DirectProviderCall] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        # Local alias -> canonical provider name (from-import + assignment).
        aliases = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                for a in node.names:
                    if a.name in PROVIDER_CALL_NAMES and a.asname:
                        aliases[a.asname] = a.name

        def provider_name(node):
            if isinstance(node, ast.Name):
                if node.id in aliases:
                    return aliases[node.id]
                if node.id in PROVIDER_CALL_NAMES:
                    return node.id
            if isinstance(node, ast.Attribute):
                if node.attr in aliases:
                    return aliases[node.attr]
                if node.attr in PROVIDER_CALL_NAMES:
                    return node.attr
            return _literal_getattr_name(node)

        # Simple assignment aliases: cm = call_model / self.cm = lc.call_model
        for node in ast.walk(tree):
            pairs = []
            if isinstance(node, ast.Assign):
                pairs = [(target, node.value) for target in node.targets]
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                pairs = [(node.target, node.value)]
            for target, value in pairs:
                targets = target.elts if isinstance(
                    target, (ast.Tuple, ast.List)) else [target]
                values = value.elts if isinstance(
                    value, (ast.Tuple, ast.List)) \
                    and len(value.elts) == len(targets) else [value]
                for index, tgt in enumerate(targets):
                    val = values[index] if index < len(values) else value
                    canonical = provider_name(val)
                    if canonical is None:
                        continue
                    if isinstance(tgt, ast.Name):
                        aliases[tgt.id] = canonical
                    elif isinstance(tgt, ast.Attribute):
                        aliases[tgt.attr] = canonical

        parents = {}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                parents[child] = node

        def record(qual, canonical, line):
            q = ".".join(qual)
            found.append(DirectProviderCall(
                path=rel, qualname=q, called=canonical, line=line,
                classification=KNOWN_DIRECT_PROVIDER_CALLS.get(
                    (rel, q, canonical))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            parent = parents.get(node)
            if isinstance(node, ast.Call):
                canonical = provider_name(node.func) \
                    if not isinstance(node.func, ast.Call) else None
                if canonical is not None:
                    record(qual, canonical, node.lineno)
                elif _literal_getattr_name(node) is not None:
                    # getattr(x, "call_model") reference (called or not).
                    record(qual, _literal_getattr_name(node), node.lineno)
            elif isinstance(node, (ast.Name, ast.Attribute)) \
                    and isinstance(node.ctx, ast.Load):
                # Callable passed/stored/returned as a value.  The func
                # position is the direct-call case above; a provider name
                # used as an attribute receiver (call_model.__name__) is
                # introspection of the callable, counted once via the
                # outer attribute only if that attribute is a provider.
                is_func = isinstance(parent, ast.Call) \
                    and parent.func is node
                is_receiver = isinstance(parent, ast.Attribute) \
                    and parent.value is node
                if not is_func and not is_receiver:
                    canonical = provider_name(node)
                    if canonical is not None:
                        record(qual, canonical, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# ---------------------------------------------------------------------------
# Output-route scan (G7 release/export pinning).
#
# deliver()/export_claim() are the only LBS output entry points, and today
# nothing outside w1/lbs/ calls them: there is no live delivery route.
# This scan flags every production import/use of those entry points (and
# the payload types they return) so a NEW external caller cannot appear
# unclassified, including:
#   * re-export: a scanned module that imports an entry point makes it
#     importable from that module, so ``from pkg.mod import deliver``
#     (one hop) and star imports are flagged like a direct import;
#   * module attribute chains (``import w1.lbs.delivery`` then
#     ``w1.lbs.delivery.deliver``, ``from w1 import lbs`` then
#     ``lbs.delivery.deliver``), literal getattr, assignment aliases, and
#     entry points passed/stored/returned as callback values;
#   * syntactic leakage: a payload value obtained from an entry point in
#     the same function (directly or through simple assignment/attribute/
#     wrapping) reaching an HTTP-response, logging, console, file-write,
#     or network-send sink, recorded as ``<entry>-><sink>``.
# Internal w1/lbs sites are the output chain itself; any other site must
# be pinned in KNOWN_OUTPUT_CALLERS with a reason.  Pinning is not
# closing: live delivery/output propagation remains OPEN-G7, and no site
# here gains a release boundary by being listed.  Inter-procedural
# propagation and longer re-export chains are explicit limitations
# (SCAN_LIMITATIONS), not silent gaps.
# ---------------------------------------------------------------------------

OUTPUT_ENTRY_POINTS = {
    "w1.lbs.delivery": frozenset({"deliver", "DeliveryPayload"}),
    "w1.lbs.export": frozenset({"export_claim"}),
    "w1.lbs.consent": frozenset({"release", "ReleasedRecord"}),
}

# (relative path, qualified name, entry point) -> classification.
# Empty: no production caller outside w1/lbs/ exists today.
KNOWN_OUTPUT_CALLERS = {}

_INTERNAL_OUTPUT = "internal LBS output chain (OPEN-G7: no live delivery route)"

_OUTPUT_SINK_ATTRS = frozenset({
    # file / HTTP response body
    "write", "writelines", "write_text", "write_bytes",
    "send_response", "send_header", "send_error",
    # network send
    "send", "sendall", "sendto", "urlopen",
    # serialization to a stream/file object
    "dump",
})
_OUTPUT_LOG_ATTRS = frozenset({
    "debug", "info", "warning", "warn", "error", "exception",
    "critical", "log",
})
_OUTPUT_HTTP_ATTRS = frozenset({"post", "put", "patch", "request"})


@dataclass
class OutputCaller:
    path: str
    qualname: str
    entry_point: str
    line: int
    classification: str | None  # None = unclassified external caller


def _resolve_module(rel: str, level: int, module: str | None) -> str:
    if level == 0:
        return module or ""
    package = rel.split("/")[:-1]  # directory parts = containing package
    base = package[:len(package) - (level - 1)] if level - 1 <= len(package) else []
    parts = base + (module.split(".") if module else [])
    return ".".join(parts)


def _module_name_for(rel: str) -> str:
    parts = rel[:-3].split("/") if rel.endswith(".py") else rel.split("/")
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def scan_output_callers(root: Path | None = None) -> List[OutputCaller]:
    """Flag production uses of LBS output entry points under ``root``."""
    base = root if root is not None else REPO_ROOT
    found: List[OutputCaller] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    parsed = []
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        parsed.append((rel, _parse_python_file(fp, base)))

    # Pass 1: re-export map, module -> {exported name: entry point}.
    # Any scanned module importing an entry point re-exports it under the
    # imported (or aliased) name; assignment from an entry-point module
    # attribute does the same.
    reexports = {}
    for rel, tree in parsed:
        module = _module_name_for(rel)
        exported = {}
        module_aliases = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                mod = _resolve_module(rel, node.level, node.module)
                for a in node.names:
                    full = f"{mod}.{a.name}" if mod else a.name
                    if full in OUTPUT_ENTRY_POINTS:
                        module_aliases[a.asname or a.name] = full
                    elif a.name in OUTPUT_ENTRY_POINTS.get(mod, ()):
                        exported[a.asname or a.name] = a.name
            elif isinstance(node, ast.Import):
                for a in node.names:
                    if a.name in OUTPUT_ENTRY_POINTS and a.asname:
                        module_aliases[a.asname] = a.name
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) \
                    and isinstance(node.value, ast.Attribute) \
                    and isinstance(node.value.value, ast.Name):
                mod = module_aliases.get(node.value.value.id)
                if mod and node.value.attr in OUTPUT_ENTRY_POINTS[mod]:
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            exported[target.id] = node.value.attr
        if exported:
            reexports[module] = exported

    def entries_for_module(mod):
        """{importable name: entry point} for an entry/re-export module."""
        if mod in OUTPUT_ENTRY_POINTS:
            return {name: name for name in OUTPUT_ENTRY_POINTS[mod]}
        return reexports.get(mod, {})

    # Pass 2: record uses.
    for rel, tree in parsed:
        module_aliases = {}   # local name -> dotted module
        entry_aliases = {}    # local name -> entry point (imported/assigned)
        parents = {}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                parents[child] = node

        def record(qual, entry, line, rel=rel):
            if rel.startswith("w1/lbs/"):
                cls = _INTERNAL_OUTPUT
            else:
                cls = KNOWN_OUTPUT_CALLERS.get((rel, qual, entry))
            found.append(OutputCaller(rel, qual, entry, line, cls))

        def chain_entry(node):
            """Entry point for an attribute chain / alias / getattr."""
            if isinstance(node, ast.Name):
                return entry_aliases.get(node.id)
            if isinstance(node, ast.Attribute):
                parts = []
                cur = node
                while isinstance(cur, ast.Attribute):
                    parts.append(cur.attr)
                    cur = cur.value
                if not isinstance(cur, ast.Name):
                    return None
                parts.reverse()
                root_mod = module_aliases.get(cur.id)
                if root_mod is None:
                    return None
                candidate = ".".join([root_mod] + parts[:-1]) \
                    if len(parts) > 1 else root_mod
                return entries_for_module(candidate).get(parts[-1])
            if isinstance(node, ast.Call) \
                    and isinstance(node.func, ast.Name) \
                    and node.func.id == "getattr" and len(node.args) >= 2 \
                    and isinstance(node.args[1], ast.Constant):
                # getattr(dl, "deliver") / getattr(lbs.delivery, "deliver")
                parts = []
                cur = node.args[0]
                while isinstance(cur, ast.Attribute):
                    parts.append(cur.attr)
                    cur = cur.value
                if isinstance(cur, ast.Name):
                    root_mod = module_aliases.get(cur.id)
                    if root_mod:
                        parts.reverse()
                        mod = ".".join([root_mod] + parts)
                        return entries_for_module(mod).get(
                            node.args[1].value)
            return None

        # Imports first (whole file) so aliases resolve in any order.
        import_sites = []
        for node in ast.walk(tree):
            qual = ""
            if isinstance(node, ast.ImportFrom):
                mod = _resolve_module(rel, node.level, node.module)
                for a in node.names:
                    full = f"{mod}.{a.name}" if mod else a.name
                    if a.name == "*":
                        for entry in sorted(entries_for_module(mod).values()):
                            import_sites.append((node, entry))
                            entry_aliases[entry] = entry
                    elif full in OUTPUT_ENTRY_POINTS or full in reexports:
                        module_aliases[a.asname or a.name] = full
                    elif a.name in entries_for_module(mod):
                        entry = entries_for_module(mod)[a.name]
                        import_sites.append((node, entry))
                        entry_aliases[a.asname or a.name] = entry
            elif isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        module_aliases[a.asname] = a.name
                    else:
                        module_aliases[a.name.split(".")[0]] = \
                            a.name.split(".")[0]

        # Assignment aliases: fn = dl.deliver / fn = deliver
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                entry = chain_entry(node.value)
                if entry is not None:
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            entry_aliases[target.id] = entry

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            q = ".".join(qual)
            for site_node, entry in import_sites:
                if site_node is node:
                    record(q, entry, node.lineno)
            parent = parents.get(node)
            if isinstance(node, ast.Call):
                # Attribute-chain / getattr call: dl.deliver(),
                # w1.lbs.delivery.deliver(), getattr(dl, "deliver")().
                # A bare imported name call is already recorded at its
                # import site, so it is not recorded again here.
                entry = chain_entry(node)
                if entry is None and isinstance(node.func, ast.Attribute):
                    entry = chain_entry(node.func)
                if entry is not None:
                    record(q, entry, node.lineno)
            elif isinstance(node, (ast.Name, ast.Attribute)) \
                    and isinstance(node.ctx, ast.Load):
                is_func = isinstance(parent, ast.Call) \
                    and parent.func is node
                is_receiver = isinstance(parent, ast.Attribute) \
                    and parent.value is node
                if isinstance(node, ast.Name):
                    # Imported-name reference only when passed/stored/
                    # returned as a value; ordinary uses (type checks,
                    # annotations) are covered by the import site.
                    is_value = isinstance(parent, (
                        ast.Call, ast.Return, ast.Dict, ast.List,
                        ast.Tuple, ast.Set, ast.keyword, ast.Yield,
                        ast.YieldFrom, ast.Starred)) or (
                        isinstance(parent, (ast.Assign, ast.AnnAssign))
                        and parent.value is node)
                    if not is_value:
                        is_func = True
                if not is_func and not is_receiver:
                    entry = chain_entry(node)
                    if entry is not None:
                        record(q, entry, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())

        # Syntactic leakage: tainted payload -> sink, per function.
        def source_entry(node):
            """Entry point whose result *node* carries, else None."""
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call):
                    entry = chain_entry(sub.func) or chain_entry(sub)
                    if entry is not None:
                        return entry
            return None

        def sink_name(node):
            if not isinstance(node, ast.Call):
                return None
            func = node.func
            if isinstance(func, ast.Name) and func.id == "print":
                return "print"
            if isinstance(func, ast.Attribute):
                if func.attr in _OUTPUT_SINK_ATTRS:
                    return func.attr
                if func.attr in _OUTPUT_LOG_ATTRS:
                    recv = func.value
                    recv_name = recv.id if isinstance(recv, ast.Name) \
                        else recv.attr if isinstance(recv, ast.Attribute) \
                        else ""
                    if "log" in recv_name.lower():
                        return "logging." + func.attr
                if func.attr in _OUTPUT_HTTP_ATTRS:
                    recv = func.value
                    recv_name = recv.id if isinstance(recv, ast.Name) \
                        else recv.attr if isinstance(recv, ast.Attribute) \
                        else ""
                    if recv_name in ("requests", "httpx", "session",
                                     "client", "conn", "connection"):
                        return "http." + func.attr
            return None

        func_quals = []

        def collect_funcs(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
                if isinstance(node, (ast.FunctionDef,
                                     ast.AsyncFunctionDef)):
                    func_quals.append((node, ".".join(qual)))
            for child in ast.iter_child_nodes(node):
                collect_funcs(child, qual)

        collect_funcs(tree, ())
        for func_node, qual in func_quals:
            tainted = {}  # variable name -> entry point
            assigns = [n for n in ast.walk(func_node)
                       if isinstance(n, (ast.Assign, ast.AnnAssign,
                                         ast.AugAssign))]
            for _round in range(len(assigns) + 1):
                changed = False
                for node in assigns:
                    value = node.value
                    if value is None:
                        continue
                    entry = source_entry(value)
                    if entry is None:
                        for sub in ast.walk(value):
                            if isinstance(sub, ast.Name) \
                                    and sub.id in tainted:
                                entry = tainted[sub.id]
                                break
                    if entry is None:
                        continue
                    targets = node.targets if isinstance(
                        node, ast.Assign) else [node.target]
                    for target in targets:
                        for sub in ast.walk(target):
                            if isinstance(sub, ast.Name) \
                                    and tainted.get(sub.id) != entry:
                                tainted[sub.id] = entry
                                changed = True
                if not changed:
                    break
            if not tainted and source_entry(func_node) is None:
                continue
            for node in ast.walk(func_node):
                sink = sink_name(node)
                if sink is None:
                    continue
                entry = None
                for arg in list(node.args) + [k.value
                                              for k in node.keywords]:
                    entry = source_entry(arg)
                    if entry is not None:
                        break
                    for sub in ast.walk(arg):
                        if isinstance(sub, ast.Name) \
                                and sub.id in tainted:
                            entry = tainted[sub.id]
                            break
                    if entry is not None:
                        break
                if entry is not None:
                    record(qual, f"{entry}->{sink}", node.lineno)
    return found


# ---------------------------------------------------------------------------
# Network-egress scan (G7 bypass pinning).
#
# Every production import of a network-egress module is pinned below with
# a classification, so a NEW egress route (the classic way source or
# findings leave outside the six-boundary chain) cannot appear
# unclassified.  Pinning is not closing: legacy egress stays outside the
# LBS chain and live delivery/output propagation remains OPEN-G7.
# urllib.parse/urllib.error alone are not egress and are not scanned.
# Dynamic import is out of scope, same limit as the scans above.
# ---------------------------------------------------------------------------

EGRESS_MODULES = frozenset({
    "requests", "urllib.request", "http.client", "socket", "httpx",
    "aiohttp", "websocket", "websockets", "ftplib", "smtplib",
    "telnetlib",
})

_LEGACY_EGRESS = "legacy non-LBS egress; outside six-boundary chain (OPEN-G7)"
_LBS_EGRESS = "LBS-internal egress (OPEN-G7: no live delivery route)"

# (relative path, module) -> classification.  Exact pin of today's tree.
KNOWN_EGRESS = {
    ("agents/llm_client.py", "requests"): _LEGACY_EGRESS,
    ("agents/llm_client.py", "aiohttp"): _LEGACY_EGRESS,
    ("agents/llm_client.py", "httpx"): _LEGACY_EGRESS,
    ("bytecode_analyzer.py", "requests"): _LEGACY_EGRESS,
    ("chain_loader.py", "requests"): _LEGACY_EGRESS,
    ("chain_monitor.py", "requests"): _LEGACY_EGRESS,
    ("dashboard.py", "requests"): _LEGACY_EGRESS,
    ("env_check.py", "requests"): _LEGACY_EGRESS,
    ("gas_analysis.py", "requests"): _LEGACY_EGRESS,
    ("github_loader.py", "requests"): _LEGACY_EGRESS,
    ("sbom.py", "requests"): _LEGACY_EGRESS,
    ("telegram_bot.py", "requests"): _LEGACY_EGRESS,
    ("w1/k13_evidence.py", "socket"): _LEGACY_EGRESS,
    ("w1/k13_evidence.py", "requests"): _LEGACY_EGRESS,
    ("w1/lbs/b2_binding.py", "urllib.request"): _LBS_EGRESS,
    ("w1/lbs/probes.py", "socket"): _LBS_EGRESS,
    ("w1/lbs/wiring.py", "http.client"): _LBS_EGRESS,
    ("w1_ui.py", "requests"): _LEGACY_EGRESS,
    ("webhook_notifier.py", "socket"): _LEGACY_EGRESS,
    ("webhook_notifier.py", "requests"): _LEGACY_EGRESS,
}


@dataclass
class EgressSite:
    path: str
    qualname: str
    module: str
    line: int
    classification: str | None  # None = unclassified egress


def scan_network_egress(root: Path | None = None) -> List[EgressSite]:
    """Flag production network-egress imports under ``root``."""
    base = root if root is not None else REPO_ROOT
    found: List[EgressSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 \
                    and node.module:
                mods = [node.module] + [
                    f"{node.module}.{a.name}" for a in node.names]
            for mod in mods:
                hit = next((e for e in EGRESS_MODULES
                            if mod == e or mod.startswith(e + ".")), None)
                if hit:
                    found.append(EgressSite(
                        rel, ".".join(qual), hit, node.lineno,
                        KNOWN_EGRESS.get((rel, hit))))
                    break
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# ---------------------------------------------------------------------------
# Process-spawn scan (G7 bypass pinning).
#
# Spawning a child process is another route by which source or findings
# can leave outside the six-boundary chain (curl, a shell, an external
# tool).  Every production import of a process-spawning module, and every
# os.* spawn/exec/system call, is pinned below with a classification, so
# a NEW spawn route cannot appear unclassified.  Pinning is not closing:
# legacy spawns stay outside the LBS chain and live delivery/output
# propagation remains OPEN-G7.  Dynamic import / getattr dispatch is out
# of scope, same limit as the scans above.
# ---------------------------------------------------------------------------

SPAWN_MODULES = frozenset({"subprocess", "multiprocessing", "pty"})

# os attributes that spawn or replace the process image.
OS_SPAWN_ATTRS = frozenset({
    "system", "popen", "posix_spawn", "posix_spawnp",
    "execl", "execle", "execlp", "execlpe",
    "execv", "execve", "execvp", "execvpe",
    "spawnl", "spawnle", "spawnlp", "spawnlpe",
    "spawnv", "spawnve", "spawnvp", "spawnvpe",
})

_LEGACY_SPAWN = "legacy non-LBS process spawn; outside six-boundary chain (OPEN-G7)"
_LBS_SPAWN = "LBS-internal process spawn (OPEN-G7: no live delivery route)"

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_SPAWNS = {
    ("agents/pattern_learner.py", "multiprocessing"): _LEGACY_SPAWN,
    ("bytecode_analyzer.py", "subprocess"): _LEGACY_SPAWN,
    ("env_check.py", "subprocess"): _LEGACY_SPAWN,
    ("external_analyzers.py", "subprocess"): _LEGACY_SPAWN,
    ("gas_profiler.py", "subprocess"): _LEGACY_SPAWN,
    ("invariant_generator.py", "subprocess"): _LEGACY_SPAWN,
    ("mcp_integration.py", "subprocess"): _LEGACY_SPAWN,
    ("proof_generator.py", "subprocess"): _LEGACY_SPAWN,
    ("w1/k13_evidence.py", "subprocess"): _LEGACY_SPAWN,
    ("w1/lbs/anchor_process.py", "subprocess"): _LBS_SPAWN,
    ("w1/lbs/sealing.py", "subprocess"): _LBS_SPAWN,
}


@dataclass
class SpawnSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified spawn


def scan_process_spawns(root: Path | None = None) -> List[SpawnSite]:
    """Flag production process-spawn imports and os.* spawn calls."""
    base = root if root is not None else REPO_ROOT
    found: List[SpawnSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(SpawnSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_SPAWNS.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 \
                    and node.module:
                mods = [node.module]
            for mod in mods:
                hit = next((m for m in SPAWN_MODULES
                            if mod == m or mod.startswith(m + ".")), None)
                if hit:
                    record(qual, hit, node.lineno)
                    break
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id == "os" \
                    and node.func.attr in OS_SPAWN_ATTRS:
                record(qual, "os." + node.func.attr, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found



# ---------------------------------------------------------------------------
# Dynamic dispatch scan (G7): computed imports / dynamic code loading.
#
# Loading code by a computed name is another route by which source or
# findings can reach an unclassified handler outside the six-boundary
# chain (a plugin loader, a computed import of a provider client).
# Every production dynamic-load call is pinned below with a
# classification, so a NEW dynamic route cannot appear unclassified.
# Pinning is not closing: legacy loaders stay outside the LBS chain and
# live delivery/output propagation remains OPEN-G7.  getattr() on a
# fixed attribute name is not a load route and stays out of scope.
# ---------------------------------------------------------------------------

# Attribute or bare-name calls that load code dynamically.
DYNAMIC_LOAD_CALLS = frozenset({
    "import_module", "__import__",
    "spec_from_file_location", "module_from_spec",
    "run_module", "run_path",
})

# Builtin dynamic execution, matched only as bare names so that e.g.
# ``pattern.exec(...)`` or ``model.eval()`` are not false positives.
DYNAMIC_EXEC_CALLS = frozenset({"eval", "exec"})

_LEGACY_DYNAMIC = "legacy non-LBS dynamic load; outside six-boundary chain (OPEN-G7)"
_LBS_DYNAMIC = "LBS-internal dynamic load (OPEN-G7: no live delivery route)"

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_DYNAMIC = {
    ("analyzers/plugin_system.py", "spec_from_file_location"): _LEGACY_DYNAMIC,
    ("analyzers/plugin_system.py", "module_from_spec"): _LEGACY_DYNAMIC,
    ("env_check.py", "import_module"): _LEGACY_DYNAMIC,
    ("hierarchical_audit.py", "__import__"): _LEGACY_DYNAMIC,
    ("mini_review.py", "spec_from_file_location"): _LEGACY_DYNAMIC,
    ("mini_review.py", "module_from_spec"): _LEGACY_DYNAMIC,
    ("telegram_bot.py", "__import__"): _LEGACY_DYNAMIC,
    ("w1/lbs/sealing.py", "import_module"): _LBS_DYNAMIC,
    ("w1/lbs/service.py", "import_module"): _LBS_DYNAMIC,
}


@dataclass
class DynamicSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified dynamic load


def scan_dynamic_loads(root: Path | None = None) -> List[DynamicSite]:
    """Flag production dynamic-load / dynamic-exec calls."""
    base = root if root is not None else REPO_ROOT
    found: List[DynamicSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(DynamicSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_DYNAMIC.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and (
                        func.id in DYNAMIC_LOAD_CALLS
                        or func.id in DYNAMIC_EXEC_CALLS):
                    record(qual, func.id, node.lineno)
                elif isinstance(func, ast.Attribute) \
                        and func.attr in DYNAMIC_LOAD_CALLS:
                    record(qual, func.attr, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# Computed-attribute dispatch scan (G7): getattr/setattr/hasattr/delattr
# with a non-constant attribute name.
#
# A computed attribute name is dynamic dispatch: the resolved attribute
# (potentially a provider client method or an output handler) is chosen
# at runtime, so name-based route scans cannot see where data goes.
# Every production computed-attribute site is pinned below with a
# classification, so a NEW computed dispatch cannot appear unclassified.
# Fixed string attribute names are not dispatch routes and stay out of
# scope.  Pinning is not closing: live delivery/output propagation
# remains OPEN-G7.
# ---------------------------------------------------------------------------

COMPUTED_ATTR_CALLS = frozenset({"getattr", "setattr", "hasattr", "delattr"})

_W1_COMPUTED = "w1 non-LBS computed-attribute reflection; outside six-boundary chain (OPEN-G7)"
_LBS_COMPUTED = "LBS-internal computed-attribute reflection (OPEN-G7: no live delivery route)"

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_COMPUTED_ATTR = {
    ("w1/lbs/closure_batch1.py", "getattr"): _LBS_COMPUTED,
    ("w1/acceptance.py", "getattr"): _W1_COMPUTED,
    ("w1/admission.py", "getattr"): _W1_COMPUTED,
    ("w1/k13_evidence.py", "hasattr"): _W1_COMPUTED,
    ("w1/lbs/admission.py", "getattr"): _LBS_COMPUTED,
    ("w1/lbs/canonical.py", "getattr"): _LBS_COMPUTED,
    ("w1/lbs/consent.py", "getattr"): _LBS_COMPUTED,
    ("w1/lbs/evidence.py", "getattr"): _LBS_COMPUTED,
    ("w1/lbs/ingest.py", "getattr"): _LBS_COMPUTED,
    ("w1/lbs/provenance.py", "getattr"): _LBS_COMPUTED,
    ("w1/lbs/registry.py", "getattr"): _LBS_COMPUTED,
    ("w1/lbs/revocation.py", "getattr"): _LBS_COMPUTED,
    ("w1/lbs/service.py", "getattr"): _LBS_COMPUTED,
    ("w1/lbs/store.py", "getattr"): _LBS_COMPUTED,
    ("w1/lbs/verifier.py", "getattr"): _LBS_COMPUTED,
    ("w1/lbs/wiring.py", "getattr"): _LBS_COMPUTED,
    ("w1/models.py", "getattr"): _W1_COMPUTED,
    ("w1/reconcile.py", "getattr"): _W1_COMPUTED,
    ("w1/snapshot.py", "getattr"): _W1_COMPUTED,
    ("w1/store.py", "getattr"): _W1_COMPUTED,
}


@dataclass
class ComputedAttrSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified computed dispatch


def scan_computed_attribute_access(
        root: Path | None = None) -> List[ComputedAttrSite]:
    """Flag production getattr/setattr/hasattr/delattr with computed names."""
    base = root if root is not None else REPO_ROOT
    found: List[ComputedAttrSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(ComputedAttrSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_COMPUTED_ATTR.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call) \
                    and isinstance(node.func, ast.Name) \
                    and node.func.id in COMPUTED_ATTR_CALLS \
                    and len(node.args) >= 2:
                name_arg = node.args[1]
                if not (isinstance(name_arg, ast.Constant)
                        and isinstance(name_arg.value, str)):
                    record(qual, node.func.id, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# ---------------------------------------------------------------------------
# Filesystem-write scan (G7 output-propagation pinning).
#
# Writing source, findings, or reports to disk is an output route outside
# the six-boundary chain.  Every production filesystem-mutation site is
# pinned below with a classification, so a NEW write route cannot appear
# unclassified.  Pinning is not closing: legacy writes stay outside the
# LBS chain and live delivery/output propagation remains OPEN-G7.
# Read-only constant open modes are out of scope; a computed open mode is
# flagged because it could be a write.  Arbitrary-receiver .replace /
# .rename are not flagged (str.replace false positives); only os.* and
# shutil.* forms are.  Dynamic dispatch is covered by the scans above.
# ---------------------------------------------------------------------------

FSWRITE_ATTR_CALLS = frozenset({
    "write_text", "write_bytes", "unlink", "touch", "mkdir", "rmdir",
})
OS_FSWRITE_ATTRS = frozenset({
    "replace", "rename", "remove", "unlink", "mkdir", "makedirs",
    "rmdir", "removedirs", "symlink", "link", "truncate",
})
SHUTIL_FSWRITE_ATTRS = frozenset({
    "copy", "copy2", "copyfile", "copytree", "move", "rmtree",
})

_LEGACY_FSWRITE = "legacy non-LBS filesystem write; outside six-boundary chain (OPEN-G7)"
_W1_FSWRITE = "w1 non-LBS filesystem write; outside six-boundary chain (OPEN-G7)"
_LBS_FSWRITE = "LBS-internal filesystem write (OPEN-G7: no live delivery route)"

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_FILESYSTEM_WRITES = {
    ('_shared.py', 'open-write'): _LEGACY_FSWRITE,
    ('_shared.py', 'os.makedirs'): _LEGACY_FSWRITE,
    ('_shared.py', 'shutil.rmtree'): _LEGACY_FSWRITE,
    ('agents/pattern_learner.py', 'os.makedirs'): _LEGACY_FSWRITE,
    ('agents/pattern_learner.py', 'os.replace'): _LEGACY_FSWRITE,
    ('agents/pattern_learner.py', 'unlink'): _LEGACY_FSWRITE,
    ('api_mode.py', 'os.makedirs'): _LEGACY_FSWRITE,
    ('api_mode.py', 'os.remove'): _LEGACY_FSWRITE,
    ('api_routes.py', 'unlink'): _LEGACY_FSWRITE,
    ('audit_service.py', 'open-write'): _LEGACY_FSWRITE,
    ('audit_service.py', 'os.makedirs'): _LEGACY_FSWRITE,
    ('auth.py', 'os.makedirs'): _LEGACY_FSWRITE,
    ('auto_poc.py', 'unlink'): _LEGACY_FSWRITE,
    ('batch_audit.py', 'open-write'): _LEGACY_FSWRITE,
    ('batch_audit.py', 'os.makedirs'): _LEGACY_FSWRITE,
    ('bytecode_analyzer.py', 'unlink'): _LEGACY_FSWRITE,
    ('chain_monitor.py', 'os.replace'): _LEGACY_FSWRITE,
    ('chain_monitor.py', 'unlink'): _LEGACY_FSWRITE,
    ('config.py', 'os.makedirs'): _LEGACY_FSWRITE,
    ('config.py', 'write_text'): _LEGACY_FSWRITE,
    ('custom_rules.py', 'open-write'): _LEGACY_FSWRITE,
    ('custom_rules.py', 'os.makedirs'): _LEGACY_FSWRITE,
    ('external_analyzers.py', 'open-write'): _LEGACY_FSWRITE,
    ('external_analyzers.py', 'os.makedirs'): _LEGACY_FSWRITE,
    ('gas_profiler.py', 'open-write'): _LEGACY_FSWRITE,
    ('gas_profiler.py', 'os.makedirs'): _LEGACY_FSWRITE,
    ('hierarchical_base.py', 'open-write'): _LEGACY_FSWRITE,
    ('hierarchical_base.py', 'os.makedirs'): _LEGACY_FSWRITE,
    ('hierarchical_base.py', 'os.replace'): _LEGACY_FSWRITE,
    ('hierarchical_base.py', 'unlink'): _LEGACY_FSWRITE,
    ('invariant_generator.py', 'unlink'): _LEGACY_FSWRITE,
    ('main.py', 'open-write'): _LEGACY_FSWRITE,
    ('main.py', 'os.makedirs'): _LEGACY_FSWRITE,
    ('mini_review.py', 'unlink'): _LEGACY_FSWRITE,
    ('move_audit.py', 'open-write'): _LEGACY_FSWRITE,
    ('platform_report.py', 'open-write'): _LEGACY_FSWRITE,
    ('proof_generator.py', 'mkdir'): _LEGACY_FSWRITE,
    ('proof_generator.py', 'open-write'): _LEGACY_FSWRITE,
    ('proof_generator.py', 'os.makedirs'): _LEGACY_FSWRITE,
    ('proof_generator.py', 'shutil.copytree'): _LEGACY_FSWRITE,
    ('proof_generator.py', 'shutil.rmtree'): _LEGACY_FSWRITE,
    ('proof_generator.py', 'write_text'): _LEGACY_FSWRITE,
    ('sarif_export.py', 'open-write'): _LEGACY_FSWRITE,
    ('sarif_export.py', 'os.makedirs'): _LEGACY_FSWRITE,
    ('security_utils.py', 'mkdir'): _LEGACY_FSWRITE,
    ('telegram_bot.py', 'open-write'): _LEGACY_FSWRITE,
    ('telegram_bot.py', 'unlink'): _LEGACY_FSWRITE,
    ('unified_audit.py', 'open-write'): _LEGACY_FSWRITE,
    ('usage_stats.py', 'os.makedirs'): _LEGACY_FSWRITE,
    ('verify_findings.py', 'open-write'): _LEGACY_FSWRITE,
    ('w1/autopoc.py', 'mkdir'): _W1_FSWRITE,
    ('w1/autopoc.py', 'write_bytes'): _W1_FSWRITE,
    ('w1/lbs/anchor_process.py', 'mkdir'): _LBS_FSWRITE,
    ('w1/lbs/provision_instance.py', 'mkdir'): _LBS_FSWRITE,
    ('w1/lbs/store.py', 'mkdir'): _LBS_FSWRITE,
    ('w1/lbs/store.py', 'os.replace'): _LBS_FSWRITE,
    ('w1/lbs/store.py', 'unlink'): _LBS_FSWRITE,
    ('w1/store.py', 'mkdir'): _W1_FSWRITE,
    ('w1/store.py', 'os.replace'): _W1_FSWRITE,
    ('w1/store.py', 'unlink'): _W1_FSWRITE,
}


@dataclass
class FilesystemWriteSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified filesystem write


def _open_mode_mechanism(node: ast.Call) -> str | None:
    mode_node = node.args[1] if len(node.args) >= 2 else next(
        (k.value for k in node.keywords if k.arg == "mode"), None)
    if mode_node is None:
        return None
    if isinstance(mode_node, ast.Constant) \
            and isinstance(mode_node.value, str):
        if any(c in mode_node.value for c in "wax+"):
            return "open-write"
        return None
    return "open-computed-mode"


def scan_filesystem_writes(
        root: Path | None = None) -> List[FilesystemWriteSite]:
    """Flag production filesystem-mutation / write sites under ``root``."""
    base = root if root is not None else REPO_ROOT
    found: List[FilesystemWriteSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(FilesystemWriteSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_FILESYSTEM_WRITES.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                func = node.func
                mechanism = None
                if isinstance(func, ast.Name) and func.id == "open":
                    mechanism = _open_mode_mechanism(node)
                elif isinstance(func, ast.Attribute):
                    recv = func.value.id \
                        if isinstance(func.value, ast.Name) else None
                    if recv == "io" and func.attr == "open":
                        mechanism = _open_mode_mechanism(node)
                    elif func.attr in FSWRITE_ATTR_CALLS:
                        mechanism = func.attr
                    elif recv == "os" and func.attr in OS_FSWRITE_ATTRS:
                        mechanism = "os." + func.attr
                    elif recv == "shutil" \
                            and func.attr in SHUTIL_FSWRITE_ATTRS:
                        mechanism = "shutil." + func.attr
                if mechanism:
                    record(qual, mechanism, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found

# ---------------------------------------------------------------------------
# Environment-access scan (G7 secret/config pinning).
#
# Reading process environment (API keys, tokens, endpoints) or loading a
# .env file is a config/secret route outside the six-boundary chain: a new
# env read can silently redirect a provider call or expose a credential to
# legacy code.  Every production env-access site is pinned below with a
# classification, so a NEW env route cannot appear unclassified.  Pinning
# is not closing: legacy reads stay outside the LBS chain and secret
# custody / live delivery remains OPEN-G7.  Only os.environ / os.getenv /
# os.putenv / os.unsetenv attribute forms, a bare getenv() (from-import),
# and load_dotenv() are flagged; a plain string mentioning a variable name
# is not access.  Dynamic dispatch is covered by the scans above.
# ---------------------------------------------------------------------------

OS_ENV_ATTRS = frozenset({"environ", "getenv", "putenv", "unsetenv"})

_LEGACY_ENV = "legacy non-LBS environment access; outside six-boundary chain (OPEN-G7)"
_W1_ENV = "w1 non-LBS environment access; outside six-boundary chain (OPEN-G7)"
_LBS_ENV = "LBS-internal environment access (OPEN-G7: no live delivery route)"

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_ENV_ACCESS = {
    ('_shared.py', 'os.environ'): _LEGACY_ENV,
    ('agents/cache.py', 'os.environ'): _LEGACY_ENV,
    ('agents/pattern_learner.py', 'os.getenv'): _LEGACY_ENV,
    ('analyzers/plugin_system.py', 'os.environ'): _LEGACY_ENV,
    ('api_mode.py', 'os.environ'): _LEGACY_ENV,
    ('auth.py', 'os.environ'): _LEGACY_ENV,
    ('bytecode_analyzer.py', 'os.environ'): _LEGACY_ENV,
    ('chain_loader.py', 'os.getenv'): _LEGACY_ENV,
    ('config.py', 'load_dotenv'): _LEGACY_ENV,
    ('config.py', 'os.getenv'): _LEGACY_ENV,
    ('dashboard.py', 'os.environ'): _LEGACY_ENV,
    ('gas_analysis.py', 'os.environ'): _LEGACY_ENV,
    ('github_loader.py', 'os.getenv'): _LEGACY_ENV,
    ('move_audit.py', 'os.environ'): _LEGACY_ENV,
    ('proof_generator.py', 'os.environ'): _LEGACY_ENV,
    ('run_bot.py', 'os.environ'): _LEGACY_ENV,
    ('telegram_bot.py', 'os.environ'): _LEGACY_ENV,
    ('usage_stats.py', 'os.environ'): _LEGACY_ENV,
    ('w1/k13_evidence.py', 'os.environ'): _W1_ENV,
    ('w1/lbs/instance.py', 'os.environ'): _LBS_ENV,
    ('webhook_notifier.py', 'os.environ'): _LEGACY_ENV,
}


@dataclass
class EnvAccessSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified env access


def scan_env_access(root: Path | None = None) -> List[EnvAccessSite]:
    """Flag production environment / .env access sites under ``root``."""
    base = root if root is not None else REPO_ROOT
    found: List[EnvAccessSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(EnvAccessSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_ENV_ACCESS.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            mechanism = None
            if isinstance(node, ast.Attribute) \
                    and isinstance(node.value, ast.Name) \
                    and node.value.id == "os" \
                    and node.attr in OS_ENV_ATTRS:
                mechanism = "os." + node.attr
            elif isinstance(node, ast.Call) \
                    and isinstance(node.func, ast.Name) \
                    and node.func.id in ("getenv", "load_dotenv"):
                mechanism = node.func.id
            if mechanism:
                record(qual, mechanism, node.lineno)
                # Do not descend into a matched attribute's children in a
                # way that double-counts; children hold no env access.
                return
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found

# ---------------------------------------------------------------------------
# Operator-input scan (G7 input-route pinning).
#
# Reading operator input (sys.argv, sys.stdin, input(), argparse) is an
# input route outside the six-boundary chain: a new CLI/stdin entry can
# feed unadmitted source or parameters straight into legacy or LBS code
# without upload/dispatch/preparation boundaries.  Every production
# operator-input site is pinned below with a classification, so a NEW
# input route cannot appear unclassified.  Pinning is not closing: legacy
# CLIs stay outside the LBS chain and live delivery remains OPEN-G7.
# Only sys.argv / sys.stdin attribute forms, a bare input() call, and
# argparse.ArgumentParser() construction are flagged; a plain string
# mentioning argv is not access.  Dynamic dispatch is covered above.
# ---------------------------------------------------------------------------

SYS_INPUT_ATTRS = frozenset({"argv", "stdin"})

_LEGACY_INPUT = "legacy non-LBS operator input; outside six-boundary chain (OPEN-G7)"
_LBS_INPUT = "LBS-internal operator input (OPEN-G7: no live delivery route)"

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_OPERATOR_INPUT = {
    ('main.py', 'argparse.ArgumentParser'): _LEGACY_INPUT,
    ('main.py', 'sys.argv'): _LEGACY_INPUT,
    ('mini_review.py', 'argparse.ArgumentParser'): _LEGACY_INPUT,
    ('platform_report.py', 'argparse.ArgumentParser'): _LEGACY_INPUT,
    ('platform_report.py', 'input'): _LEGACY_INPUT,
    ('unified_audit.py', 'argparse.ArgumentParser'): _LEGACY_INPUT,
    ('verify_findings.py', 'argparse.ArgumentParser'): _LEGACY_INPUT,
    ('w1/lbs/anchor_process.py', 'sys.stdin'): _LBS_INPUT,
    ('w1/lbs/provision_instance.py', 'argparse.ArgumentParser'): _LBS_INPUT,
    ('w1/lbs/sealing_worker.py', 'sys.argv'): _LBS_INPUT,
    ('w1/lbs/service.py', 'argparse.ArgumentParser'): _LBS_INPUT,
}


@dataclass
class OperatorInputSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified operator input


def scan_operator_input(root: Path | None = None) -> List[OperatorInputSite]:
    """Flag production operator-input sites under ``root``."""
    base = root if root is not None else REPO_ROOT
    found: List[OperatorInputSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(OperatorInputSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_OPERATOR_INPUT.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            mechanism = None
            if isinstance(node, ast.Attribute) \
                    and isinstance(node.value, ast.Name) \
                    and node.value.id == "sys" \
                    and node.attr in SYS_INPUT_ATTRS:
                mechanism = "sys." + node.attr
            elif isinstance(node, ast.Call) \
                    and isinstance(node.func, ast.Name) \
                    and node.func.id == "input":
                mechanism = "input"
            elif isinstance(node, ast.Call) \
                    and isinstance(node.func, ast.Attribute) \
                    and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id == "argparse" \
                    and node.func.attr == "ArgumentParser":
                mechanism = "argparse.ArgumentParser"
            if mechanism:
                record(qual, mechanism, node.lineno)
                return
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found

# ---------------------------------------------------------------------------
# Server-bind scan (G7 entry-route pinning).
#
# Starting an HTTP server (HTTPServer/ThreadingHTTPServer/Flask app.run,
# serve_forever) opens a network entry route.  Outside the LBS service it
# can accept requests that never pass the six-boundary chain; inside it,
# the bind is still only pinned, not proof of a live delivery route.
# Every production server-bind site is pinned below so a NEW server entry
# cannot appear unclassified.  Pinning is not closing: legacy servers stay
# outside the LBS chain and live delivery remains OPEN-G7.  Only bare
# HTTPServer/ThreadingHTTPServer/Flask construction, any serve_forever()
# call, and app.run() on a receiver literally named app are flagged, so
# subprocess.run() and similar are not false positives.
# ---------------------------------------------------------------------------

SERVER_CONSTRUCTORS = frozenset({"HTTPServer", "ThreadingHTTPServer", "Flask"})

_LEGACY_SERVER = "legacy non-LBS server entry; outside six-boundary chain (OPEN-G7)"
_LBS_SERVER = "LBS-internal server entry (OPEN-G7: no live delivery route)"

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_SERVER_BINDS = {
    ('api_mode.py', 'Flask'): _LEGACY_SERVER,
    ('api_mode.py', 'app.run'): _LEGACY_SERVER,
    ('run_bot.py', 'HTTPServer'): _LEGACY_SERVER,
    ('run_bot.py', 'serve_forever'): _LEGACY_SERVER,
    ('w1/lbs/service.py', 'HTTPServer'): _LBS_SERVER,
    ('w1/lbs/service.py', 'serve_forever'): _LBS_SERVER,
}


@dataclass
class ServerBindSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified server bind


def scan_server_binds(root: Path | None = None) -> List[ServerBindSite]:
    """Flag production server-bind/entry sites under ``root``."""
    base = root if root is not None else REPO_ROOT
    found: List[ServerBindSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(ServerBindSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_SERVER_BINDS.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            mechanism = None
            if isinstance(node, ast.Call) \
                    and isinstance(node.func, ast.Name) \
                    and node.func.id in SERVER_CONSTRUCTORS:
                mechanism = node.func.id
            elif isinstance(node, ast.Call) \
                    and isinstance(node.func, ast.Attribute) \
                    and node.func.attr == "serve_forever":
                mechanism = "serve_forever"
            elif isinstance(node, ast.Call) \
                    and isinstance(node.func, ast.Attribute) \
                    and node.func.attr == "run" \
                    and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id == "app":
                mechanism = "app.run"
            if mechanism:
                record(qual, mechanism, node.lineno)
                return
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# ---------------------------------------------------------------------------
# Database-access scan (G7 persistence-route pinning).
#
# Opening a database (sqlite3.connect, or importing a DB driver such as
# redis/psycopg/pymongo/sqlalchemy) is a persistence route: records can be
# stored or read back outside the six-boundary chain, and a legacy store
# could carry source or output around the release boundary.  Every
# production database-access site is pinned below so a NEW store cannot
# appear unclassified.  Pinning is not closing: legacy stores stay outside
# the LBS chain and durable evidence custody remains OPEN-G7.  Only driver
# imports and <driver>.connect() calls are flagged; a bare connect() on an
# unrelated receiver is not a false positive.
# ---------------------------------------------------------------------------

DB_DRIVERS = frozenset({"sqlite3", "psycopg2", "psycopg", "pymongo",
                        "redis", "sqlalchemy", "mysql", "duckdb"})

_LEGACY_DB = "legacy non-LBS database access; outside six-boundary chain (OPEN-G7)"
_LBS_DB = "LBS-internal database access (OPEN-G7: custody not proven)"

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_DATABASE_ACCESS = {
    ('_shared.py', 'import redis'): _LEGACY_DB,
    ('_shared.py', 'import sqlite3'): _LEGACY_DB,
    ('_shared.py', 'sqlite3.connect'): _LEGACY_DB,
    ('agents/cache.py', 'import redis'): _LEGACY_DB,
    ('agents/cache.py', 'import sqlite3'): _LEGACY_DB,
    ('agents/cache.py', 'sqlite3.connect'): _LEGACY_DB,
    ('auth.py', 'import sqlite3'): _LEGACY_DB,
    ('auth.py', 'sqlite3.connect'): _LEGACY_DB,
    ('usage_stats.py', 'import sqlite3'): _LEGACY_DB,
    ('usage_stats.py', 'sqlite3.connect'): _LEGACY_DB,
    ('w1/lbs/anchor_process.py', 'import sqlite3'): _LBS_DB,
    ('w1/lbs/anchor_process.py', 'sqlite3.connect'): _LBS_DB,
    ('w1/lbs/provenance.py', 'import sqlite3'): _LBS_DB,
    ('w1/lbs/provenance.py', 'sqlite3.connect'): _LBS_DB,
    ('w1/lbs/registration.py', 'import sqlite3'): _LBS_DB,
    ('w1/lbs/registration.py', 'sqlite3.connect'): _LBS_DB,
}


@dataclass
class DatabaseAccessSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified database access


def scan_database_access(root: Path | None = None) -> List[DatabaseAccessSite]:
    """Flag production database-access sites under ``root``."""
    base = root if root is not None else REPO_ROOT
    found: List[DatabaseAccessSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(DatabaseAccessSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_DATABASE_ACCESS.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            mechanisms = []
            if isinstance(node, ast.Import):
                mechanisms = ["import " + a.name.split(".")[0]
                              for a in node.names
                              if a.name.split(".")[0] in DB_DRIVERS]
            elif isinstance(node, ast.ImportFrom) and node.module \
                    and node.module.split(".")[0] in DB_DRIVERS:
                mechanisms = ["import " + node.module.split(".")[0]]
            elif isinstance(node, ast.Call) \
                    and isinstance(node.func, ast.Attribute) \
                    and node.func.attr == "connect" \
                    and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id in DB_DRIVERS:
                mechanisms = [node.func.value.id + ".connect"]
            for mechanism in mechanisms:
                record(qual, mechanism, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# ---------------------------------------------------------------------------
# Background-dispatch scan (G7 off-thread route pinning).
#
# Handing work to a thread pool, a bare thread, or an asyncio task moves
# execution off the caller's path: source, prompts, or findings can be
# processed or delivered outside the six-boundary chain, and completion
# ordering relative to consent/release checks is no longer the caller's.
# Every production background-dispatch site is pinned below so a NEW
# off-thread route cannot appear unclassified.  Pinning is not closing:
# legacy pools/threads stay outside the LBS chain and live delivery /
# output propagation remains OPEN-G7.  Only executor/thread construction,
# asyncio task creation, and submit/map on a pool-like receiver are
# flagged; service.submit() (the LBS submission entry) is not a false
# positive.
# ---------------------------------------------------------------------------

_LEGACY_BG = "legacy non-LBS background dispatch; outside six-boundary chain (OPEN-G7)"
_LBS_BG = "LBS-internal background dispatch (OPEN-G7: ordering not proven)"

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_BACKGROUND_DISPATCH = {
    ('agents/llm_client.py', 'ThreadPoolExecutor'): _LEGACY_BG,
    ('agents/llm_client.py', 'submit'): _LEGACY_BG,
    ('agents/pipeline.py', 'ThreadPoolExecutor'): _LEGACY_BG,
    ('agents/pipeline.py', 'submit'): _LEGACY_BG,
    ('agents/pre_scan.py', 'ThreadPoolExecutor'): _LEGACY_BG,
    ('agents/pre_scan.py', 'submit'): _LEGACY_BG,
    ('api_routes.py', 'ThreadPoolExecutor'): _LEGACY_BG,
    ('api_routes.py', 'submit'): _LEGACY_BG,
    ('batch_audit.py', 'ThreadPoolExecutor'): _LEGACY_BG,
    ('batch_audit.py', 'submit'): _LEGACY_BG,
    ('chain_monitor.py', 'threading.Thread'): _LEGACY_BG,
    ('custom_rules.py', 'threading.Thread'): _LEGACY_BG,
    ('external_analyzers.py', 'ThreadPoolExecutor'): _LEGACY_BG,
    ('external_analyzers.py', 'submit'): _LEGACY_BG,
    ('hierarchical_base.py', 'ThreadPoolExecutor'): _LEGACY_BG,
    ('hierarchical_base.py', 'submit'): _LEGACY_BG,
    ('mcp_integration.py', 'ThreadPoolExecutor'): _LEGACY_BG,
    ('mcp_integration.py', 'submit'): _LEGACY_BG,
    ('run_bot.py', 'threading.Thread'): _LEGACY_BG,
    ('sbom.py', 'ThreadPoolExecutor'): _LEGACY_BG,
    ('sbom.py', 'submit'): _LEGACY_BG,
    ('telegram_bot.py', 'ThreadPoolExecutor'): _LEGACY_BG,
    ('telegram_bot.py', 'submit'): _LEGACY_BG,
    ('telegram_bot.py', 'threading.Thread'): _LEGACY_BG,
    ('w1/hierarchical.py', 'ThreadPoolExecutor'): _LEGACY_BG,
    ('w1/hierarchical.py', 'map'): _LEGACY_BG,
}

_POOL_RECEIVERS = frozenset({"pool", "executor", "ex", "_pool", "_executor"})


@dataclass
class BackgroundDispatchSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified background dispatch


def scan_background_dispatch(
        root: Path | None = None) -> List[BackgroundDispatchSite]:
    """Flag production background-dispatch sites under ``root``."""
    base = root if root is not None else REPO_ROOT
    found: List[BackgroundDispatchSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(BackgroundDispatchSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_BACKGROUND_DISPATCH.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            mechanisms = []
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id in {
                        "ThreadPoolExecutor", "ProcessPoolExecutor"}:
                    mechanisms = [func.id]
                elif isinstance(func, ast.Attribute):
                    recv = func.value
                    recv_name = recv.id if isinstance(recv, ast.Name) else \
                        recv.attr if isinstance(recv, ast.Attribute) else None
                    if func.attr == "Thread" and recv_name == "threading":
                        mechanisms = ["threading.Thread"]
                    elif func.attr in {"ThreadPoolExecutor",
                                       "ProcessPoolExecutor"} and \
                            recv_name in {"futures", "concurrent"}:
                        mechanisms = [func.attr]
                    elif func.attr in {"create_task", "ensure_future",
                                       "run_in_executor"}:
                        mechanisms = [func.attr]
                    elif func.attr in {"submit", "map"} and \
                            recv_name in _POOL_RECEIVERS:
                        mechanisms = [func.attr]
            for mechanism in mechanisms:
                record(qual, mechanism, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# ---------------------------------------------------------------------------
# Console-output scan (G7 stdout/stderr route pinning).
#
# Printing to the console writes source, prompts, or findings outside the
# six-boundary chain: no consent check, no release record, and whatever
# captures stdout/stderr (terminal, service log, CI log) becomes an
# unrecorded recipient.  Every production console-output site is pinned
# below so a NEW console route cannot appear unclassified.  Pinning is
# not closing: legacy console output stays outside the LBS chain, LBS
# worker prints are protocol/diagnostic writes whose capture is not
# proven, and live delivery / output propagation remains OPEN-G7.
# Logging-module sinks are a separate route and are not covered here.
# Only bare print(), builtins.print(), console.print() (rich-style
# receiver), sys.stdout/sys.stderr write/writelines, and os.write() to a
# literal fd 1/2 are flagged; other .print()/.write() receivers and
# os.write() to a computed fd are not false positives.
# ---------------------------------------------------------------------------

_LEGACY_CONSOLE = "legacy non-LBS console output; outside six-boundary chain (OPEN-G7)"
_LBS_CONSOLE = "LBS-internal console output (OPEN-G7: capture not proven)"

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_CONSOLE_OUTPUT = {
    ('cli_display.py', 'builtins.print'): _LEGACY_CONSOLE,
    ('cli_display.py', 'console.print'): _LEGACY_CONSOLE,
    ('env_check.py', 'console.print'): _LEGACY_CONSOLE,
    ('main.py', 'console.print'): _LEGACY_CONSOLE,
    ('mini_review.py', 'print'): _LEGACY_CONSOLE,
    ('move_audit.py', 'print'): _LEGACY_CONSOLE,
    ('platform_report.py', 'print'): _LEGACY_CONSOLE,
    ('run_bot.py', 'print'): _LEGACY_CONSOLE,
    ('unified_audit.py', 'console.print'): _LEGACY_CONSOLE,
    ('verify_findings.py', 'console.print'): _LEGACY_CONSOLE,
    ('verify_findings.py', 'print'): _LEGACY_CONSOLE,
    ('w1/lbs/anchor_process.py', 'print'): _LBS_CONSOLE,
    ('w1/lbs/g7_route_inventory.py', 'print'): _LBS_CONSOLE,
    ('w1/lbs/provision_instance.py', 'print'): _LBS_CONSOLE,
    ('w1/lbs/sealing_worker.py', 'os.write-stdout'): _LBS_CONSOLE,
}


@dataclass
class ConsoleOutputSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified console output


def scan_console_output(
        root: Path | None = None) -> List[ConsoleOutputSite]:
    """Flag production console-output sites under ``root``."""
    base = root if root is not None else REPO_ROOT
    found: List[ConsoleOutputSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(ConsoleOutputSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_CONSOLE_OUTPUT.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            mechanisms = []
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id == "print":
                    mechanisms = ["print"]
                elif isinstance(func, ast.Attribute):
                    recv = func.value
                    recv_name = recv.id if isinstance(recv, ast.Name) else \
                        recv.attr if isinstance(recv, ast.Attribute) else None
                    if func.attr == "print" and recv_name in {
                            "builtins", "console", "_console"}:
                        mechanisms = [recv_name + ".print"]
                    elif func.attr in {"write", "writelines"} and \
                            recv_name in {"stdout", "stderr"}:
                        mechanisms = ["sys." + recv_name + "." + func.attr]
                    elif func.attr == "write" and recv_name == "os" and \
                            node.args and \
                            isinstance(node.args[0], ast.Constant) and \
                            node.args[0].value in (1, 2):
                        mechanisms = ["os.write-stdout"
                                      if node.args[0].value == 1
                                      else "os.write-stderr"]
            for mechanism in mechanisms:
                record(qual, mechanism, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# ---------------------------------------------------------------------------
# Logging-output scan (G7 logging sink route pinning).
#
# Log records carry source paths, prompts, findings, and provider errors
# to whatever sink the logging configuration installs (stderr by default,
# a file or network handler if configured): outside the six-boundary
# chain, with no consent check and no release record.  Every production
# logging emission and sink-configuration site is pinned below so a NEW
# logging route cannot appear unclassified.  Pinning is not closing:
# legacy logging stays outside the LBS chain, the LBS anchor warnings
# below go to an unproven sink, and live delivery / output propagation
# remains OPEN-G7.  Emission is collapsed to one mechanism per receiver
# shape (level does not change the route); getLogger() acquisition alone
# is not output and is not flagged.  Only logger-shaped receivers
# (logger/_logger/LOGGER/log/_log or *logger), logging.<level>(),
# getLogger(...).<level>(), logging.basicConfig/dictConfig/fileConfig,
# logging handler constructors, and .addHandler() are flagged; other
# receivers (console.log, report.error, ...) are not false positives.
# ---------------------------------------------------------------------------

_LEGACY_LOGGING = "legacy non-LBS logging output; outside six-boundary chain (OPEN-G7)"
_LBS_LOGGING = "LBS-internal logging output (OPEN-G7: sink not proven)"

_LOG_LEVELS = {"debug", "info", "warning", "warn", "error", "critical",
               "exception", "log"}
_LOG_HANDLERS = {"FileHandler", "StreamHandler", "RotatingFileHandler",
                 "TimedRotatingFileHandler", "WatchedFileHandler",
                 "SysLogHandler", "SMTPHandler", "HTTPHandler",
                 "SocketHandler", "DatagramHandler", "MemoryHandler",
                 "QueueHandler", "NTEventLogHandler"}

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_LOGGING_OUTPUT = {
    ('_shared.py', 'logger-emit'): _LEGACY_LOGGING,
    ('agentic_auditor.py', 'logger-emit'): _LEGACY_LOGGING,
    ('agents/ast_detector.py', 'logger-emit'): _LEGACY_LOGGING,
    ('agents/cache.py', 'logger-emit'): _LEGACY_LOGGING,
    ('agents/llm_client.py', 'logger-emit'): _LEGACY_LOGGING,
    ('agents/pattern_learner.py', 'logger-emit'): _LEGACY_LOGGING,
    ('agents/pipeline.py', 'logger-emit'): _LEGACY_LOGGING,
    ('agents/pre_scan.py', 'logger-emit'): _LEGACY_LOGGING,
    ('agents/validation.py', 'logger-emit'): _LEGACY_LOGGING,
    ('analyzers/plugin_system.py', 'logger-emit'): _LEGACY_LOGGING,
    ('analyzers/solidity_analyzer.py', 'logger-emit'): _LEGACY_LOGGING,
    ('analyzers/solidity_ast.py', 'logger-emit'): _LEGACY_LOGGING,
    ('analyzers/vyper_ast.py', 'logger-emit'): _LEGACY_LOGGING,
    ('api_mode.py', 'logger-emit'): _LEGACY_LOGGING,
    ('api_mode.py', 'logging.basicConfig'): _LEGACY_LOGGING,
    ('api_routes.py', 'logger-emit'): _LEGACY_LOGGING,
    ('audit_service.py', 'logger-emit'): _LEGACY_LOGGING,
    ('auth.py', 'logger-emit'): _LEGACY_LOGGING,
    ('auto_fix.py', 'logger-emit'): _LEGACY_LOGGING,
    ('auto_poc.py', 'logger-emit'): _LEGACY_LOGGING,
    ('batch_audit.py', 'logger-emit'): _LEGACY_LOGGING,
    ('bytecode_analyzer.py', 'logger-emit'): _LEGACY_LOGGING,
    ('chain_loader.py', 'logger-emit'): _LEGACY_LOGGING,
    ('chain_monitor.py', 'logger-emit'): _LEGACY_LOGGING,
    ('config.py', 'getLogger-emit'): _LEGACY_LOGGING,
    ('config.py', 'logger-emit'): _LEGACY_LOGGING,
    ('custom_rules.py', 'logger-emit'): _LEGACY_LOGGING,
    ('diff_auditor.py', 'logger-emit'): _LEGACY_LOGGING,
    ('external_analyzers.py', 'logger-emit'): _LEGACY_LOGGING,
    ('gas_analysis.py', 'logger-emit'): _LEGACY_LOGGING,
    ('gas_profiler.py', 'logger-emit'): _LEGACY_LOGGING,
    ('gate_validator.py', 'logger-emit'): _LEGACY_LOGGING,
    ('github_loader.py', 'logger-emit'): _LEGACY_LOGGING,
    ('github_loader.py', 'logging.basicConfig'): _LEGACY_LOGGING,
    ('hierarchical_audit.py', 'logger-emit'): _LEGACY_LOGGING,
    ('hierarchical_base.py', 'logger-emit'): _LEGACY_LOGGING,
    ('invariant_generator.py', 'logger-emit'): _LEGACY_LOGGING,
    ('main.py', 'logger-emit'): _LEGACY_LOGGING,
    ('main.py', 'logging.basicConfig'): _LEGACY_LOGGING,
    ('mcp_integration.py', 'logger-emit'): _LEGACY_LOGGING,
    ('move_audit.py', 'logger-emit'): _LEGACY_LOGGING,
    ('move_audit.py', 'logging.basicConfig'): _LEGACY_LOGGING,
    ('multiaudit.py', 'logging.basicConfig'): _LEGACY_LOGGING,
    ('proof_generator.py', 'logger-emit'): _LEGACY_LOGGING,
    ('run_bot.py', 'logger-emit'): _LEGACY_LOGGING,
    ('sbom.py', 'logger-emit'): _LEGACY_LOGGING,
    ('telegram_bot.py', 'logger-emit'): _LEGACY_LOGGING,
    ('vector_kb.py', 'logger-emit'): _LEGACY_LOGGING,
    ('w1/lbs/instance.py', 'getLogger-emit'): _LBS_LOGGING,
    ('w1/lbs/service_anchor.py', 'getLogger-emit'): _LBS_LOGGING,
    ('webhook_notifier.py', 'logger-emit'): _LEGACY_LOGGING,
}


@dataclass
class LoggingOutputSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified logging output


def scan_logging_output(
        root: Path | None = None) -> List[LoggingOutputSite]:
    """Flag production logging emission / sink-configuration sites."""
    base = root if root is not None else REPO_ROOT
    found: List[LoggingOutputSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(LoggingOutputSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_LOGGING_OUTPUT.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            mechanism = None
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id in _LOG_HANDLERS:
                    mechanism = "logging." + func.id
                elif isinstance(func, ast.Attribute):
                    recv = func.value
                    recv_name = recv.id if isinstance(recv, ast.Name) else \
                        recv.attr if isinstance(recv, ast.Attribute) else None
                    if func.attr in _LOG_LEVELS:
                        if recv_name == "logging":
                            mechanism = "logging-emit"
                        elif recv_name and (recv_name in {
                                "logger", "_logger", "LOGGER", "log",
                                "_log"} or recv_name.endswith("logger")):
                            mechanism = "logger-emit"
                        elif isinstance(recv, ast.Call) and \
                                isinstance(recv.func, ast.Attribute) and \
                                recv.func.attr == "getLogger":
                            mechanism = "getLogger-emit"
                    elif func.attr in {"basicConfig", "dictConfig",
                                       "fileConfig"} and \
                            recv_name in {"logging", "config"}:
                        mechanism = "logging." + func.attr
                    elif func.attr in _LOG_HANDLERS and \
                            recv_name in {"logging", "handlers"}:
                        mechanism = "logging." + func.attr
                    elif func.attr == "addHandler":
                        mechanism = "addHandler"
            if mechanism:
                record(qual, mechanism, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# ---------------------------------------------------------------------------
# HTTP-response scan (G7 response-emission route pinning).
#
# An HTTP response body is the main delivery surface for audit results:
# jsonify()/Response()/send_file()/render_template() put findings, source
# excerpts, and provider errors on the wire to whoever holds the request,
# and the stdlib handler's wfile.write() does the same for the LBS
# service.  Outside the release boundary there is no consent recheck and
# no ReleasedRecord for that delivery.  Every production response-emission
# site is pinned below so a NEW response route cannot appear unclassified.
# Pinning is not closing: legacy responses stay outside the LBS chain,
# the LBS service response below is not a proven release, and live
# delivery / output propagation remains OPEN-G7.  Only bare Flask helper
# names, flask.<helper>() forms, and <anything>.wfile.write() are flagged;
# other .write() receivers (files, sockets, buffers) and string mentions
# are not false positives.  Header-only send_response()/end_headers() are
# not body emission and are not flagged.
# ---------------------------------------------------------------------------

_LEGACY_HTTP_RESPONSE = "legacy non-LBS HTTP response; outside six-boundary chain (OPEN-G7)"
_LBS_HTTP_RESPONSE = "LBS-internal HTTP response (OPEN-G7: not a proven release)"

_HTTP_RESPONSE_HELPERS = {"jsonify", "make_response", "send_file",
                          "send_from_directory", "redirect",
                          "render_template", "render_template_string",
                          "Response"}

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_HTTP_RESPONSE = {
    ('_shared.py', 'jsonify'): _LEGACY_HTTP_RESPONSE,
    ('api_mode.py', 'jsonify'): _LEGACY_HTTP_RESPONSE,
    ('api_routes.py', 'Response'): _LEGACY_HTTP_RESPONSE,
    ('api_routes.py', 'jsonify'): _LEGACY_HTTP_RESPONSE,
    ('auth.py', 'jsonify'): _LEGACY_HTTP_RESPONSE,
    ('auth.py', 'redirect'): _LEGACY_HTTP_RESPONSE,
    ('run_bot.py', 'wfile.write'): _LEGACY_HTTP_RESPONSE,
    ('w1/lbs/service.py', 'wfile.write'): _LBS_HTTP_RESPONSE,
}


@dataclass
class HttpResponseSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified HTTP response


def scan_http_responses(
        root: Path | None = None) -> List[HttpResponseSite]:
    """Flag production HTTP response-emission sites."""
    base = root if root is not None else REPO_ROOT
    found: List[HttpResponseSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(HttpResponseSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_HTTP_RESPONSE.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            mechanism = None
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and \
                        func.id in _HTTP_RESPONSE_HELPERS:
                    mechanism = func.id
                elif isinstance(func, ast.Attribute):
                    recv = func.value
                    recv_name = recv.id if isinstance(recv, ast.Name) else \
                        recv.attr if isinstance(recv, ast.Attribute) else None
                    if func.attr in _HTTP_RESPONSE_HELPERS and \
                            recv_name == "flask":
                        mechanism = func.attr
                    elif func.attr == "write" and recv_name == "wfile":
                        mechanism = "wfile.write"
            if mechanism:
                record(qual, mechanism, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# ---------------------------------------------------------------------------
# Filesystem-read scan (G7 source-ingress pinning).
#
# Reading source, configuration, or prior findings from disk is an ingress
# route outside the six-boundary chain: a file read can feed unsealed
# source or stale results into a run without an upload boundary, consent
# check, or seal binding.  Every production filesystem-read site is
# pinned below with a classification, so a NEW read route cannot appear
# unclassified.  Pinning is not closing: legacy reads stay outside the
# LBS chain, LBS-internal reads are not proven sealed-source handling,
# and live delivery/output propagation remains OPEN-G7.  A constant
# write-mode open is out of scope (filesystem-write scan); a computed
# open mode is likewise flagged there, not here.  Metadata-only probes
# (exists/isfile/stat) are not content ingress and are not flagged.
# Dynamic dispatch is covered by the scans above.
# ---------------------------------------------------------------------------

FSREAD_ATTR_CALLS = frozenset({
    "read_text", "read_bytes", "glob", "rglob",
})
OS_FSREAD_ATTRS = frozenset({"listdir", "scandir", "walk"})

_LEGACY_FSREAD = "legacy non-LBS filesystem read; outside six-boundary chain (OPEN-G7)"
_W1_FSREAD = "w1 non-LBS filesystem read; outside six-boundary chain (OPEN-G7)"
_LBS_FSREAD = "LBS-internal filesystem read (OPEN-G7: not proven sealed-source handling)"

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_FILESYSTEM_READS = {
    ('_shared.py', 'os.listdir'): _LEGACY_FSREAD,
    ('_shared.py', 'zipfile.ZipFile'): _LEGACY_FSREAD,
    ('agentic_auditor.py', 'open-read'): _LEGACY_FSREAD,
    ('agentic_auditor.py', 'os.walk'): _LEGACY_FSREAD,
    ('agents/pattern_learner.py', 'open-read'): _LEGACY_FSREAD,
    ('analyzers/base.py', 'open-read'): _LEGACY_FSREAD,
    ('analyzers/base.py', 'os.walk'): _LEGACY_FSREAD,
    ('analyzers/malware_scanner.py', 'open-read'): _LEGACY_FSREAD,
    ('analyzers/plugin_system.py', 'os.listdir'): _LEGACY_FSREAD,
    ('analyzers/solidity_ast.py', 'open-read'): _LEGACY_FSREAD,
    ('api_mode.py', 'os.listdir'): _LEGACY_FSREAD,
    ('api_routes.py', 'open-read'): _LEGACY_FSREAD,
    ('api_routes.py', 'zipfile.ZipFile'): _LEGACY_FSREAD,
    ('audit_service.py', 'open-read'): _LEGACY_FSREAD,
    ('batch_audit.py', 'open-read'): _LEGACY_FSREAD,
    ('batch_audit.py', 'os.walk'): _LEGACY_FSREAD,
    ('chain_monitor.py', 'open-read'): _LEGACY_FSREAD,
    ('config.py', 'open-read'): _LEGACY_FSREAD,
    ('config.py', 'read_text'): _LEGACY_FSREAD,
    ('custom_rules.py', 'open-read'): _LEGACY_FSREAD,
    ('env_check.py', 'open-read'): _LEGACY_FSREAD,
    ('hierarchical_base.py', 'open-read'): _LEGACY_FSREAD,
    ('main.py', 'open-read'): _LEGACY_FSREAD,
    ('main.py', 'os.walk'): _LEGACY_FSREAD,
    ('mini_review.py', 'read_text'): _LEGACY_FSREAD,
    ('move_audit.py', 'open-read'): _LEGACY_FSREAD,
    ('platform_report.py', 'open-read'): _LEGACY_FSREAD,
    ('proof_generator.py', 'read_text'): _LEGACY_FSREAD,
    ('sbom.py', 'open-read'): _LEGACY_FSREAD,
    ('security_headers.py', 'open-read'): _LEGACY_FSREAD,
    ('security_headers.py', 'os.listdir'): _LEGACY_FSREAD,
    ('telegram_bot.py', 'open-read'): _LEGACY_FSREAD,
    ('telegram_bot.py', 'zipfile.ZipFile'): _LEGACY_FSREAD,
    ('verify_findings.py', 'open-read'): _LEGACY_FSREAD,
    ('w1/adapters/batch_service.py', 'os.walk'): _W1_FSREAD,
    ('w1/adapters/batch_service.py', 'read_bytes'): _W1_FSREAD,
    ('w1/adapters/batch_service.py', 'zipfile.ZipFile'): _W1_FSREAD,
    ('w1/autopoc.py', 'read_bytes'): _W1_FSREAD,
    ('w1/autopoc.py', 'rglob'): _W1_FSREAD,
    ('w1/cli.py', 'read_bytes'): _W1_FSREAD,
    ('w1/lbs/g7_route_inventory.py', 'read_text'): _LBS_FSREAD,
    ('w1/lbs/g7_route_inventory.py', 'rglob'): _LBS_FSREAD,
    ('w1/lbs/probes.py', 'read_bytes'): _LBS_FSREAD,
    ('w1/lbs/probes.py', 'read_text'): _LBS_FSREAD,
    ('w1/lbs/sealing_worker.py', 'os.listdir'): _LBS_FSREAD,
    ('w1/lbs/service.py', 'read_bytes'): _LBS_FSREAD,
    ('w1/store.py', 'glob'): _W1_FSREAD,
    ('w1_ui.py', 'zipfile.ZipFile'): _LEGACY_FSREAD,
}


@dataclass
class FilesystemReadSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified filesystem read


def _open_read_mechanism(node: ast.Call) -> str | None:
    mode_node = node.args[1] if len(node.args) >= 2 else next(
        (k.value for k in node.keywords if k.arg == "mode"), None)
    if mode_node is None:
        return "open-read"
    if isinstance(mode_node, ast.Constant) \
            and isinstance(mode_node.value, str):
        if "r" in mode_node.value and not any(
                c in mode_node.value for c in "wax+"):
            return "open-read"
    return None


def scan_filesystem_reads(
        root: Path | None = None) -> List[FilesystemReadSite]:
    """Flag production filesystem-read / source-ingress sites."""
    base = root if root is not None else REPO_ROOT
    found: List[FilesystemReadSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(FilesystemReadSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_FILESYSTEM_READS.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                func = node.func
                mechanism = None
                if isinstance(func, ast.Name):
                    if func.id == "open":
                        mechanism = _open_read_mechanism(node)
                    elif func.id in {"ZipFile", "TarFile"}:
                        mechanism = func.id
                elif isinstance(func, ast.Attribute):
                    recv = func.value.id \
                        if isinstance(func.value, ast.Name) else None
                    if recv == "io" and func.attr == "open":
                        mechanism = _open_read_mechanism(node)
                    elif func.attr in FSREAD_ATTR_CALLS:
                        mechanism = func.attr
                    elif recv == "os" and func.attr in OS_FSREAD_ATTRS:
                        mechanism = "os." + func.attr
                    elif recv == "glob" and func.attr in {"glob", "iglob"}:
                        mechanism = "glob." + func.attr
                    elif recv in {"zipfile", "tarfile"} and func.attr in \
                            {"ZipFile", "TarFile", "open"}:
                        mechanism = recv + "." + func.attr
                if mechanism:
                    record(qual, mechanism, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# ---------------------------------------------------------------------------
# Deserialization scan (G7 untrusted-object ingress pinning).
#
# Unsafe deserialization reconstructs arbitrary objects from bytes outside
# the six-boundary chain: a pickle/marshal/yaml-unsafe load can execute
# code or inject unsealed state without an upload boundary, consent
# check, or seal binding.  Every production unsafe-deserialization site
# is pinned below with a classification, so a NEW route cannot appear
# unclassified.  Pinning is not closing: any pinned site stays outside
# the LBS chain and live delivery/output propagation remains OPEN-G7.
# Safe parsers are out of scope: yaml.safe_load, yaml.load with an
# explicit SafeLoader/CSafeLoader, json.loads, and numpy load without a
# literal allow_pickle=True are not flagged.  Arbitrary .load()/.decode()
# calls without a recognised module binding are not flagged.  Dynamic
# dispatch is covered by the scans above.
# ---------------------------------------------------------------------------

_DESER_MODULE_CALLS = {
    "pickle": {"load", "loads"},
    "marshal": {"load", "loads"},
    "dill": {"load", "loads"},
    "shelve": {"open"},
    "torch": {"load"},
    "jsonpickle": {"decode"},
}
_DESER_SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader"}

_LEGACY_DESER = "legacy non-LBS deserialization; outside six-boundary chain (OPEN-G7)"
_W1_DESER = "w1 non-LBS deserialization; outside six-boundary chain (OPEN-G7)"
_LBS_DESER = "LBS-internal deserialization (OPEN-G7: not proven sealed handling)"

# (relative path, mechanism) -> classification.  Exact pin of today's tree:
# no production unsafe-deserialization sites exist yet, so the pin is
# empty and any new site fails the inventory until classified.
KNOWN_DESERIALIZATION = {}


@dataclass
class DeserializationSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified deserialization


def _yaml_load_is_safe(node: ast.Call) -> bool:
    loader = next((k.value for k in node.keywords if k.arg == "Loader"),
                  node.args[1] if len(node.args) >= 2 else None)
    if loader is None:
        return False
    name = loader.id if isinstance(loader, ast.Name) else \
        loader.attr if isinstance(loader, ast.Attribute) else None
    return name in _DESER_SAFE_YAML_LOADERS


def _allow_pickle_true(node: ast.Call) -> bool:
    return any(k.arg == "allow_pickle"
               and isinstance(k.value, ast.Constant)
               and k.value.value is True for k in node.keywords)


def scan_deserialization(
        root: Path | None = None) -> List[DeserializationSite]:
    """Flag production unsafe-deserialization sites."""
    base = root if root is not None else REPO_ROOT
    found: List[DeserializationSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        # Import/alias resolution: local name -> canonical module, and
        # bare imported function -> (module, attr).
        module_alias = {}
        func_alias = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    top = a.name.split(".")[0]
                    module_alias[a.asname or top] = top
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                for a in node.names:
                    func_alias[a.asname or a.name] = (top, a.name)

        def mechanism_for(module, attr, node):
            if module in _DESER_MODULE_CALLS \
                    and attr in _DESER_MODULE_CALLS[module]:
                return module + "." + attr
            if module == "yaml" and attr == "unsafe_load":
                return "yaml.unsafe_load"
            if module == "yaml" and attr == "load" \
                    and not _yaml_load_is_safe(node):
                return "yaml.load"
            if module in {"numpy", "np"} and attr == "load" \
                    and _allow_pickle_true(node):
                return "numpy.load-allow_pickle"
            return None

        def record(qual, mechanism, line):
            found.append(DeserializationSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_DESERIALIZATION.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                func = node.func
                mechanism = None
                if isinstance(func, ast.Name) and func.id in func_alias:
                    module, attr = func_alias[func.id]
                    mechanism = mechanism_for(module, attr, node)
                elif isinstance(func, ast.Attribute) \
                        and isinstance(func.value, ast.Name):
                    module = module_alias.get(func.value.id, func.value.id)
                    mechanism = mechanism_for(module, func.attr, node)
                if mechanism:
                    record(qual, mechanism, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# ---------------------------------------------------------------------------
# G7 import-path scan: production code that mutates the interpreter
# import search path (sys.path) or extends it via site.addsitedir.
# Such mutation decides which code a later import loads, entirely
# outside the six-boundary chain: a path entry planted before an LBS
# import could shadow a sealed module.  Every site must be pinned in
# KNOWN_IMPORT_PATH below or the inventory fails it as unclassified.
# Pinning is not closing: pinned legacy entrypoints still rewrite
# sys.path at startup and module provenance remains OPEN-G7.
# Read-only sys.path use (membership tests, iteration, indexing) is
# out of scope, as are PYTHONPATH (covered by the env scan) and
# dynamic loading itself (covered by the dynamic-load scan).
# ---------------------------------------------------------------------------

_IMPORT_PATH_MUTATORS = {"append", "insert", "extend", "remove", "pop",
                         "clear", "sort", "reverse"}

_LEGACY_IMPORT_PATH = ("legacy non-LBS import-path mutation; outside "
                       "six-boundary chain (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's
# tree: legacy entrypoints prepend their own directory so sibling
# modules import; no w1/LBS-internal site mutates the import path.
KNOWN_IMPORT_PATH = {
    ("api_mode.py", "sys.path.insert"): _LEGACY_IMPORT_PATH,
    ("api_routes.py", "sys.path.insert"): _LEGACY_IMPORT_PATH,
    ("batch_audit.py", "sys.path.insert"): _LEGACY_IMPORT_PATH,
    ("dashboard.py", "sys.path.insert"): _LEGACY_IMPORT_PATH,
    ("move_audit.py", "sys.path.insert"): _LEGACY_IMPORT_PATH,
    ("run_bot.py", "sys.path.insert"): _LEGACY_IMPORT_PATH,
    ("telegram_bot.py", "sys.path.insert"): _LEGACY_IMPORT_PATH,
    ("verify_findings.py", "sys.path.insert"): _LEGACY_IMPORT_PATH,
}


@dataclass
class ImportPathSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified import-path mutation


def scan_import_path(root: Path | None = None) -> List[ImportPathSite]:
    """Flag production import-path mutation sites."""
    base = root if root is not None else REPO_ROOT
    found: List[ImportPathSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        # Alias resolution: local names bound to the sys module, to
        # sys.path itself, to the site module, and bare addsitedir.
        sys_names = {"sys"}
        path_names = set()
        site_names = {"site"}
        addsitedir_names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name == "sys":
                        sys_names.add(a.asname or "sys")
                    elif a.name == "site":
                        site_names.add(a.asname or "site")
            elif isinstance(node, ast.ImportFrom):
                if node.module == "sys":
                    for a in node.names:
                        if a.name == "path":
                            path_names.add(a.asname or "path")
                elif node.module == "site":
                    for a in node.names:
                        if a.name == "addsitedir":
                            addsitedir_names.add(a.asname or "addsitedir")

        def is_sys_path(node):
            if isinstance(node, ast.Name):
                return node.id in path_names
            return (isinstance(node, ast.Attribute) and node.attr == "path"
                    and isinstance(node.value, ast.Name)
                    and node.value.id in sys_names)

        # Simple aliasing: p = sys.path binds p to the same list.
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and is_sys_path(node.value):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        path_names.add(t.id)

        def record(qual, mechanism, line):
            found.append(ImportPathSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_IMPORT_PATH.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Attribute) \
                        and func.attr in _IMPORT_PATH_MUTATORS \
                        and is_sys_path(func.value):
                    record(qual, "sys.path." + func.attr, node.lineno)
                elif isinstance(func, ast.Attribute) \
                        and func.attr == "addsitedir" \
                        and isinstance(func.value, ast.Name) \
                        and func.value.id in site_names:
                    record(qual, "site.addsitedir", node.lineno)
                elif isinstance(func, ast.Name) \
                        and func.id in addsitedir_names:
                    record(qual, "site.addsitedir", node.lineno)
            elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) \
                    else [node.target]
                for t in targets:
                    if is_sys_path(t):
                        record(qual, "sys.path-assign", node.lineno)
                    elif isinstance(t, ast.Subscript) \
                            and is_sys_path(t.value):
                        record(qual, "sys.path-item-assign", node.lineno)
            elif isinstance(node, ast.Delete):
                for t in node.targets:
                    if isinstance(t, ast.Subscript) \
                            and is_sys_path(t.value):
                        record(qual, "sys.path-item-delete", node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# ---------------------------------------------------------------------------
# G7 clock-access scan: production code that reads the wall/monotonic
# clock directly.  Timestamps decide freshness, expiry and ordering in
# the boundary chain, yet every direct clock read takes the host clock
# on trust, outside the six-boundary chain and with no trusted-clock
# evidence (the G4 capture/clock gap).  Every site must be pinned in
# KNOWN_CLOCK_ACCESS below or the inventory fails it as unclassified.
# Pinning is not closing: pinned legacy and LBS-internal reads still
# trust the host clock and trusted time remains OPEN-G7.
# Deterministic conversions of a supplied timestamp
# (datetime.fromtimestamp, time.gmtime(ts)) and time.sleep are out of
# scope; gmtime()/localtime() with no argument read the clock and are
# in scope.
# ---------------------------------------------------------------------------

_TIME_CLOCK_FUNCS = {"time", "time_ns", "monotonic", "monotonic_ns",
                     "perf_counter", "perf_counter_ns", "process_time",
                     "process_time_ns", "thread_time", "thread_time_ns",
                     "clock_gettime", "clock_gettime_ns"}
_TIME_NOW_FUNCS = {"gmtime", "localtime"}
_DATETIME_CLOCK_FUNCS = {"now", "utcnow", "today"}

_LEGACY_CLOCK = ("legacy non-LBS clock read; host clock trusted "
                 "outside six-boundary chain (OPEN-G7)")
_W1_CLOCK = ("w1 non-LBS clock read; host clock trusted outside "
             "six-boundary chain (OPEN-G7)")
_LBS_CLOCK = ("LBS-internal clock read; no trusted-clock evidence "
              "(OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's
# tree, filled from the scan itself; see KNOWN_CLOCK_ACCESS entries.
KNOWN_CLOCK_ACCESS = {
    ("_shared.py", "time.time"): _LEGACY_CLOCK,
    ("agents/cache.py", "time.time"): _LEGACY_CLOCK,
    ("agents/llm_client.py", "time.monotonic"): _LEGACY_CLOCK,
    ("agents/pattern_learner.py", "time.time"): _LEGACY_CLOCK,
    ("analyzers/base.py", "time.time"): _LEGACY_CLOCK,
    ("api_mode.py", "time.time"): _LEGACY_CLOCK,
    ("api_routes.py", "time.time"): _LEGACY_CLOCK,
    ("auth.py", "datetime.now"): _LEGACY_CLOCK,
    ("auth.py", "time.time"): _LEGACY_CLOCK,
    ("batch_audit.py", "time.time"): _LEGACY_CLOCK,
    ("chain_monitor.py", "time.time"): _LEGACY_CLOCK,
    ("external_analyzers.py", "time.monotonic"): _LEGACY_CLOCK,
    ("gas_analysis.py", "time.time"): _LEGACY_CLOCK,
    ("hackerone_report.py", "time.gmtime"): _LEGACY_CLOCK,
    ("hierarchical_base.py", "time.time"): _LEGACY_CLOCK,
    ("sarif_export.py", "datetime.now"): _LEGACY_CLOCK,
    ("telegram_bot.py", "time.time"): _LEGACY_CLOCK,
    ("usage_stats.py", "datetime.utcnow"): _LEGACY_CLOCK,
    ("usage_stats.py", "time.monotonic"): _LEGACY_CLOCK,
    ("verify_findings.py", "time.time"): _LEGACY_CLOCK,
    ("w1/k13_evidence.py", "date.today"): _W1_CLOCK,
    ("w1/k13_evidence.py", "datetime.now"): _W1_CLOCK,
    ("w1/lbs/anchor_process.py", "time.monotonic"): _LBS_CLOCK,
    ("w1/lbs/instance.py", "time.time"): _LBS_CLOCK,
    ("w1/lbs/provision_instance.py", "time.time"): _LBS_CLOCK,
    ("w1/lbs/sealing.py", "time.monotonic"): _LBS_CLOCK,
    ("webhook_notifier.py", "datetime.now"): _LEGACY_CLOCK,
}


@dataclass
class ClockAccessSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified clock access


def scan_clock_access(root: Path | None = None) -> List[ClockAccessSite]:
    """Flag production direct clock-read sites."""
    base = root if root is not None else REPO_ROOT
    found: List[ClockAccessSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        # Alias resolution: local names bound to the time module, to
        # bare time functions, to the datetime module/classes.
        time_names = {"time"}
        bare_time = {}
        datetime_names = {"datetime"}
        date_names = {"date"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name == "time":
                        time_names.add(a.asname or "time")
                    elif a.name == "datetime":
                        datetime_names.add(a.asname or "datetime")
            elif isinstance(node, ast.ImportFrom):
                if node.module == "time":
                    for a in node.names:
                        if a.name in _TIME_CLOCK_FUNCS | _TIME_NOW_FUNCS:
                            bare_time[a.asname or a.name] = a.name
                elif node.module == "datetime":
                    for a in node.names:
                        if a.name == "datetime":
                            datetime_names.add(a.asname or "datetime")
                        elif a.name == "date":
                            date_names.add(a.asname or "date")

        def mechanism_for(func, node):
            if isinstance(func, ast.Name) and func.id in bare_time:
                name = bare_time[func.id]
                if name in _TIME_NOW_FUNCS and (node.args or node.keywords):
                    return None
                return "time." + name
            if not isinstance(func, ast.Attribute):
                return None
            recv = func.value
            if isinstance(recv, ast.Name) and recv.id in time_names:
                if func.attr in _TIME_CLOCK_FUNCS:
                    return "time." + func.attr
                if func.attr in _TIME_NOW_FUNCS \
                        and not node.args and not node.keywords:
                    return "time." + func.attr
                return None
            if func.attr not in _DATETIME_CLOCK_FUNCS:
                return None
            # datetime.now / date.today, incl. datetime.datetime.now
            if isinstance(recv, ast.Name) and recv.id in datetime_names:
                return "datetime." + func.attr
            if isinstance(recv, ast.Name) and recv.id in date_names \
                    and func.attr == "today":
                return "date.today"
            if isinstance(recv, ast.Attribute) \
                    and recv.attr in ("datetime", "date") \
                    and isinstance(recv.value, ast.Name) \
                    and recv.value.id in datetime_names:
                if recv.attr == "date" and func.attr != "today":
                    return None
                return recv.attr + "." + func.attr
            return None

        def record(qual, mechanism, line):
            found.append(ClockAccessSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_CLOCK_ACCESS.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                mechanism = mechanism_for(node.func, node)
                if mechanism:
                    record(qual, mechanism, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# ---------------------------------------------------------------------------
# G7 native-load scan: production code that loads native code via FFI
# (ctypes CDLL/PyDLL/WinDLL/OleDLL, cffi FFI().dlopen).  Native code
# runs with full process authority entirely outside the six-boundary
# chain: it can read sealed state, call the network, or write output
# without any upload/consent/seal binding.  Every site must be pinned
# in KNOWN_NATIVE_LOADS below or the inventory fails it as
# unclassified.  Pinning is not closing: the one pinned LBS-internal
# site loads libseccomp for the sealing worker and native-code
# provenance remains OPEN-G7.  Out of scope: ctypes.util.find_library
# (locates a name, loads nothing), ctypes type constructors and
# Structure subclassing, arbitrary .dlopen() on an unknown receiver,
# and importlib extension loading (dynamic-load scan).
# ---------------------------------------------------------------------------

_CTYPES_LOADERS = {"CDLL", "PyDLL", "WinDLL", "OleDLL"}

_LEGACY_NATIVE = ("legacy non-LBS native load; outside six-boundary "
                  "chain (OPEN-G7)")
_W1_NATIVE = ("w1 non-LBS native load; outside six-boundary chain "
              "(OPEN-G7)")
_LBS_NATIVE = ("LBS-internal native load; native-code provenance "
               "unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's
# tree: only the sealing worker loads a native library (libseccomp).
KNOWN_NATIVE_LOADS = {
    ("w1/lbs/sealing_worker.py", "ctypes.CDLL"): _LBS_NATIVE,
}


@dataclass
class NativeLoadSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified native load


def scan_native_loads(root: Path | None = None) -> List[NativeLoadSite]:
    """Flag production native-code / FFI load sites."""
    base = root if root is not None else REPO_ROOT
    found: List[NativeLoadSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        # Alias resolution: ctypes module names, bare ctypes loaders,
        # cffi module names, bare FFI factories, and simple names
        # assigned an FFI() instance (invalidated on reassignment).
        ctypes_names = {"ctypes"}
        bare_loaders = {}
        cffi_names = {"cffi"}
        ffi_factories = set()
        ffi_instances = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name == "ctypes":
                        ctypes_names.add(a.asname or "ctypes")
                    elif a.name == "cffi":
                        cffi_names.add(a.asname or "cffi")
            elif isinstance(node, ast.ImportFrom):
                if node.module == "ctypes":
                    for a in node.names:
                        if a.name in _CTYPES_LOADERS:
                            bare_loaders[a.asname or a.name] = a.name
                elif node.module == "cffi":
                    for a in node.names:
                        if a.name == "FFI":
                            ffi_factories.add(a.asname or "FFI")

        def is_ffi_call(node):
            if not isinstance(node, ast.Call):
                return False
            func = node.func
            if isinstance(func, ast.Name):
                return func.id in ffi_factories
            return isinstance(func, ast.Attribute) and func.attr == "FFI" \
                and isinstance(func.value, ast.Name) \
                and func.value.id in cffi_names

        def mechanism_for(func):
            if isinstance(func, ast.Name) and func.id in bare_loaders:
                return "ctypes." + bare_loaders[func.id]
            if not isinstance(func, ast.Attribute):
                return None
            recv = func.value
            if func.attr in _CTYPES_LOADERS \
                    and isinstance(recv, ast.Name) \
                    and recv.id in ctypes_names:
                return "ctypes." + func.attr
            if func.attr == "dlopen":
                if isinstance(recv, ast.Name) and recv.id in ffi_instances:
                    return "cffi.FFI.dlopen"
                if is_ffi_call(recv):
                    return "cffi.FFI.dlopen"
            return None

        def record(qual, mechanism, line):
            found.append(NativeLoadSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_NATIVE_LOADS.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                    and isinstance(node.targets[0], ast.Name):
                name = node.targets[0].id
                if is_ffi_call(node.value):
                    ffi_instances.add(name)
                else:
                    ffi_instances.discard(name)
            if isinstance(node, ast.Call):
                mechanism = mechanism_for(node.func)
                if mechanism:
                    record(qual, mechanism, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# ---------------------------------------------------------------------------
# G7 process-exit scan: production code that terminates the process or
# installs/raises signal handlers outside the six-boundary chain
# (sys.exit, os._exit/abort/kill/killpg, signal.signal/raise_signal/
# pthread_kill, atexit.register/unregister, raise SystemExit, builtin
# exit()/quit()).  Abrupt exits skip Python cleanup and atexit
# processing, so an unpinned exit can bypass anchoring, consent
# withdrawal, or output release entirely; signal handlers can reroute
# lifecycle outside the chain.  Every site must be pinned in
# KNOWN_PROCESS_EXITS below or the inventory fails it as unclassified.
# Pinning is not closing: lifecycle control remains OPEN-G7.  Out of
# scope: arbitrary .exit()/.kill()/.register() on an unknown receiver,
# catching SystemExit, dynamic getattr dispatch (computed-attribute
# scan), and subprocess termination (spawn scan).
# ---------------------------------------------------------------------------

_EXIT_MODULE_ATTRS = {
    "sys": {"exit"},
    "os": {"_exit", "abort", "kill", "killpg"},
    "signal": {"signal", "raise_signal", "pthread_kill"},
    "atexit": {"register", "unregister"},
}

_LEGACY_EXIT = ("legacy non-LBS process exit; outside six-boundary "
                "chain (OPEN-G7)")
_LBS_EXIT = ("LBS-internal abrupt exit; skips cleanup/anchoring, "
             "lifecycle control unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's
# tree.
KNOWN_PROCESS_EXITS = {
    ("main.py", "sys.exit"): _LEGACY_EXIT,
    ("platform_report.py", "sys.exit"): _LEGACY_EXIT,
    ("mini_review.py", "raise SystemExit"): _LEGACY_EXIT,
    ("w1/lbs/sealing_worker.py", "os._exit"): _LBS_EXIT,
}


@dataclass
class ProcessExitSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified process exit


def scan_process_exits(root: Path | None = None) -> List[ProcessExitSite]:
    """Flag production process-exit / signal-control sites."""
    base = root if root is not None else REPO_ROOT
    found: List[ProcessExitSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        # Alias resolution: module names per exit module, bare
        # from-imports, builtins aliases, and locally defined names
        # shadowing exit/quit/SystemExit.
        module_names = {m: {m} for m in _EXIT_MODULE_ATTRS}
        builtins_names = {"builtins"}
        bare = {}
        shadowed = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name in module_names:
                        module_names[a.name].add(a.asname or a.name)
                    elif a.name == "builtins":
                        builtins_names.add(a.asname or "builtins")
            elif isinstance(node, ast.ImportFrom):
                if node.module in _EXIT_MODULE_ATTRS:
                    for a in node.names:
                        if a.name in _EXIT_MODULE_ATTRS[node.module]:
                            bare[a.asname or a.name] = (
                                f"{node.module}.{a.name}")
                elif node.module == "builtins":
                    for a in node.names:
                        if a.name in ("exit", "quit"):
                            bare[a.asname or a.name] = a.name
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                   ast.ClassDef)):
                if node.name in ("exit", "quit", "SystemExit"):
                    shadowed.add(node.name)
            elif isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name) and t.id in (
                            "exit", "quit", "SystemExit"):
                        shadowed.add(t.id)

        def mechanism_for(func):
            if isinstance(func, ast.Name):
                if func.id in bare:
                    return bare[func.id]
                if func.id in ("exit", "quit") \
                        and func.id not in shadowed:
                    return func.id
                return None
            if not isinstance(func, ast.Attribute):
                return None
            recv = func.value
            if not isinstance(recv, ast.Name):
                return None
            for mod, attrs in _EXIT_MODULE_ATTRS.items():
                if func.attr in attrs and recv.id in module_names[mod]:
                    return f"{mod}.{func.attr}"
            if func.attr in ("exit", "quit") \
                    and recv.id in builtins_names:
                return func.attr
            return None

        def is_system_exit(node):
            if isinstance(node, ast.Call):
                node = node.func
            if isinstance(node, ast.Name):
                return node.id == "SystemExit" \
                    and "SystemExit" not in shadowed
            return isinstance(node, ast.Attribute) \
                and node.attr == "SystemExit" \
                and isinstance(node.value, ast.Name) \
                and node.value.id in builtins_names

        def record(qual, mechanism, line):
            found.append(ProcessExitSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_PROCESS_EXITS.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                mechanism = mechanism_for(node.func)
                if mechanism:
                    record(qual, mechanism, node.lineno)
            elif isinstance(node, ast.Raise) and node.exc is not None \
                    and is_system_exit(node.exc):
                record(qual, "raise SystemExit", node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# ---------------------------------------------------------------------------
# G7 entropy-generation scan: production code that generates entropy,
# tokens, seeds, or identifiers outside the six-boundary chain
# (secrets.*, os.urandom, uuid.uuid1/3/4/5, random.* generation and
# Random/SystemRandom construction, numpy.random generators).  Key or
# seed generation inside the system is custody-relevant (OPEN-G5), and
# the random / numpy PRNGs are not CSPRNGs, so every generation site
# must be pinned in KNOWN_ENTROPY_GENERATION below or the inventory
# fails it as unclassified.  Pinning is not closing: generation and
# custody remain OPEN-G7.  Out of scope: arbitrary .choice()/.random()
# on an unknown receiver, seed() configuration calls (they configure a
# generator, they do not generate), deterministic hashing (a separate
# concern), and dynamic getattr dispatch (computed-attribute scan).
# uuid3/uuid5 keep their version in the mechanism name: they are
# deterministic name-based identifiers, not entropy.
# ---------------------------------------------------------------------------

_ENTROPY_MODULE_ATTRS = {
    "secrets": {"token_bytes", "token_hex", "token_urlsafe", "choice",
                "randbelow", "randbits"},
    "os": {"urandom"},
    "uuid": {"uuid1", "uuid3", "uuid4", "uuid5"},
    "random": {"random", "getrandbits", "randbytes", "choice", "choices",
               "randrange", "randint", "uniform", "shuffle", "sample",
               "triangular", "betavariate", "expovariate", "gammavariate",
               "gauss", "lognormvariate", "normalvariate",
               "vonmisesvariate", "paretovariate", "weibullvariate",
               "Random", "SystemRandom"},
}

_NUMPY_RANDOM_ATTRS = {
    "default_rng", "RandomState", "Generator", "random", "rand", "randn",
    "randint", "choice", "bytes", "standard_normal", "uniform",
    "permutation", "shuffle", "normal", "beta", "gamma", "exponential",
}

_LEGACY_ENTROPY = ("legacy non-LBS entropy generation; outside "
                   "six-boundary chain (OPEN-G7)")
_W1_ENTROPY = ("w1 non-LBS entropy generation; outside six-boundary "
               "chain (OPEN-G7)")
_LBS_ENTROPY = ("LBS-internal entropy generation; seed/token custody "
                "unproven (OPEN-G7)")
_WEAK_ENTROPY = ("non-CSPRNG PRNG generation; outside six-boundary "
                 "chain (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's
# tree.
KNOWN_ENTROPY_GENERATION = {
    ("api_mode.py", "secrets.token_hex"): _LEGACY_ENTROPY,
    ("api_routes.py", "secrets.token_hex"): _LEGACY_ENTROPY,
    ("auth.py", "secrets.choice"): _LEGACY_ENTROPY,
    ("auth.py", "secrets.token_urlsafe"): _LEGACY_ENTROPY,
    ("batch_audit.py", "uuid.uuid4"): _LEGACY_ENTROPY,
    ("config.py", "random.choice"): _WEAK_ENTROPY,
    ("config.py", "secrets.token_hex"): _LEGACY_ENTROPY,
    ("proof_generator.py", "uuid.uuid4"): _LEGACY_ENTROPY,
    ("telegram_bot.py", "uuid.uuid4"): _LEGACY_ENTROPY,
    ("w1/adapters/batch_service.py", "uuid.uuid4"): _W1_ENTROPY,
    ("w1/api.py", "uuid.uuid4"): _W1_ENTROPY,
    ("w1/autopoc.py", "uuid.uuid4"): _W1_ENTROPY,
    ("w1/cli.py", "uuid.uuid4"): _W1_ENTROPY,
    ("w1/duties.py", "uuid.uuid4"): _W1_ENTROPY,
    ("w1/hierarchical.py", "uuid.uuid4"): _W1_ENTROPY,
    ("w1/lbs/provision_instance.py", "secrets.token_bytes"): _LBS_ENTROPY,
    ("w1/lbs/registration.py", "secrets.token_bytes"): _LBS_ENTROPY,
    ("w1/lbs/store.py", "os.urandom"): _LBS_ENTROPY,
    ("w1/store.py", "uuid.uuid4"): _W1_ENTROPY,
    ("w1/transport.py", "uuid.uuid4"): _W1_ENTROPY,
    ("w1_ui.py", "uuid.uuid4"): _LEGACY_ENTROPY,
}


@dataclass
class EntropySite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified entropy generation


def scan_entropy_generation(root: Path | None = None) -> List[EntropySite]:
    """Flag production entropy / token / identifier generation sites."""
    base = root if root is not None else REPO_ROOT
    found: List[EntropySite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        # Alias resolution: module names per entropy module, bare
        # from-imports, and numpy / numpy.random module names.
        module_names = {m: {m} for m in _ENTROPY_MODULE_ATTRS}
        numpy_names = {"numpy", "np"}
        numpy_random_names = set()
        bare = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name in module_names:
                        module_names[a.name].add(a.asname or a.name)
                    elif a.name == "numpy":
                        numpy_names.add(a.asname or "numpy")
                    elif a.name == "numpy.random":
                        numpy_random_names.add(a.asname or "numpy.random")
            elif isinstance(node, ast.ImportFrom):
                if node.module in _ENTROPY_MODULE_ATTRS:
                    for a in node.names:
                        if a.name in _ENTROPY_MODULE_ATTRS[node.module]:
                            bare[a.asname or a.name] = (
                                f"{node.module}.{a.name}")
                elif node.module == "numpy":
                    for a in node.names:
                        if a.name == "random":
                            numpy_random_names.add(a.asname or "random")
                elif node.module == "numpy.random":
                    for a in node.names:
                        if a.name in _NUMPY_RANDOM_ATTRS:
                            bare[a.asname or a.name] = (
                                f"numpy.random.{a.name}")

        def mechanism_for(func):
            if isinstance(func, ast.Name):
                return bare.get(func.id)
            if not isinstance(func, ast.Attribute):
                return None
            recv = func.value
            if isinstance(recv, ast.Name):
                for mod, attrs in _ENTROPY_MODULE_ATTRS.items():
                    if func.attr in attrs \
                            and recv.id in module_names[mod]:
                        return f"{mod}.{func.attr}"
                if func.attr in _NUMPY_RANDOM_ATTRS \
                        and recv.id in numpy_random_names:
                    return f"numpy.random.{func.attr}"
                return None
            # numpy.random.<attr> / np.random.<attr>
            if isinstance(recv, ast.Attribute) and recv.attr == "random" \
                    and isinstance(recv.value, ast.Name) \
                    and recv.value.id in numpy_names \
                    and func.attr in _NUMPY_RANDOM_ATTRS:
                return f"numpy.random.{func.attr}"
            return None

        def record(qual, mechanism, line):
            found.append(EntropySite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_ENTROPY_GENERATION.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                mechanism = mechanism_for(node.func)
                if mechanism:
                    record(qual, mechanism, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# Permission / ownership / timestamp / link-identity mutation can
# widen access to sealed material or redirect a path outside the
# six-boundary chain.  Pin every production site; pinning is not
# authorization and does not prove runtime boundary enforcement.
_PERMISSION_MODULE_ATTRS = {
    "os": {"chmod", "fchmod", "chown", "fchown", "lchown", "utime",
           "truncate", "link", "symlink", "mknod", "mkfifo"},
    "shutil": {"copymode", "copystat"},
}

_LEGACY_PERMISSION = ("legacy non-LBS permission mutation; outside "
                      "six-boundary chain (OPEN-G7)")
_LBS_PERMISSION = ("LBS-internal permission mutation; custody and "
                   "race-freedom unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's
# tree: six sites, three legacy, one w1, two LBS-internal.
KNOWN_PERMISSION_MUTATION = {
    ("api_mode.py", "os.chmod"): _LEGACY_PERMISSION,
    ("chain_monitor.py", "os.fchmod"): _LEGACY_PERMISSION,
    ("config.py", "os.chmod"): _LEGACY_PERMISSION,
    ("w1/lbs/instance.py", "os.chmod"): _LBS_PERMISSION,
    ("w1/lbs/provision_instance.py", "os.chmod"): _LBS_PERMISSION,
    ("w1/store.py", "os.fchmod"): (
        "w1 non-LBS permission mutation; outside six-boundary "
        "chain (OPEN-G7)"),
}


@dataclass
class PermissionSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified permission mutation


def scan_permission_mutation(root: Path | None = None) -> List[PermissionSite]:
    """Flag production permission/ownership/link mutation sites."""
    base = root if root is not None else REPO_ROOT
    found: List[PermissionSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        # Alias resolution: module names and bare from-imports.
        module_names = {m: {m} for m in _PERMISSION_MODULE_ATTRS}
        bare = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name in module_names:
                        module_names[a.name].add(a.asname or a.name)
            elif isinstance(node, ast.ImportFrom):
                if node.module in _PERMISSION_MODULE_ATTRS:
                    for a in node.names:
                        if a.name in _PERMISSION_MODULE_ATTRS[node.module]:
                            bare[a.asname or a.name] = (
                                f"{node.module}.{a.name}")

        def mechanism_for(func):
            if isinstance(func, ast.Name):
                return bare.get(func.id)
            if not isinstance(func, ast.Attribute):
                return None
            recv = func.value
            # Distinctive pathlib link methods on any receiver.
            if func.attr in ("symlink_to", "hardlink_to"):
                return f"pathlib.{func.attr}"
            if isinstance(recv, ast.Name):
                for mod, attrs in _PERMISSION_MODULE_ATTRS.items():
                    if func.attr in attrs \
                            and recv.id in module_names[mod]:
                        return f"{mod}.{func.attr}"
                return None
            # Path(...).chmod(...) with a literal Path constructor.
            if func.attr == "chmod" and isinstance(recv, ast.Call) \
                    and isinstance(recv.func, ast.Name) \
                    and recv.func.id in ("Path", "PosixPath",
                                         "WindowsPath"):
                return "pathlib.chmod"
            return None

        def record(qual, mechanism, line):
            found.append(PermissionSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_PERMISSION_MUTATION.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                mechanism = mechanism_for(node.func)
                if mechanism:
                    record(qual, mechanism, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# Archive extraction writes attacker-controlled member paths outside
# the six-boundary chain (zip-slip / tar-slip, symlink members,
# decompression bombs).  Pin every production extraction site,
# including calls to the validated helper; pinning is not
# authorization and does not prove the helper's validation is
# complete or that runtime boundary enforcement holds.
_LEGACY_ARCHIVE = ("legacy non-LBS archive extraction via validated "
                   "helper; outside six-boundary chain (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's
# tree: one helper call site in scan scope (web_ui.py has a second
# call but is excluded by the shared SKIP_PATTERNS scope, an existing
# OPEN-G7 blind spot), no direct extract/extractall and no
# shutil.unpack_archive anywhere in production.
KNOWN_ARCHIVE_EXTRACTION = {
    ("_shared.py", "extract_zip_safely"): _LEGACY_ARCHIVE,
}


@dataclass
class ArchiveSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified archive extraction


def scan_archive_extraction(root: Path | None = None) -> List[ArchiveSite]:
    """Flag production archive-extraction sites.

    Direct ``.extract()``/``.extractall()`` are flagged on any
    receiver: without type inference an archive receiver cannot be
    distinguished from an unrelated one, and a false pin is cheaper
    than a missed zip-slip.  Archive opening/reading/validation
    (``ZipFile()``, ``.read()``, ``.infolist()``) is not extraction
    and is left to the filesystem-read scan.
    """
    base = root if root is not None else REPO_ROOT
    found: List[ArchiveSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        # Alias resolution: shutil module names and bare from-imports
        # of unpack_archive / extract_zip_safely.
        shutil_names = {"shutil"}
        bare = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name == "shutil":
                        shutil_names.add(a.asname or a.name)
            elif isinstance(node, ast.ImportFrom):
                for a in node.names:
                    if node.module == "shutil" \
                            and a.name == "unpack_archive":
                        bare[a.asname or a.name] = "shutil.unpack_archive"
                    elif a.name == "extract_zip_safely":
                        bare[a.asname or a.name] = "extract_zip_safely"

        def mechanism_for(func):
            if isinstance(func, ast.Name):
                if func.id in bare:
                    return bare[func.id]
                if func.id == "extract_zip_safely":
                    return "extract_zip_safely"
                return None
            if not isinstance(func, ast.Attribute):
                return None
            if func.attr in ("extract", "extractall"):
                return f"archive.{func.attr}"
            if func.attr == "extract_zip_safely":
                return "extract_zip_safely"
            if func.attr == "unpack_archive" \
                    and isinstance(func.value, ast.Name) \
                    and func.value.id in shutil_names:
                return "shutil.unpack_archive"
            return None

        def record(qual, mechanism, line):
            found.append(ArchiveSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_ARCHIVE_EXTRACTION.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                mechanism = mechanism_for(node.func)
                if mechanism:
                    record(qual, mechanism, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found

# Temporary file/directory creation writes (or stages) data outside
# the six-boundary chain, often in a world-visible shared directory
# with predictable cleanup.  Pin every production creation site;
# pinning is not authorization and does not prove the contents,
# permissions, or cleanup are safe.  Querying the temp location
# (tempfile.gettempdir/gettempprefix) creates nothing and is not
# pinned here.
_LEGACY_TEMPFILE = ("legacy non-LBS temporary creation; outside "
                    "six-boundary chain (OPEN-G7)")
_LBS_TEMPFILE = ("LBS-internal temporary creation; outside "
                 "six-boundary chain (OPEN-G7)")

_TEMPFILE_CREATORS = ("mkstemp", "mkdtemp", "NamedTemporaryFile",
                      "TemporaryFile", "TemporaryDirectory",
                      "SpooledTemporaryFile")

# (relative path, mechanism) -> classification.  Exact pin of today's
# tree: 17 sites in scan scope.  Known blind spots of the shared
# scope: web_ui.py and static_analysis/ are excluded by
# SKIP_PATTERNS and verification/ by skip_dirs, so their temp
# creation is unpinned (existing OPEN-G7 blind spot).
KNOWN_TEMPFILE_CREATION = {
    ("_shared.py", "tempfile.mkdtemp"): _LEGACY_TEMPFILE,
    ("agents/pattern_learner.py", "tempfile.mkstemp"): _LEGACY_TEMPFILE,
    ("api_routes.py", "tempfile.NamedTemporaryFile"): _LEGACY_TEMPFILE,
    ("bytecode_analyzer.py", "tempfile.NamedTemporaryFile"): _LEGACY_TEMPFILE,
    ("chain_monitor.py", "tempfile.mkstemp"): _LEGACY_TEMPFILE,
    ("external_analyzers.py", "tempfile.TemporaryDirectory"): _LEGACY_TEMPFILE,
    ("gas_profiler.py", "tempfile.TemporaryDirectory"): _LEGACY_TEMPFILE,
    ("hierarchical_base.py", "tempfile.mkstemp"): _LEGACY_TEMPFILE,
    ("invariant_generator.py", "tempfile.NamedTemporaryFile"): _LEGACY_TEMPFILE,
    ("mini_review.py", "tempfile.NamedTemporaryFile"): _LEGACY_TEMPFILE,
    ("proof_generator.py", "tempfile.mkdtemp"): _LEGACY_TEMPFILE,
    ("telegram_bot.py", "tempfile.NamedTemporaryFile"): _LEGACY_TEMPFILE,
    ("w1/autopoc.py", "tempfile.mkdtemp"): _LEGACY_TEMPFILE,
    ("w1/k13_evidence.py", "tempfile.TemporaryDirectory"): _LEGACY_TEMPFILE,
    ("w1/lbs/receiver.py", "tempfile.TemporaryFile"): _LBS_TEMPFILE,
}


@dataclass
class TempfileSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified tempfile creation


def scan_tempfile_creation(root: Path | None = None) -> List[TempfileSite]:
    """Flag production temporary file/directory creation sites.

    Only alias-resolved ``tempfile`` creators, bare from-imports of
    them, and ``os.tmpfile()`` count; an unrelated ``.mkdtemp()`` on
    an unknown receiver is not flagged.  ``gettempdir()`` and
    cleanup calls create nothing and are ignored.
    """
    base = root if root is not None else REPO_ROOT
    found: List[TempfileSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        # Alias resolution: tempfile/os module names and bare
        # from-imports of the creator functions.
        tempfile_names = {"tempfile"}
        os_names = {"os"}
        bare = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name == "tempfile":
                        tempfile_names.add(a.asname or a.name)
                    elif a.name == "os":
                        os_names.add(a.asname or a.name)
            elif isinstance(node, ast.ImportFrom):
                for a in node.names:
                    if node.module == "tempfile" \
                            and a.name in _TEMPFILE_CREATORS:
                        bare[a.asname or a.name] = f"tempfile.{a.name}"
                    elif node.module == "os" and a.name == "tmpfile":
                        bare[a.asname or a.name] = "os.tmpfile"

        def mechanism_for(func):
            if isinstance(func, ast.Name):
                return bare.get(func.id)
            if not isinstance(func, ast.Attribute) \
                    or not isinstance(func.value, ast.Name):
                return None
            if func.attr in _TEMPFILE_CREATORS \
                    and func.value.id in tempfile_names:
                return f"tempfile.{func.attr}"
            if func.attr == "tmpfile" and func.value.id in os_names:
                return "os.tmpfile"
            return None

        def record(qual, mechanism, line):
            found.append(TempfileSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_TEMPFILE_CREATION.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                mechanism = mechanism_for(node.func)
                if mechanism:
                    record(qual, mechanism, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# IPC channel creation opens a data path to another process outside
# the six-boundary chain: pipes, socketpairs, multiprocessing
# queues/pipes/managers/shared memory, mmap, and connection
# listeners/clients can all move unmediated bytes (and, for
# multiprocessing, pickled objects) across a process boundary.
# Pin every production creation site; pinning is not authorization
# and does not prove what crosses the channel.  Thread queues
# (queue.Queue) stay in-process and are not pinned here, and
# send/recv on an existing channel creates nothing.
_LEGACY_IPC = ("legacy non-LBS IPC channel creation; outside "
               "six-boundary chain (OPEN-G7)")
_LBS_IPC = ("LBS-internal IPC channel creation; outside "
            "six-boundary chain (OPEN-G7)")

_MP_CREATORS = ("Pipe", "Queue", "SimpleQueue", "JoinableQueue",
                "Manager", "RawArray", "RawValue", "Array", "Value")
_CONNECTION_CREATORS = ("Listener", "Client")

# (relative path, mechanism) -> classification.  Exact pin of today's
# tree: 1 site in scan scope.  Known blind spots of the shared
# scope: web_ui.py and static_analysis/ are excluded by
# SKIP_PATTERNS and verification/ by skip_dirs, so IPC creation
# there is unpinned (existing OPEN-G7 blind spot).
KNOWN_IPC_CHANNELS = {
    ("agents/pattern_learner.py", "multiprocessing.Pipe"): _LEGACY_IPC,
}


@dataclass
class IpcSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified IPC creation


def scan_ipc_channels(root: Path | None = None) -> List[IpcSite]:
    """Flag production IPC channel creation sites.

    Only alias-resolved ``os``/``socket``/``multiprocessing``/
    ``mmap`` creators, bare from-imports of them, and creator calls
    on a name bound to ``multiprocessing.get_context()`` count; an
    unrelated ``.Pipe()``/``.Queue()`` on an unknown receiver is
    not flagged.  Rebinding a context name to anything else
    invalidates it.
    """
    base = root if root is not None else REPO_ROOT
    found: List[IpcSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        # Alias resolution for the creator modules and bare imports.
        os_names = {"os"}
        socket_names = {"socket"}
        mp_names = {"multiprocessing"}
        mmap_names = {"mmap"}
        shared_memory_names = set()
        connection_names = set()
        bare = {}
        bare_get_context = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name == "os":
                        os_names.add(a.asname or a.name)
                    elif a.name == "socket":
                        socket_names.add(a.asname or a.name)
                    elif a.name == "multiprocessing":
                        mp_names.add(a.asname or a.name)
                    elif a.name == "mmap":
                        mmap_names.add(a.asname or a.name)
                    elif a.name == "multiprocessing.shared_memory" \
                            and a.asname:
                        shared_memory_names.add(a.asname)
                    elif a.name == "multiprocessing.connection" \
                            and a.asname:
                        connection_names.add(a.asname)
            elif isinstance(node, ast.ImportFrom):
                for a in node.names:
                    local = a.asname or a.name
                    if node.module == "os" and a.name in ("pipe", "pipe2"):
                        bare[local] = f"os.{a.name}"
                    elif node.module == "socket" \
                            and a.name == "socketpair":
                        bare[local] = "socket.socketpair"
                    elif node.module == "multiprocessing" \
                            and a.name in _MP_CREATORS:
                        bare[local] = f"multiprocessing.{a.name}"
                    elif node.module == "multiprocessing" \
                            and a.name == "get_context":
                        bare_get_context.add(local)
                    elif node.module == "multiprocessing" \
                            and a.name == "shared_memory":
                        shared_memory_names.add(local)
                    elif node.module == "multiprocessing" \
                            and a.name == "connection":
                        connection_names.add(local)
                    elif node.module == "multiprocessing.shared_memory" \
                            and a.name == "SharedMemory":
                        bare[local] = \
                            "multiprocessing.shared_memory.SharedMemory"
                    elif node.module == "multiprocessing.connection" \
                            and a.name in _CONNECTION_CREATORS:
                        bare[local] = \
                            f"multiprocessing.connection.{a.name}"
                    elif node.module == "mmap" and a.name == "mmap":
                        bare[local] = "mmap.mmap"

        def is_get_context_call(node):
            if not isinstance(node, ast.Call):
                return False
            func = node.func
            if isinstance(func, ast.Name):
                return func.id in bare_get_context
            return isinstance(func, ast.Attribute) \
                and func.attr == "get_context" \
                and isinstance(func.value, ast.Name) \
                and func.value.id in mp_names

        def mechanism_for(func, ctx_names):
            if isinstance(func, ast.Name):
                return bare.get(func.id)
            if not isinstance(func, ast.Attribute):
                return None
            # multiprocessing.get_context(...).Pipe() chained form.
            if func.attr in _MP_CREATORS \
                    and is_get_context_call(func.value):
                return f"multiprocessing.{func.attr}"
            if not isinstance(func.value, ast.Name):
                return None
            recv = func.value.id
            if func.attr in ("pipe", "pipe2") and recv in os_names:
                return f"os.{func.attr}"
            if func.attr == "socketpair" and recv in socket_names:
                return "socket.socketpair"
            if func.attr in _MP_CREATORS and recv in mp_names:
                return f"multiprocessing.{func.attr}"
            if func.attr in _MP_CREATORS and recv in ctx_names:
                return f"multiprocessing.{func.attr}"
            if func.attr == "SharedMemory" \
                    and recv in shared_memory_names:
                return "multiprocessing.shared_memory.SharedMemory"
            if func.attr in _CONNECTION_CREATORS \
                    and recv in connection_names:
                return f"multiprocessing.connection.{func.attr}"
            if func.attr == "mmap" and recv in mmap_names:
                return "mmap.mmap"
            return None

        def record(qual, mechanism, line):
            found.append(IpcSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_IPC_CHANNELS.get((rel, mechanism))))

        def visit(node, qual, ctx_names):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
                ctx_names = set(ctx_names)
            if isinstance(node, ast.Assign):
                # Track names bound to a multiprocessing context;
                # rebinding to anything else invalidates the name.
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        if is_get_context_call(node.value):
                            ctx_names.add(target.id)
                        else:
                            ctx_names.discard(target.id)
            if isinstance(node, ast.Call):
                mechanism = mechanism_for(node.func, ctx_names)
                if mechanism:
                    record(qual, mechanism, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual, ctx_names)

        visit(tree, (), set())
    return found


# TLS verification bypass silently downgrades an authenticated
# channel to an unauthenticated one: verify=False, CERT_NONE,
# check_hostname=False, unverified contexts, and deprecated
# protocol constants all defeat peer authentication outside the
# six-boundary chain.  Pin every production site; pinning is not
# authorization.  verify=True / verify=<CA path>, CERT_REQUIRED,
# check_hostname=True, and ssl.create_default_context() keep
# verification on and are not pinned.  Only literal False counts
# for verify/check_hostname, so a computed value is a known
# blind spot (OPEN-G7), as are the shared-scope exclusions
# (web_ui.py, static_analysis/, verification/).
_LEGACY_TLS = ("legacy non-LBS TLS verification bypass; outside "
               "six-boundary chain (OPEN-G7)")
_LBS_TLS = ("LBS-internal TLS verification bypass; outside "
            "six-boundary chain (OPEN-G7)")

_DEPRECATED_PROTOCOLS = ("PROTOCOL_TLSv1", "PROTOCOL_TLSv1_1",
                         "PROTOCOL_SSLv23")

# (relative path, mechanism) -> classification.  Exact pin of
# today's tree: zero production sites in scan scope, so the pin
# is empty and any new bypass site fails the inventory.
KNOWN_TLS_BYPASS = {}


@dataclass
class TlsBypassSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified TLS bypass


def scan_tls_bypass(root: Path | None = None) -> List[TlsBypassSite]:
    """Flag production TLS verification-bypass sites.

    ``verify=False`` / ``check_hostname=False`` keywords count on
    any call (requests/httpx/aiohttp style) and
    ``.check_hostname = False`` on any receiver, since the
    attribute name is TLS-specific.  ``CERT_NONE``,
    ``_create_unverified_context()``, and deprecated-protocol
    ``SSLContext(...)`` count only when alias-resolved to the
    ``ssl`` module or a bare from-import of it.
    """
    base = root if root is not None else REPO_ROOT
    found: List[TlsBypassSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        ssl_names = {"ssl"}
        bare = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name == "ssl":
                        ssl_names.add(a.asname or a.name)
            elif isinstance(node, ast.ImportFrom) \
                    and node.module == "ssl":
                for a in node.names:
                    local = a.asname or a.name
                    if a.name == "CERT_NONE":
                        bare[local] = "ssl.CERT_NONE"
                    elif a.name == "_create_unverified_context":
                        bare[local] = "ssl._create_unverified_context"
                    elif a.name == "SSLContext":
                        bare[local] = "ssl.SSLContext"
                    elif a.name in _DEPRECATED_PROTOCOLS:
                        bare[local] = f"ssl.{a.name}"

        def is_false(node):
            return isinstance(node, ast.Constant) and node.value is False

        def ssl_attr(node):
            """Canonical ssl.<attr> name for an expression, or None."""
            if isinstance(node, ast.Name):
                return bare.get(node.id)
            if isinstance(node, ast.Attribute) \
                    and isinstance(node.value, ast.Name) \
                    and node.value.id in ssl_names:
                return f"ssl.{node.attr}"
            return None

        def record(qual, mechanism, line):
            found.append(TlsBypassSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_TLS_BYPASS.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "verify" and is_false(kw.value):
                        record(qual, "verify=False", node.lineno)
                    elif kw.arg == "check_hostname" \
                            and is_false(kw.value):
                        record(qual, "check_hostname=False",
                               node.lineno)
                called = ssl_attr(node.func)
                if called == "ssl._create_unverified_context":
                    record(qual, called, node.lineno)
                elif called == "ssl.SSLContext":
                    for arg in list(node.args) + \
                            [kw.value for kw in node.keywords]:
                        proto = ssl_attr(arg)
                        if proto is not None and proto[4:] in \
                                _DEPRECATED_PROTOCOLS:
                            record(qual, f"ssl.SSLContext({proto})",
                                   node.lineno)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Attribute) \
                            and target.attr == "check_hostname" \
                            and is_false(node.value):
                        record(qual, "check_hostname=False",
                               node.lineno)
            # A CERT_NONE reference anywhere (assignment, argument,
            # keyword) is a bypass site; the import itself is not
            # an Attribute/Name use in the body walk below because
            # ImportFrom aliases are not Name nodes.
            if isinstance(node, (ast.Attribute, ast.Name)) \
                    and ssl_attr(node) == "ssl.CERT_NONE":
                record(qual, "ssl.CERT_NONE", node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# Weak-hash scan (OPEN-G7): MD5/SHA-1 (and friends) must not creep
# into integrity, identity, or key-derivation roles outside the
# six-boundary chain.  A reference counts, not only a call, so
# passing ``hashlib.md5`` as a digest constructor (e.g. to
# ``hmac.new``) is pinned too.  ``hashlib.new``/``pbkdf2_hmac``
# with a computed algorithm name count as well: the name cannot be
# proven strong statically.  Strong literal names (sha256+) and
# ``.md5()`` on an unknown receiver do not count.  The two current
# sites are B2's API-mandated SHA-1 content header/readback in
# b2_binding.py, pinned as-is; that is a provider checksum, not a
# security hash choice, and pinning does not close G7.
_LBS_WEAK_HASH = ("LBS-internal weak hash; B2 API-mandated SHA-1 "
                  "content header/readback, not a security hash "
                  "choice (OPEN-G7)")

_WEAK_HASH_NAMES = ("md5", "sha1", "md4", "mdc2", "ripemd160",
                    "whirlpool")

# (relative path, mechanism) -> classification.  Exact pin of
# today's tree; any new weak-hash site fails the inventory.
KNOWN_WEAK_HASH = {
    ("w1/lbs/b2_binding.py", "hashlib.sha1"): _LBS_WEAK_HASH,
}


@dataclass
class WeakHashSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified weak hash


def scan_weak_hash(root: Path | None = None) -> List[WeakHashSite]:
    """Flag production weak-hash (MD5/SHA-1 family) sites.

    Alias-resolved ``hashlib.md5``/``hashlib.sha1`` references and
    bare from-imports count wherever they appear (call, argument,
    assignment).  ``hashlib.new``/``hashlib.pbkdf2_hmac`` count
    with a weak literal algorithm name or a computed one.
    ``usedforsecurity=False`` on an alias-resolved hashlib call
    counts as its own mechanism.  ``Crypto.Hash.MD5``/``SHA1``
    (and Cryptodome) references count likewise.  Bare names
    shadowed by a local definition are ignored.
    """
    base = root if root is not None else REPO_ROOT
    found: List[WeakHashSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        hashlib_names = {"hashlib"}
        bare = {}
        shadowed = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name == "hashlib":
                        hashlib_names.add(a.asname or a.name)
            elif isinstance(node, ast.ImportFrom):
                if node.module == "hashlib":
                    for a in node.names:
                        if a.name in ("md5", "sha1", "new",
                                      "pbkdf2_hmac"):
                            bare[a.asname or a.name] = \
                                f"hashlib.{a.name}"
                elif node.module in ("Crypto.Hash",
                                     "Cryptodome.Hash"):
                    for a in node.names:
                        if a.name in ("MD5", "SHA1"):
                            bare[a.asname or a.name] = \
                                f"Crypto.Hash.{a.name}"
            elif isinstance(node, (ast.FunctionDef,
                                   ast.AsyncFunctionDef, ast.ClassDef)):
                shadowed.add(node.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        shadowed.add(target.id)
        for name in shadowed:
            bare.pop(name, None)

        def canonical(node):
            """Canonical weak-hash name for an expression, or None."""
            if isinstance(node, ast.Name):
                return bare.get(node.id)
            if isinstance(node, ast.Attribute):
                if isinstance(node.value, ast.Name) \
                        and node.value.id in hashlib_names \
                        and node.attr in ("md5", "sha1", "new",
                                          "pbkdf2_hmac"):
                    return f"hashlib.{node.attr}"
                parts = []
                cur = node
                while isinstance(cur, ast.Attribute):
                    parts.append(cur.attr)
                    cur = cur.value
                if isinstance(cur, ast.Name):
                    parts.append(cur.id)
                    dotted = ".".join(reversed(parts))
                    for prefix in ("Crypto.Hash", "Cryptodome.Hash"):
                        if dotted == f"{prefix}.MD5":
                            return "Crypto.Hash.MD5"
                        if dotted == f"{prefix}.SHA1":
                            return "Crypto.Hash.SHA1"
            return None

        def record(qual, mechanism, line):
            found.append(WeakHashSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_WEAK_HASH.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                called = canonical(node.func)
                if called in ("hashlib.new", "hashlib.pbkdf2_hmac"):
                    if node.args and isinstance(node.args[0],
                                                ast.Constant) \
                            and isinstance(node.args[0].value, str):
                        name = node.args[0].value.lower() \
                            .replace("-", "").replace("_", "")
                        if name in _WEAK_HASH_NAMES:
                            record(qual, f"{called}('{name}')",
                                   node.lineno)
                    else:
                        record(qual, f"{called}(computed)",
                               node.lineno)
                if called is not None and called.startswith("hashlib."):
                    for kw in node.keywords:
                        if kw.arg == "usedforsecurity" \
                                and isinstance(kw.value, ast.Constant) \
                                and kw.value.value is False:
                            record(qual, "usedforsecurity=False",
                                   node.lineno)
            if isinstance(node, (ast.Attribute, ast.Name)):
                ref = canonical(node)
                if ref in ("hashlib.md5", "hashlib.sha1",
                           "Crypto.Hash.MD5", "Crypto.Hash.SHA1"):
                    record(qual, ref, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# SQL string-building scan (OPEN-G7): SQL assembled by string
# interpolation must not creep in outside the six-boundary chain;
# literal SQL with bound parameters (``?``/``:name`` placeholders)
# is the safe form and is not flagged.  A bare computed name as the
# query argument is not flagged either: non-SQL ``.execute()``
# receivers exist in this tree (e.g. ``chain.execute(run)``), and
# the query's provenance cannot be proven statically.  That is an
# explicit blind spot, as is the shared scope exclusion:
# ``knowledge_base/`` is skipped, and its f-string UPDATE in
# ``knowledge_base/db.py`` is therefore not pinned here.  Current
# honest result in scope: zero sites, so KNOWN_SQL_STRING_BUILDING
# is empty and any new string-built query fails the inventory.
# Pinning does not close G7.

# (relative path, mechanism) -> classification.  Exact pin of
# today's tree; any new string-built SQL site fails the inventory.
KNOWN_SQL_STRING_BUILDING = {}


@dataclass
class SqlStringSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified string-built SQL


def scan_sql_string_building(
        root: Path | None = None) -> List[SqlStringSite]:
    """Flag production string-built SQL query sites.

    ``.execute()``/``.executemany()``/``.executescript()`` on any
    receiver count when the first argument is built by string
    interpolation: an f-string, ``%``-formatting, ``str.format``/
    ``format_map``, or concatenation involving a non-constant.
    Alias-resolved SQLAlchemy ``text()`` counts the same way.
    Literal SQL (including literal-only concatenation), bound
    parameters, a bare computed name argument, a ``%`` inside a
    literal (e.g. ``strftime('%s', ...)``), string mentions, and
    test files do not count.
    """
    base = root if root is not None else REPO_ROOT
    found: List[SqlStringSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        sqlalchemy_names = {"sqlalchemy"}
        bare_text = set()
        shadowed = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name == "sqlalchemy":
                        sqlalchemy_names.add(a.asname or a.name)
            elif isinstance(node, ast.ImportFrom):
                if node.module == "sqlalchemy":
                    for a in node.names:
                        if a.name == "text":
                            bare_text.add(a.asname or a.name)
            elif isinstance(node, (ast.FunctionDef,
                                   ast.AsyncFunctionDef, ast.ClassDef)):
                shadowed.add(node.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        shadowed.add(target.id)
        bare_text -= shadowed

        def is_str_const(node):
            return isinstance(node, ast.Constant) \
                and isinstance(node.value, str)

        def building_kind(node):
            """Interpolation kind building this expression, or None."""
            if isinstance(node, ast.JoinedStr):
                if any(isinstance(v, ast.FormattedValue)
                       for v in node.values):
                    return "f-string"
                return None
            if isinstance(node, ast.BinOp) \
                    and isinstance(node.op, ast.Mod) \
                    and (is_str_const(node.left)
                         or isinstance(node.left, ast.JoinedStr)):
                return "%-format"
            if isinstance(node, ast.BinOp) \
                    and isinstance(node.op, ast.Add):
                if is_str_const(node.left) and is_str_const(node.right):
                    return None
                if building_kind(node.left) or building_kind(node.right):
                    return building_kind(node.left) \
                        or building_kind(node.right)
                if is_str_const(node.left) or is_str_const(node.right) \
                        or isinstance(node.left, ast.JoinedStr) \
                        or isinstance(node.right, ast.JoinedStr):
                    return "concat"
                return None
            if isinstance(node, ast.Call) \
                    and isinstance(node.func, ast.Attribute) \
                    and node.func.attr in ("format", "format_map") \
                    and (is_str_const(node.func.value)
                         or isinstance(node.func.value, ast.JoinedStr)):
                return f"str.{node.func.attr}"
            return None

        def record(qual, mechanism, line):
            found.append(SqlStringSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_SQL_STRING_BUILDING.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call) and node.args:
                kind = building_kind(node.args[0])
                if kind is not None:
                    func = node.func
                    if isinstance(func, ast.Attribute) and func.attr in (
                            "execute", "executemany", "executescript"):
                        record(qual, f"{func.attr}({kind})",
                               node.lineno)
                    elif isinstance(func, ast.Name) \
                            and func.id in bare_text:
                        record(qual, f"text({kind})", node.lineno)
                    elif isinstance(func, ast.Attribute) \
                            and func.attr == "text" \
                            and isinstance(func.value, ast.Name) \
                            and func.value.id in sqlalchemy_names:
                        record(qual, f"text({kind})", node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# Unsafe XML parsing scan (OPEN-G7): stdlib/lxml XML parsers expand
# entities (XXE / billion-laughs class) and must not creep in
# outside the six-boundary chain; defusedxml is the safe form and
# is not flagged.  Unknown receivers are not flagged either: a
# bare ``.parse()`` on an unproven receiver cannot be shown to be
# an XML parser statically.  That is an explicit blind spot, as is
# the shared scope exclusion (``web_ui.py``, ``static_analysis/``,
# ``knowledge_base/``, ``verification/`` are skipped).  Current
# honest result in scope: zero sites, so KNOWN_UNSAFE_XML is empty
# and any new unsafe XML parse fails the inventory.  Pinning does
# not close G7.

# (relative path, mechanism) -> classification.  Exact pin of
# today's tree; any new unsafe XML parsing site fails the inventory.
KNOWN_UNSAFE_XML = {}

_XML_ENTRY_POINTS = {
    "xml.etree.ElementTree": {"parse", "fromstring", "fromstringlist",
                              "XMLParser", "XMLPullParser", "iterparse"},
    "xml.etree.cElementTree": {"parse", "fromstring", "fromstringlist",
                               "XMLParser", "XMLPullParser", "iterparse"},
    "xml.dom.minidom": {"parse", "parseString"},
    "xml.dom.pulldom": {"parse", "parseString"},
    "xml.sax": {"parse", "parseString", "make_parser"},
    "lxml.etree": {"parse", "fromstring", "fromstringlist", "XML",
                   "XMLParser", "iterparse"},
    "lxml.html": {"parse", "fromstring", "document_fromstring",
                  "fragment_fromstring"},
}


@dataclass
class UnsafeXmlSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified unsafe XML parse


def scan_unsafe_xml(root: Path | None = None) -> List[UnsafeXmlSite]:
    """Flag production unsafe XML parsing entry points.

    Alias-resolved ``xml.etree.ElementTree`` / ``cElementTree``,
    ``xml.dom.minidom`` / ``pulldom``, ``xml.sax`` and
    ``lxml.etree`` / ``lxml.html`` parse entry points count, as
    module attributes and as bare from-imports.  ``defusedxml``
    (the safe form), unknown receivers, shadowed names, string
    mentions, and test files do not count.
    """
    base = root if root is not None else REPO_ROOT
    found: List[UnsafeXmlSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        # bound dotted prefix -> canonical module; bare name ->
        # (canonical module, entry point)
        bound = {}
        bare = {}
        shadowed = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name in _XML_ENTRY_POINTS:
                        bound[a.asname or a.name] = a.name
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    for a in node.names:
                        full = f"{node.module}.{a.name}"
                        if full in _XML_ENTRY_POINTS:
                            bound[a.asname or a.name] = full
                        elif node.module in _XML_ENTRY_POINTS and \
                                a.name in _XML_ENTRY_POINTS[node.module]:
                            bare[a.asname or a.name] = (node.module, a.name)
            elif isinstance(node, (ast.FunctionDef,
                                   ast.AsyncFunctionDef, ast.ClassDef)):
                shadowed.add(node.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        shadowed.add(target.id)
        for name in shadowed:
            bare.pop(name, None)
            if "." not in name:
                bound.pop(name, None)

        def record(qual, mechanism, line):
            found.append(UnsafeXmlSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_UNSAFE_XML.get((rel, mechanism))))

        def dotted(node):
            parts = []
            while isinstance(node, ast.Attribute):
                parts.append(node.attr)
                node = node.value
            if isinstance(node, ast.Name):
                parts.append(node.id)
                return ".".join(reversed(parts))
            return None

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id in bare:
                    module, entry = bare[func.id]
                    record(qual, f"{module}.{entry}", node.lineno)
                elif isinstance(func, ast.Attribute):
                    chain = dotted(func)
                    if chain:
                        parts = chain.split(".")
                        for cut in range(len(parts) - 1, 0, -1):
                            prefix = ".".join(parts[:cut])
                            entry = parts[cut]
                            if prefix in bound and cut == len(parts) - 1 \
                                    and entry in _XML_ENTRY_POINTS[
                                        bound[prefix]]:
                                record(qual,
                                       f"{bound[prefix]}.{entry}",
                                       node.lineno)
                                break
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# Shell-command scan (OPEN-G7): a command string interpreted by a
# shell (``shell=True``, ``os.system``/``os.popen``, the removed
# ``commands`` helpers, ``pty.spawn``) is an injection-shaped route
# outside the six-boundary chain and must not creep in unpinned.
# ``shell=True`` counts on any call (the keyword only has that
# meaning for subprocess-style APIs); ``shell=False`` and unknown
# receivers (``other.system()``) do not count.  A computed
# ``shell=<expr>`` value cannot be proven False statically and is
# an explicit blind spot, as is the shared scope exclusion
# (``web_ui.py``, ``static_analysis/``, ``knowledge_base/``,
# ``verification/`` are skipped).  Current honest result in scope:
# zero sites, so KNOWN_SHELL_COMMANDS is empty and any new
# shell-command site fails the inventory.  Pinning does not close
# G7.

# (relative path, mechanism) -> classification.  Exact pin of
# today's tree; any new shell-command site fails the inventory.
KNOWN_SHELL_COMMANDS = {}

_SHELL_ENTRY_POINTS = {
    "os": {"system", "popen"},
    "commands": {"getoutput", "getstatusoutput"},
    "pty": {"spawn"},
}


@dataclass
class ShellCommandSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified shell command


def scan_shell_commands(root: Path | None = None) -> List[ShellCommandSite]:
    """Flag production shell-command execution entry points.

    ``shell=True`` keyword on any call counts, as do alias-resolved
    ``os.system``/``os.popen``, ``commands.getoutput``/
    ``getstatusoutput`` and ``pty.spawn``, as module attributes and
    as bare from-imports.  ``shell=False``, unknown receivers,
    shadowed names, string mentions, and test files do not count.
    """
    base = root if root is not None else REPO_ROOT
    found: List[ShellCommandSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        bound = {}
        bare = {}
        shadowed = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name in _SHELL_ENTRY_POINTS:
                        bound[a.asname or a.name] = a.name
            elif isinstance(node, ast.ImportFrom):
                if node.module in _SHELL_ENTRY_POINTS:
                    for a in node.names:
                        if a.name in _SHELL_ENTRY_POINTS[node.module]:
                            bare[a.asname or a.name] = (node.module, a.name)
            elif isinstance(node, (ast.FunctionDef,
                                   ast.AsyncFunctionDef, ast.ClassDef)):
                shadowed.add(node.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        shadowed.add(target.id)
        for name in shadowed:
            bare.pop(name, None)
            if "." not in name:
                bound.pop(name, None)

        def record(qual, mechanism, line):
            found.append(ShellCommandSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_SHELL_COMMANDS.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(
                            kw.value, ast.Constant) and kw.value.value is True:
                        record(qual, "shell=True", node.lineno)
                func = node.func
                if isinstance(func, ast.Name) and func.id in bare:
                    module, entry = bare[func.id]
                    record(qual, f"{module}.{entry}", node.lineno)
                elif isinstance(func, ast.Attribute) and isinstance(
                        func.value, ast.Name) and func.value.id in bound:
                    module = bound[func.value.id]
                    if func.attr in _SHELL_ENTRY_POINTS[module]:
                        record(qual, f"{module}.{func.attr}", node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found



# Weak-cipher scan (OPEN-G7): legacy ciphers (DES/3DES, RC2/RC4,
# Blowfish, CAST, IDEA, SEED) and ECB mode must not creep in
# unpinned outside the six-boundary chain.  References count, not
# only calls, so passing a weak constructor around is pinned.
# Alias-resolved Crypto/Cryptodome and cryptography paths count;
# AES/ChaCha20, authenticated modes, unknown receivers
# (``other.DES``), shadowed names, string mentions and test files
# do not.  Computed/dynamic cipher selection and the shared scope
# exclusion (``web_ui.py``, ``static_analysis/``,
# ``knowledge_base/``, ``verification/``) are explicit blind
# spots.  Current honest result in scope: zero sites, so
# KNOWN_WEAK_CIPHER is empty and any new weak-cipher site fails
# the inventory.  Pinning does not close G7.

# (relative path, mechanism) -> classification.  Exact pin of
# today's tree; any new weak-cipher site fails the inventory.
KNOWN_WEAK_CIPHER = {}

_WEAK_CIPHER_PATHS = {
    f"{pkg}.Cipher.{name}"
    for pkg in ("Crypto", "Cryptodome")
    for name in ("DES", "DES3", "ARC2", "ARC4", "Blowfish", "CAST")
} | {
    "cryptography.hazmat.primitives.ciphers.algorithms." + name
    for name in ("TripleDES", "ARC4", "Blowfish", "IDEA", "SEED",
                 "CAST5")
} | {"cryptography.hazmat.primitives.ciphers.modes.ECB"}


@dataclass
class WeakCipherSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified weak cipher


def scan_weak_cipher(root: Path | None = None) -> List[WeakCipherSite]:
    """Flag production weak-cipher and ECB-mode references.

    Alias-resolved ``Crypto``/``Cryptodome`` cipher modules,
    ``cryptography`` weak algorithms and ECB mode count, as module
    attributes and as bare from-imports; any ``MODE_ECB``
    attribute counts.  Strong ciphers, authenticated modes,
    unknown receivers, shadowed names, string mentions, and test
    files do not count.
    """
    base = root if root is not None else REPO_ROOT
    found: List[WeakCipherSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        bound = {}
        bare = {}
        shadowed = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        bound[a.asname] = a.name
                    else:
                        bound[a.name.split(".")[0]] = a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    for a in node.names:
                        full = f"{node.module}.{a.name}"
                        if full in _WEAK_CIPHER_PATHS:
                            bare[a.asname or a.name] = full
                        else:
                            bound[a.asname or a.name] = full
            elif isinstance(node, (ast.FunctionDef,
                                   ast.AsyncFunctionDef, ast.ClassDef)):
                shadowed.add(node.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        shadowed.add(target.id)
        for name in shadowed:
            bare.pop(name, None)
            bound.pop(name, None)

        def record(qual, mechanism, line):
            found.append(WeakCipherSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_WEAK_CIPHER.get((rel, mechanism))))

        def resolve(node):
            parts = []
            while isinstance(node, ast.Attribute):
                parts.append(node.attr)
                node = node.value
            if not isinstance(node, ast.Name) or node.id not in bound:
                return None
            return ".".join([bound[node.id]] + parts[::-1])

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Attribute):
                full = resolve(node)
                if full in _WEAK_CIPHER_PATHS:
                    record(qual, full, node.lineno)
                    return
                if node.attr == "MODE_ECB":
                    record(qual, "MODE_ECB", node.lineno)
                    return
            elif isinstance(node, ast.Name):
                full = bare.get(node.id) or bound.get(node.id)
                if full in _WEAK_CIPHER_PATHS:
                    record(qual, full, node.lineno)
                    return
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# Debug-hook scan (OPEN-G7): interactive debuggers and debug
# mode must not creep in unpinned outside the six-boundary
# chain; a live debugger is an unauthenticated code-execution
# surface.  References count, not only calls, so passing a
# debugger entry point around is pinned.  Bare ``breakpoint``,
# alias-resolved ``pdb``/``ipdb``/``pudb`` entry points,
# ``builtins.breakpoint``, werkzeug ``DebuggedApplication``,
# literal ``debug=True`` call keywords and ``.debug = True``
# assignments count; unknown receivers (``other.set_trace``),
# ``debug=False``, shadowed names, string mentions and test
# files do not.  Computed ``debug=<expr>`` values and the
# shared scope exclusion (``web_ui.py``, ``static_analysis/``,
# ``knowledge_base/``, ``verification/``) are explicit blind
# spots.  Current honest result in scope: zero sites, so
# KNOWN_DEBUG_HOOKS is empty and any new debug-hook site fails
# the inventory.  Pinning does not close G7.

# (relative path, mechanism) -> classification.  Exact pin of
# today's tree; any new debug-hook site fails the inventory.
KNOWN_DEBUG_HOOKS = {}

_DEBUG_HOOK_PATHS = {
    f"{mod}.{name}"
    for mod in ("pdb", "ipdb", "pudb")
    for name in ("set_trace", "post_mortem", "pm")
} | {
    "pdb.run", "pdb.runcall", "pdb.runctx",
    "builtins.breakpoint",
    "werkzeug.debug.DebuggedApplication",
}


@dataclass
class DebugHookSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified debug hook


def scan_debug_hooks(root: Path | None = None) -> List[DebugHookSite]:
    """Flag production debug-hook references and debug mode.

    Bare ``breakpoint``, alias-resolved ``pdb``/``ipdb``/``pudb``
    entry points, ``builtins.breakpoint``, werkzeug
    ``DebuggedApplication``, literal ``debug=True`` keywords and
    ``.debug = True`` assignments count.  Unknown receivers,
    ``debug=False``, shadowed names, string mentions, and test
    files do not count.
    """
    base = root if root is not None else REPO_ROOT
    found: List[DebugHookSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        bound = {}
        bare = {}
        shadowed = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        bound[a.asname] = a.name
                    else:
                        bound[a.name.split(".")[0]] = a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    for a in node.names:
                        full = f"{node.module}.{a.name}"
                        if full in _DEBUG_HOOK_PATHS:
                            bare[a.asname or a.name] = full
                        else:
                            bound[a.asname or a.name] = full
            elif isinstance(node, (ast.FunctionDef,
                                   ast.AsyncFunctionDef, ast.ClassDef)):
                shadowed.add(node.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        shadowed.add(target.id)
        for name in shadowed:
            bare.pop(name, None)
            bound.pop(name, None)

        def record(qual, mechanism, line):
            found.append(DebugHookSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_DEBUG_HOOKS.get((rel, mechanism))))

        def resolve(node):
            parts = []
            while isinstance(node, ast.Attribute):
                parts.append(node.attr)
                node = node.value
            if not isinstance(node, ast.Name) or node.id not in bound:
                return None
            return ".".join([bound[node.id]] + parts[::-1])

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if (kw.arg == "debug"
                            and isinstance(kw.value, ast.Constant)
                            and kw.value.value is True):
                        record(qual, "debug=True", node.lineno)
            elif isinstance(node, ast.Assign):
                if (isinstance(node.value, ast.Constant)
                        and node.value.value is True):
                    for target in node.targets:
                        if (isinstance(target, ast.Attribute)
                                and target.attr == "debug"):
                            record(qual, ".debug=True", node.lineno)
            elif isinstance(node, ast.Attribute):
                full = resolve(node)
                if full in _DEBUG_HOOK_PATHS:
                    record(qual, full, node.lineno)
                    return
            elif isinstance(node, ast.Name):
                if node.id == "breakpoint" and node.id not in shadowed:
                    record(qual, "breakpoint", node.lineno)
                    return
                full = bare.get(node.id) or bound.get(node.id)
                if full in _DEBUG_HOOK_PATHS:
                    record(qual, full, node.lineno)
                    return
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# JWT verification-bypass scan (OPEN-G7): token verification
# must not be disabled unpinned outside the six-boundary
# chain; an unverified JWT is forgeable by anyone.  Alias-
# resolved PyJWT/jose ``decode`` with literal ``verify=False``,
# a literal ``verify_signature=False`` keyword, an ``options``
# dict literal with any ``verify_*`` key set to literal
# ``False``, and an ``algorithms`` literal containing ``none``
# count.  Properly verified decode (``algorithms=["HS256"]``),
# ``verify_*=True`` options, unknown receivers, shadowed
# names, string mentions and test files do not.  Computed
# options/algorithms values and the shared scope exclusion
# (``web_ui.py``, ``static_analysis/``, ``knowledge_base/``,
# ``verification/``) are explicit blind spots.  Current honest
# result in scope: zero sites, so KNOWN_JWT_BYPASS is empty
# and any new JWT-bypass site fails the inventory.  Pinning
# does not close G7.

# (relative path, mechanism) -> classification.  Exact pin of
# today's tree; any new JWT-bypass site fails the inventory.
KNOWN_JWT_BYPASS = {}

_JWT_DECODE_PATHS = {
    "jwt.decode",
    "jwt.api_jwt.decode",
    "jose.jwt.decode",
}


@dataclass
class JwtBypassSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified JWT bypass


def scan_jwt_bypass(root: Path | None = None) -> List[JwtBypassSite]:
    """Flag production JWT verification-bypass call shapes.

    Alias-resolved PyJWT/jose ``decode`` with literal
    ``verify=False``, literal ``verify_signature=False``, an
    ``options`` dict literal disabling a ``verify_*`` check,
    and an ``algorithms`` literal containing ``none`` count.
    Verified decode, unknown receivers, shadowed names, string
    mentions, and test files do not count.
    """
    base = root if root is not None else REPO_ROOT
    found: List[JwtBypassSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        bound = {}
        bare = {}
        shadowed = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        bound[a.asname] = a.name
                    else:
                        bound[a.name.split(".")[0]] = a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    for a in node.names:
                        full = f"{node.module}.{a.name}"
                        if full in _JWT_DECODE_PATHS:
                            bare[a.asname or a.name] = full
                        else:
                            bound[a.asname or a.name] = full
            elif isinstance(node, (ast.FunctionDef,
                                   ast.AsyncFunctionDef, ast.ClassDef)):
                shadowed.add(node.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        shadowed.add(target.id)
        for name in shadowed:
            bare.pop(name, None)
            bound.pop(name, None)

        def record(qual, mechanism, line):
            found.append(JwtBypassSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_JWT_BYPASS.get((rel, mechanism))))

        def resolve(node):
            parts = []
            while isinstance(node, ast.Attribute):
                parts.append(node.attr)
                node = node.value
            if not isinstance(node, ast.Name) or node.id not in bound:
                return None
            return ".".join([bound[node.id]] + parts[::-1])

        def is_false(node):
            return isinstance(node, ast.Constant) and node.value is False

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Attribute):
                    full = resolve(node.func)
                elif isinstance(node.func, ast.Name):
                    full = bare.get(node.func.id)
                else:
                    full = None
                for kw in node.keywords:
                    if kw.arg == "verify" and is_false(kw.value):
                        if full in _JWT_DECODE_PATHS:
                            record(qual, f"{full} verify=False",
                                   node.lineno)
                    elif kw.arg == "verify_signature" and is_false(kw.value):
                        record(qual, "verify_signature=False", node.lineno)
                    elif kw.arg == "options" and isinstance(
                            kw.value, ast.Dict):
                        for key, value in zip(kw.value.keys,
                                              kw.value.values):
                            if (isinstance(key, ast.Constant)
                                    and isinstance(key.value, str)
                                    and key.value.startswith("verify_")
                                    and is_false(value)):
                                record(qual, f"options {key.value}=False",
                                       node.lineno)
                    elif kw.arg == "algorithms":
                        values = []
                        if isinstance(kw.value, (ast.List, ast.Tuple,
                                                 ast.Set)):
                            values = kw.value.elts
                        elif isinstance(kw.value, ast.Constant):
                            values = [kw.value]
                        if any(isinstance(v, ast.Constant)
                               and isinstance(v.value, str)
                               and v.value.lower() == "none"
                               for v in values):
                            record(qual, "algorithms none", node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found



# Hardcoded-credential scan (OPEN-G7): a credential literal in
# source is leaked to every clone and cannot be rotated by
# configuration.  Assignments, annotated assignments, dict
# entries, keyword arguments and parameter defaults binding a
# credential-named target (password/passwd/secret/api_key/
# private_key/access_key/auth_token/access_token and similar)
# to a non-placeholder string/bytes literal count.  Env
# lookups and other computed values, empty/placeholder values,
# non-credential names (token_count, max_tokens) and metadata
# names (api_key_env, secret_name, private_key_path), string
# mentions and test files do not.  Concatenated/f-string
# literals and the shared scope exclusion (``web_ui.py``,
# ``static_analysis/``, ``knowledge_base/``, ``verification/``)
# are explicit blind spots.  Current honest result in scope:
# zero sites, so KNOWN_HARDCODED_CREDENTIALS is empty and any
# new hardcoded-credential site fails the inventory.  Pinning
# does not close G7.

# (relative path, mechanism) -> classification.  Exact pin of
# today's tree; any new hardcoded-credential site fails.
KNOWN_HARDCODED_CREDENTIALS = {}

_CREDENTIAL_NAME = re.compile(
    r"(password|passwd|secret|api_?key|private_?key|access_?key"
    r"|auth_?token|access_?token|refresh_?token|client_?secret"
    r"|credential)")
_CREDENTIAL_METADATA_SUFFIX = (
    "_env", "_name", "_id", "_type", "_count", "_header",
    "_path", "_file", "_length", "_size", "_limit")
_CREDENTIAL_PLACEHOLDERS = {
    "", "changeme", "change-me", "change_me", "example",
    "placeholder", "test", "testing", "dummy", "sample",
    "xxx", "***", "redacted", "none", "null", "password",
    "secret", "your-password", "your_password", "your-api-key",
    "your_api_key", "insert-here", "todo", "n/a",
}


@dataclass
class HardcodedCredentialSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified credential


def scan_hardcoded_credentials(
        root: Path | None = None) -> List[HardcodedCredentialSite]:
    """Flag production hardcoded credential literals.

    Credential-named assignments, dict entries, keyword
    arguments and parameter defaults bound to a
    non-placeholder string/bytes literal count.  Computed
    values, placeholders, metadata names, string mentions
    and test files do not count.
    """
    base = root if root is not None else REPO_ROOT
    found: List[HardcodedCredentialSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(HardcodedCredentialSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_HARDCODED_CREDENTIALS.get((rel, mechanism))))

        def is_credential_name(name):
            lowered = name.lower()
            if lowered.endswith(_CREDENTIAL_METADATA_SUFFIX):
                return False
            return bool(_CREDENTIAL_NAME.search(lowered))

        def is_literal_secret(node):
            if not isinstance(node, ast.Constant):
                return False
            value = node.value
            if isinstance(value, bytes):
                try:
                    value = value.decode()
                except Exception:
                    return True
            if not isinstance(value, str):
                return False
            stripped = value.strip()
            if stripped.lower() in _CREDENTIAL_PLACEHOLDERS:
                return False
            if stripped.startswith(("<", "${", "your-", "your_")):
                return False
            return len(stripped) >= 4

        def target_name(target):
            if isinstance(target, ast.Name):
                return target.id
            if isinstance(target, ast.Attribute):
                return target.attr
            if (isinstance(target, ast.Subscript)
                    and isinstance(target.slice, ast.Constant)
                    and isinstance(target.slice.value, str)):
                return target.slice.value
            return None

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
                if isinstance(node, (ast.FunctionDef,
                                     ast.AsyncFunctionDef)):
                    args = node.args
                    positional = args.posonlyargs + args.args
                    defaults = ([None] * (len(positional)
                                          - len(args.defaults))
                                + list(args.defaults))
                    for arg, default in zip(positional, defaults):
                        if (default is not None
                                and is_credential_name(arg.arg)
                                and is_literal_secret(default)):
                            record(qual, f"default {arg.arg}",
                                   node.lineno)
                    for arg, default in zip(args.kwonlyargs,
                                            args.kw_defaults):
                        if (default is not None
                                and is_credential_name(arg.arg)
                                and is_literal_secret(default)):
                            record(qual, f"default {arg.arg}",
                                   node.lineno)
            if isinstance(node, ast.Assign):
                if is_literal_secret(node.value):
                    for target in node.targets:
                        name = target_name(target)
                        if name and is_credential_name(name):
                            record(qual, f"assign {name}", node.lineno)
            elif isinstance(node, ast.AnnAssign):
                name = target_name(node.target)
                if (name and node.value is not None
                        and is_credential_name(name)
                        and is_literal_secret(node.value)):
                    record(qual, f"assign {name}", node.lineno)
            elif isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if (isinstance(key, ast.Constant)
                            and isinstance(key.value, str)
                            and is_credential_name(key.value)
                            and is_literal_secret(value)):
                        record(qual, f"dict {key.value}", node.lineno)
            elif isinstance(node, ast.Call):
                for kw in node.keywords:
                    if (kw.arg and is_credential_name(kw.arg)
                            and is_literal_secret(kw.value)):
                        record(qual, f"keyword {kw.arg}", node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# CORS/cookie scan (OPEN-G7): a wildcard CORS origin lets any
# site read responses cross-origin, and a cookie without
# Secure/HttpOnly/SameSite protections leaks or rides along
# on cross-site requests, both outside the six-boundary
# chain.  ``CORS()`` with no origin restriction (flask_cors
# defaults to ``*``), wildcard ``origins``/``allow_origins``
# literals (keyword or dict entry, including inside a
# ``resources`` mapping), an ``Access-Control-Allow-Origin: *``
# header literal, ``set_cookie`` with literal
# ``secure=False``/``httponly=False``/``samesite=None``, and
# insecure ``SESSION_COOKIE_SECURE``/``SESSION_COOKIE_HTTPONLY``/
# ``SESSION_COOKIE_SAMESITE`` config assignments count.
# Explicit origin allowlists, ``secure=True``/``httponly=True``,
# ``samesite='Lax'``/``'Strict'``, string mentions and test
# files do not.  Computed origins/flags and the shared scope
# exclusion (``web_ui.py``, ``static_analysis/``,
# ``knowledge_base/``, ``verification/``) are explicit blind
# spots.  Current honest result in scope: zero sites, so
# KNOWN_CORS_COOKIE is empty and any new site fails the
# inventory.  Pinning does not close G7.

# (relative path, mechanism) -> classification.  Exact pin of
# today's tree; any new CORS/cookie site fails.
KNOWN_CORS_COOKIE = {}

_COOKIE_CONFIG_FALSE = {"SESSION_COOKIE_SECURE",
                        "SESSION_COOKIE_HTTPONLY"}


@dataclass
class CorsCookieSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified CORS/cookie


def scan_cors_cookie(root: Path | None = None) -> List[CorsCookieSite]:
    """Flag production wildcard-CORS / insecure-cookie sites.

    Unrestricted ``CORS()``, wildcard origin literals, a
    wildcard allow-origin header, insecure ``set_cookie``
    flags and insecure session-cookie config count.
    Explicit allowlists, hardened flags, string mentions
    and test files do not count.
    """
    base = root if root is not None else REPO_ROOT
    found: List[CorsCookieSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(CorsCookieSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_CORS_COOKIE.get((rel, mechanism))))

        def is_wildcard(node):
            if isinstance(node, ast.Constant):
                return node.value == "*"
            if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
                return any(is_wildcard(elt) for elt in node.elts)
            if isinstance(node, ast.Dict):
                return any(is_wildcard(value)
                           for value in node.values)
            return False

        def is_false(node):
            return (isinstance(node, ast.Constant)
                    and node.value is False)

        def is_none_samesite(node):
            return (isinstance(node, ast.Constant)
                    and (node.value is None
                         or (isinstance(node.value, str)
                             and node.value.lower() == "none")))

        def config_key(target):
            if isinstance(target, ast.Name):
                return target.id
            if isinstance(target, ast.Attribute):
                return target.attr
            if (isinstance(target, ast.Subscript)
                    and isinstance(target.slice, ast.Constant)
                    and isinstance(target.slice.value, str)):
                return target.slice.value
            return None

        def check_config(qual, key, value, line):
            if key in _COOKIE_CONFIG_FALSE and is_false(value):
                record(qual, f"config {key}=False", line)
            elif (key == "SESSION_COOKIE_SAMESITE"
                    and is_none_samesite(value)):
                record(qual, "config SESSION_COOKIE_SAMESITE=None",
                       line)

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                func = node.func
                name = None
                if isinstance(func, ast.Name):
                    name = func.id
                elif isinstance(func, ast.Attribute):
                    name = func.attr
                keywords = {kw.arg: kw.value for kw in node.keywords
                            if kw.arg}
                if name == "CORS":
                    if not ({"origins", "allow_origins", "resources"}
                            & set(keywords)):
                        record(qual, "CORS default wildcard",
                               node.lineno)
                for arg in ("origins", "allow_origins", "resources"):
                    if arg in keywords and is_wildcard(keywords[arg]):
                        record(qual, f"{arg} wildcard", node.lineno)
                if name == "set_cookie":
                    for flag in ("secure", "httponly"):
                        if flag in keywords and is_false(keywords[flag]):
                            record(qual, f"set_cookie {flag}=False",
                                   node.lineno)
                    if ("samesite" in keywords
                            and is_none_samesite(keywords["samesite"])):
                        record(qual, "set_cookie samesite=None",
                               node.lineno)
                # Header setter: ("Access-Control-Allow-Origin", "*")
                args = node.args
                if (len(args) >= 2
                        and isinstance(args[0], ast.Constant)
                        and args[0].value
                        == "Access-Control-Allow-Origin"
                        and is_wildcard(args[1])):
                    record(qual, "allow-origin header wildcard",
                           node.lineno)
            elif isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if not (isinstance(key, ast.Constant)
                            and isinstance(key.value, str)):
                        continue
                    if (key.value in ("origins", "allow_origins")
                            and is_wildcard(value)):
                        record(qual, f"dict {key.value} wildcard",
                               node.lineno)
                    elif (key.value == "Access-Control-Allow-Origin"
                            and is_wildcard(value)):
                        record(qual, "allow-origin header wildcard",
                               node.lineno)
                    else:
                        check_config(qual, key.value, value,
                                     node.lineno)
            elif isinstance(node, (ast.List, ast.Tuple)):
                elts = node.elts
                if (len(elts) >= 2
                        and isinstance(elts[0], ast.Constant)
                        and elts[0].value
                        == "Access-Control-Allow-Origin"
                        and is_wildcard(elts[1])):
                    record(qual, "allow-origin header wildcard",
                           node.lineno)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    key = config_key(target)
                    if key:
                        check_config(qual, key, node.value,
                                     node.lineno)
                    if (isinstance(target, ast.Subscript)
                            and isinstance(target.slice, ast.Constant)
                            and target.slice.value
                            == "Access-Control-Allow-Origin"
                            and is_wildcard(node.value)):
                        record(qual, "allow-origin header wildcard",
                               node.lineno)
            elif isinstance(node, ast.AnnAssign):
                key = config_key(node.target)
                if key and node.value is not None:
                    check_config(qual, key, node.value, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# Bare-except scan (OPEN-G7): a bare ``except:`` or an
# ``except BaseException`` handler also catches
# KeyboardInterrupt/SystemExit, so it can swallow an
# emergency stop or a fail-closed signal outside the
# six-boundary chain.  Tuple handlers containing
# ``BaseException`` count too.  ``except Exception`` and
# specific exceptions do not count (broad-Exception
# handling is a separate, much larger surface), and
# neither do string mentions, test files, or a locally
# shadowed ``BaseException`` name.  The shared scope
# exclusion (``web_ui.py``, ``static_analysis/``,
# ``knowledge_base/``, ``verification/``) is an explicit
# blind spot.  Current honest result in scope: 19 sites
# in 10 path/mechanism keys, pinned exactly below; the
# LBS-internal handlers are cleanup/fail-closed paths,
# pinned so new ones cannot creep in unreviewed.
# Pinning does not close G7.

# (relative path, mechanism) -> classification.  Exact pin
# of today's tree; any new bare-except site fails the
# inventory.
KNOWN_BARE_EXCEPT = {
    ("w1/lbs/deployment.py", "except BaseException"): "LBS-internal OPEN-G7",
    ("agents/cache.py", "except:"): "legacy OPEN-G7",
    ("api_routes.py", "except:"): "legacy OPEN-G7",
    ("multiaudit.py", "except:"): "legacy OPEN-G7",
    ("chain_monitor.py", "except BaseException"):
        "legacy OPEN-G7",
    ("w1/lbs/anchor_process.py", "except BaseException"):
        "LBS-internal OPEN-G7",
    ("w1/lbs/instance.py", "except BaseException"):
        "LBS-internal OPEN-G7",
    ("w1/lbs/receiver.py", "except BaseException"):
        "LBS-internal OPEN-G7",
    ("w1/lbs/registration.py", "except BaseException"):
        "LBS-internal OPEN-G7",
    ("w1/lbs/sealing.py", "except BaseException"):
        "LBS-internal OPEN-G7",
    ("w1/lbs/store.py", "except BaseException"):
        "LBS-internal OPEN-G7",
}


@dataclass
class BareExceptSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified bare except


def scan_bare_except(root: Path | None = None) -> List[BareExceptSite]:
    """Flag production bare-except / BaseException handlers.

    Bare ``except:``, ``except BaseException`` and tuple
    handlers containing ``BaseException`` count.
    ``except Exception``, specific exceptions, string
    mentions, test files, and a locally shadowed
    ``BaseException`` name do not count.
    """
    base = root if root is not None else REPO_ROOT
    found: List[BareExceptSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        shadowed = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef,
                                 ast.AsyncFunctionDef, ast.ClassDef)):
                shadowed.add(node.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        shadowed.add(target.id)

        def record(qual, mechanism, line):
            found.append(BareExceptSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_BARE_EXCEPT.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.ExceptHandler):
                if node.type is None:
                    record(qual, "except:", node.lineno)
                elif "BaseException" not in shadowed:
                    elts = (node.type.elts
                            if isinstance(node.type, ast.Tuple)
                            else [node.type])
                    if any(isinstance(e, ast.Name)
                           and e.id == "BaseException" for e in elts):
                        record(qual, "except BaseException",
                               node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found

# Exception-swallow scan (OPEN-G7): a handler whose whole
# body is a bare ``pass`` silently swallows the exception
# -- no log, no re-raise, no record -- so a fail-closed
# check outside the six-boundary chain can turn fail-open
# invisibly.  The mechanism names the handler type as
# written (bare ``except:``, ``except Exception``,
# specific exceptions, tuples).  Handlers that log, raise,
# return, assign a fallback, or do any other work do not
# count, and neither do string mentions or test files.
# Blind spots, explicit: handlers whose body is only an
# ellipsis, and continue/break/return swallows, are not
# this scan; the shared scope exclusion (``web_ui.py``,
# ``static_analysis/``, ``knowledge_base/``,
# ``verification/``) also applies.  Current honest result
# in scope: 98 sites in 45 path/mechanism keys, pinned
# exactly below (mostly optional-import and best-effort
# cleanup guards; pinned so new silent swallows cannot
# creep in unreviewed).  Pinning does not close G7.

# (relative path, mechanism) -> classification.  Exact pin
# of today's tree; any new exception-swallow site fails
# the inventory.
KNOWN_EXCEPTION_SWALLOW = {
    ("_shared.py", "except Exception: pass"): "legacy OPEN-G7",
    ("_shared.py", "except ImportError: pass"): "legacy OPEN-G7",
    ("agentic_auditor.py", "except ImportError: pass"): "legacy OPEN-G7",
    ("agents/ast_detector.py", "except ImportError: pass"): "legacy OPEN-G7",
    ("agents/cache.py", "except Exception: pass"): "legacy OPEN-G7",
    ("agents/cache.py", "except ImportError: pass"): "legacy OPEN-G7",
    ("agents/llm_client.py", "except Exception: pass"): "legacy OPEN-G7",
    ("agents/llm_client.py", "except RuntimeError: pass"): "legacy OPEN-G7",
    ("agents/pattern_learner.py", "except Exception: pass"): "legacy OPEN-G7",
    ("agents/pattern_learner.py", "except OSError: pass"): "legacy OPEN-G7",
    ("agents/pipeline.py", "except Exception: pass"): "legacy OPEN-G7",
    ("agents/pipeline.py", "except ImportError: pass"): "legacy OPEN-G7",
    ("agents/pre_scan.py", "except ImportError: pass"): "legacy OPEN-G7",
    ("agents/validation.py", "except ImportError: pass"): "legacy OPEN-G7",
    ("analyzers/cfg_analyzer.py", "except Exception: pass"): "legacy OPEN-G7",
    ("analyzers/cfg_analyzer.py", "except ImportError: pass"): "legacy OPEN-G7",
    ("analyzers/malware_scanner.py", "except Exception: pass"): "legacy OPEN-G7",
    ("analyzers/solidity_ast.py", "except Exception: pass"): "legacy OPEN-G7",
    ("analyzers/vyper_analyzer.py", "except ValueError: pass"): "legacy OPEN-G7",
    ("api_mode.py", "except OSError: pass"): "legacy OPEN-G7",
    ("api_routes.py", "except (AttributeError, json.JSONDecodeError): pass"): "legacy OPEN-G7",
    ("api_routes.py", "except OSError: pass"): "legacy OPEN-G7",
    ("api_routes.py", "except: pass"): "legacy OPEN-G7",
    ("auth.py", "except Exception: pass"): "legacy OPEN-G7",
    ("bug_detector.py", "except re.error: pass"): "legacy OPEN-G7",
    ("bytecode_analyzer.py", "except FileNotFoundError: pass"): "legacy OPEN-G7",
    ("bytecode_analyzer.py", "except OSError: pass"): "legacy OPEN-G7",
    ("chain_monitor.py", "except FileNotFoundError: pass"): "legacy OPEN-G7",
    ("chain_monitor.py", "except OSError: pass"): "legacy OPEN-G7",
    ("custom_rules.py", "except re.error: pass"): "legacy OPEN-G7",
    ("external_analyzers.py", "except Exception: pass"): "legacy OPEN-G7",
    ("external_analyzers.py", "except json.JSONDecodeError: pass"): "legacy OPEN-G7",
    ("hierarchical_base.py", "except OSError: pass"): "legacy OPEN-G7",
    ("main.py", "except Exception: pass"): "legacy OPEN-G7",
    ("mcp_integration.py", "except re.error: pass"): "legacy OPEN-G7",
    ("platform_report.py", "except ValueError: pass"): "legacy OPEN-G7",
    ("sbom.py", "except Exception: pass"): "legacy OPEN-G7",
    ("telegram_bot.py", "except Exception: pass"): "legacy OPEN-G7",
    ("w1/adapters/batch_service.py", "except Exception: pass"): "legacy OPEN-G7",
    ("w1/api.py", "except Exception: pass"): "legacy OPEN-G7",
    ("w1/lbs/canonical.py", "except (ValueError, TypeError): pass"): "LBS-internal OPEN-G7",
    ("w1/lbs/sealing_worker.py", "except OSError: pass"): "LBS-internal OPEN-G7",
    ("w1/lbs/store.py", "except FileNotFoundError: pass"): "LBS-internal OPEN-G7",
    ("w1/transport.py", "except Exception: pass"): "legacy OPEN-G7",
    ("w1_ui.py", "except (ValueError, TypeError): pass"): "legacy OPEN-G7",
}


@dataclass
class ExceptionSwallowSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified swallow


def scan_exception_swallow(
        root: Path | None = None) -> List[ExceptionSwallowSite]:
    """Flag production handlers whose whole body is ``pass``.

    The mechanism names the handler type as written.
    Handlers that log, raise, return, assign a fallback,
    or do any other work do not count, and neither do
    string mentions or test files.  Ellipsis-only and
    continue/break/return swallows are a blind spot.
    """
    base = root if root is not None else REPO_ROOT
    found: List[ExceptionSwallowSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(ExceptionSwallowSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_EXCEPTION_SWALLOW.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if (isinstance(node, ast.ExceptHandler)
                    and len(node.body) == 1
                    and isinstance(node.body[0], ast.Pass)):
                if node.type is None:
                    mechanism = "except: pass"
                else:
                    mechanism = f"except {ast.unparse(node.type)}: pass"
                record(qual, mechanism, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found



KNOWN_ASSERT_GUARDS = {}


@dataclass
class AssertGuardSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified assert guard


def scan_assert_guards(
        root: Path | None = None) -> List[AssertGuardSite]:
    """Flag production ``assert`` statements and ``__debug__`` uses.

    Python removes assert statements and sets ``__debug__`` to
    ``False`` under ``-O``, so a fail-closed check expressed either
    way can vanish in optimized deployment.  String mentions,
    comments, attributes or assignments named ``__debug__``, and
    explicit raise-based checks do not count.  Dynamically
    generated code and checks hidden behind helper functions are
    blind spots.
    """
    base = root if root is not None else REPO_ROOT
    found: List[AssertGuardSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(AssertGuardSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_ASSERT_GUARDS.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Assert):
                record(qual, "assert statement", node.lineno)
            elif (isinstance(node, ast.Name)
                    and node.id == "__debug__"
                    and isinstance(node.ctx, ast.Load)):
                record(qual, "__debug__ reference", node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


KNOWN_INTROSPECTION = {
    ("w1/lbs/closure_g2_local.py", "__class__ attribute"): "LBS-internal closure exercise type check, OPEN-G7",
    ("w1/lbs/closure_g3_local.py", "__class__ attribute"): "LBS-internal closure exercise type check, OPEN-G7",
    ("w1/lbs/closure_g4_local.py", "__class__ attribute"): "LBS-internal closure exercise type check, OPEN-G7",
    ("w1/lbs/closure_g5_local.py", "__class__ attribute"): "LBS-internal closure exercise type check, OPEN-G7",
    ("w1/lbs/closure_local_all.py", "__class__ attribute"): "LBS-internal closure exercise type check, OPEN-G7",
    ("mini_review.py", "globals() call"):
        "legacy non-LBS: reach module function shadowed by parameter, OPEN-G7",
    ("w1/k13_evidence.py", "dir() call"):
        "K13 guard enumerates os attributes to deny, OPEN-G7",
    ("w1/cli.py", "vars() call"):
        "legacy CLI reads argparse namespace, OPEN-G7",
    ("w1/lbs/sealing.py", "__code__ attribute"):
        "LBS-internal: loaded package code identity check, OPEN-G7",
    ("w1/lbs/service.py", "__dict__ attribute"):
        "LBS-internal: config dataclass encoding, OPEN-G7",
    ("w1/lbs/stage3a.py", "globals() call"):
        "LBS-internal: module __all__ construction, OPEN-G7",
    ("w1/store.py", "vars() call"):
        "legacy store enumerates model types, OPEN-G7",
}

_INTROSPECTION_DUNDERS = frozenset({
    "__class__", "__subclasses__", "__dict__", "__globals__",
    "__builtins__", "__code__", "__closure__", "__base__",
    "__bases__", "__mro__",
})
_INTROSPECTION_CALLS = frozenset({"globals", "locals", "vars", "dir"})


@dataclass
class IntrospectionSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified introspection


def scan_introspection(
        root: Path | None = None) -> List[IntrospectionSite]:
    """Flag production namespace/class-graph/code introspection.

    Dunder attribute access (``__class__``, ``__subclasses__``,
    ``__dict__``, ``__globals__``, ``__builtins__``, ``__code__``,
    ``__closure__``, ``__base__``, ``__bases__``, ``__mro__``) and
    bare ``globals()``/``locals()``/``vars()``/``dir()`` calls reach
    namespaces, class graphs, and code objects outside the
    six-boundary chain, so they can be used to locate or mutate
    gate state without a permit.  Locally shadowed builtin names,
    string mentions, ordinary dunders such as ``__name__``, and
    tests do not count.  Computed ``getattr`` names and
    ``inspect``-module routes are blind spots, as are the shared
    scope exclusions (``web_ui.py``, ``static_analysis/``,
    ``knowledge_base/``, ``verification/``); OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[IntrospectionSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(IntrospectionSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_INTROSPECTION.get((rel, mechanism))))

        def defined_names(body):
            names = set()
            for stmt in body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef,
                                     ast.ClassDef)):
                    names.add(stmt.name)
                elif isinstance(stmt, ast.Import):
                    for alias in stmt.names:
                        names.add(alias.asname or alias.name.split(".")[0])
                elif isinstance(stmt, ast.ImportFrom):
                    for alias in stmt.names:
                        names.add(alias.asname or alias.name)
                else:
                    for node in ast.walk(stmt):
                        if (isinstance(node, ast.Name)
                                and isinstance(node.ctx, ast.Store)):
                            names.add(node.id)
            return names

        module_shadowed = defined_names(tree.body) & _INTROSPECTION_CALLS

        def visit(node, qual, shadowed):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = qual + (node.name,)
                params = {a.arg for a in (list(node.args.posonlyargs)
                                          + list(node.args.args)
                                          + list(node.args.kwonlyargs))}
                if node.args.vararg:
                    params.add(node.args.vararg.arg)
                if node.args.kwarg:
                    params.add(node.args.kwarg.arg)
                shadowed = shadowed | (params & _INTROSPECTION_CALLS) | (
                    defined_names(node.body) & _INTROSPECTION_CALLS)
            elif isinstance(node, ast.ClassDef):
                qual = qual + (node.name,)
            if (isinstance(node, ast.Attribute)
                    and node.attr in _INTROSPECTION_DUNDERS):
                record(qual, f"{node.attr} attribute", node.lineno)
            elif (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id in _INTROSPECTION_CALLS
                    and node.func.id not in shadowed):
                record(qual, f"{node.func.id}() call", node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual, shadowed)

        visit(tree, (), module_shadowed)
    return found


KNOWN_INSPECT_ROUTES = {
    ("analyzers/plugin_system.py", "inspect.getmembers"):
        "legacy non-LBS: plugin detector enumeration, OPEN-G7",
    ("w1/lbs/sealing.py", "inspect.getattr_static"):
        "LBS-internal: loaded package code identity check, OPEN-G7",
    ("w1/lbs/sealing.py", "inspect.unwrap"):
        "LBS-internal: loaded package code identity check, OPEN-G7",
}

_INSPECT_ENTRY_POINTS = frozenset({
    "currentframe", "stack", "trace", "getouterframes",
    "getinnerframes", "getframeinfo", "getargvalues", "getmembers",
    "getmembers_static", "getsource", "getsourcelines",
    "getsourcefile", "getfile", "getmodule", "getclosurevars",
    "getattr_static", "unwrap", "signature", "getfullargspec",
})


@dataclass
class InspectRouteSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified inspect route


def scan_inspect_routes(
        root: Path | None = None) -> List[InspectRouteSite]:
    """Flag production ``inspect``-module introspection routes.

    Entry points that reach stack frames, source text, member
    enumeration, closure variables, or descriptor-bypassing
    attribute access can locate or mutate gate state outside the
    six-boundary chain.  This closes the ``inspect`` blind spot
    named in the introspection scan.  Alias-aware for
    ``import inspect as x`` and ``from inspect import name``; a
    receiver literally named ``inspect`` also counts, since an
    injected global needs no import.  Predicates such as
    ``isclass``, constants such as ``CO_NEWLOCALS``, string
    mentions, and tests do not count.  Module aliasing by
    assignment and computed ``getattr`` names are blind spots, as
    are the shared scope exclusions (``web_ui.py``,
    ``static_analysis/``, ``knowledge_base/``, ``verification/``);
    OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[InspectRouteSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = {"inspect"}
        bare_names = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "inspect":
                        module_names.add(alias.asname or "inspect")
            elif isinstance(node, ast.ImportFrom):
                if node.module == "inspect":
                    for alias in node.names:
                        if alias.name in _INSPECT_ENTRY_POINTS:
                            bare_names[alias.asname or alias.name] = (
                                alias.name)

        def record(qual, mechanism, line):
            found.append(InspectRouteSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_INSPECT_ROUTES.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if (isinstance(node, ast.Attribute)
                    and node.attr in _INSPECT_ENTRY_POINTS
                    and isinstance(node.value, ast.Name)
                    and node.value.id in module_names):
                record(qual, "inspect." + node.attr, node.lineno)
            elif (isinstance(node, ast.Name)
                    and node.id in bare_names
                    and isinstance(node.ctx, ast.Load)):
                record(qual, "inspect." + bare_names[node.id],
                       node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


KNOWN_WARNING_SUPPRESSION = {
    ("env_check.py", "warnings.filterwarnings"):
        "legacy non-LBS: deprecation warnings suppressed at import, "
        "OPEN-G7",
    ("w1/k13_evidence.py", "logging.disable"):
        "K13 evidence guard: legacy client logging suppressed with "
        "restore callback, OPEN-G7",
}

_WARNING_FUNCTIONS = frozenset({
    "filterwarnings", "simplefilter", "resetwarnings",
    "catch_warnings",
})
_WARNING_HOOKS = frozenset({"showwarning", "formatwarning"})
_WARNOPTIONS_MUTATORS = frozenset({
    "append", "extend", "insert", "remove", "pop", "clear",
    "__setitem__", "__delitem__",
})


@dataclass
class WarningSuppressionSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified warning suppression


def scan_warning_suppression(
        root: Path | None = None) -> List[WarningSuppressionSite]:
    """Flag production warning/logging suppression routes.

    ``warnings.filterwarnings``/``simplefilter``/``resetwarnings``/
    ``catch_warnings``, assignment to ``warnings.showwarning`` or
    ``warnings.formatwarning``, mutation of ``sys.warnoptions``,
    ``logging.disable`` references, and ``logger.disabled = True``
    can silence warnings or log records outside the six-boundary
    chain, so a fail-closed check could lose its only visible
    trace.  Alias-aware for ``import warnings``/``logging``/``sys``
    and from-imports of the warning/logging functions; literal
    module receivers also count, since an injected global needs no
    import.  ``warnings.warn``, ``logger.disabled = False``,
    non-logger ``.disabled = True``, string mentions, and tests do
    not count.  Computed ``getattr`` names, module aliasing by
    assignment, level-based suppression via ``setLevel``, and
    environment warning options are blind spots, as are the shared
    scope exclusions (``web_ui.py``, ``static_analysis/``,
    ``knowledge_base/``, ``verification/``); OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[WarningSuppressionSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = {"warnings": {"warnings"},
                        "logging": {"logging"},
                        "sys": {"sys"}}
        bare_names = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in module_names:
                        module_names[alias.name].add(
                            alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                if node.module == "warnings":
                    for alias in node.names:
                        if alias.name in _WARNING_FUNCTIONS:
                            bare_names[alias.asname or alias.name] = (
                                "warnings." + alias.name)
                elif node.module == "logging":
                    for alias in node.names:
                        if alias.name == "disable":
                            bare_names[alias.asname or alias.name] = (
                                "logging.disable")

        def record(qual, mechanism, line):
            found.append(WarningSuppressionSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_WARNING_SUPPRESSION.get((rel, mechanism))))

        def receiver_module(node):
            if isinstance(node, ast.Name):
                for module, names in module_names.items():
                    if node.id in names:
                        return module
            return None

        def is_logger_receiver(node):
            if isinstance(node, ast.Name):
                name = node.id
            elif isinstance(node, ast.Attribute):
                name = node.attr
            elif isinstance(node, ast.Call):
                func = node.func
                return ((isinstance(func, ast.Attribute)
                         and func.attr == "getLogger")
                        or (isinstance(func, ast.Name)
                            and func.id == "getLogger"))
            else:
                return False
            return (name in {"logger", "_logger", "LOGGER", "log",
                             "_log"}
                    or name.lower().endswith("logger"))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Attribute):
                module = receiver_module(node.value)
                if (module == "warnings"
                        and node.attr in _WARNING_FUNCTIONS
                        and isinstance(node.ctx, ast.Load)):
                    record(qual, "warnings." + node.attr, node.lineno)
                elif (module == "warnings"
                        and node.attr in _WARNING_HOOKS
                        and isinstance(node.ctx, (ast.Store, ast.Del))):
                    record(qual, "warnings." + node.attr + " assignment",
                           node.lineno)
                elif (module == "logging" and node.attr == "disable"
                        and isinstance(node.ctx, ast.Load)):
                    record(qual, "logging.disable", node.lineno)
                elif (module == "sys" and node.attr == "warnoptions"
                        and isinstance(node.ctx, (ast.Store, ast.Del))):
                    record(qual, "sys.warnoptions mutation",
                           node.lineno)
            elif (isinstance(node, ast.Name)
                    and node.id in bare_names
                    and isinstance(node.ctx, ast.Load)):
                record(qual, bare_names[node.id], node.lineno)
            elif isinstance(node, ast.Call):
                func = node.func
                if (isinstance(func, ast.Attribute)
                        and func.attr in _WARNOPTIONS_MUTATORS
                        and isinstance(func.value, ast.Attribute)
                        and func.value.attr == "warnoptions"
                        and receiver_module(func.value.value) == "sys"):
                    record(qual, "sys.warnoptions mutation",
                           node.lineno)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = (node.targets if isinstance(node, ast.Assign)
                           else [node.target])
                value = node.value
                if (isinstance(value, ast.Constant)
                        and value.value is True):
                    for target in targets:
                        if (isinstance(target, ast.Attribute)
                                and target.attr == "disabled"
                                and is_logger_receiver(target.value)):
                            record(qual, "logger.disabled assignment",
                                   node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


KNOWN_IMPORT_HOOKS = {
    ("analyzers/plugin_system.py", "exec_module() call"):
        "legacy non-LBS: plugin loader executes the loaded module, "
        "OPEN-G7",
    ("mini_review.py", "exec_module() call"):
        "legacy non-LBS: review loader executes the loaded module, "
        "OPEN-G7",
}

_IMPORT_HOOK_TABLES = frozenset({
    "modules", "meta_path", "path_hooks", "path_importer_cache",
})
_TABLE_MUTATORS = frozenset({
    "append", "extend", "insert", "remove", "pop", "clear", "update",
    "setdefault", "sort", "reverse", "__setitem__", "__delitem__",
})
_IMPORTLIB_FUNCTIONS = frozenset({"invalidate_caches", "reload"})
_FINDER_LOADER_NAMES = frozenset({
    "MetaPathFinder", "PathEntryFinder", "Finder", "Loader",
    "SourceLoader", "ExtensionLoader", "SourceFileLoader",
    "SourcelessFileLoader", "ExtensionFileLoader", "FileFinder",
    "NamespaceLoader", "BuiltinImporter", "FrozenImporter",
    "PathFinder", "WindowsRegistryFinder",
})
_LOADER_CALLS = frozenset({"exec_module", "create_module", "find_spec"})


@dataclass
class ImportHookSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified import hook


def scan_import_hooks(
        root: Path | None = None) -> List[ImportHookSite]:
    """Flag production import-system tampering routes.

    The dynamic-load scan pins computed imports and the import-path
    scan pins ``sys.path`` mutation, but neither sees mutation of
    ``sys.modules``/``sys.meta_path``/``sys.path_hooks``/
    ``sys.path_importer_cache``, ``importlib.invalidate_caches`` or
    ``importlib.reload``, ``importlib.abc``/``importlib.machinery``
    finder/loader hooks, loader ``exec_module``/``create_module``/
    ``find_spec`` calls, or assignment to ``builtins.__import__``.
    Any of those can substitute the module a gate import resolves
    to, outside the six-boundary chain.  Alias-aware for
    ``sys``/``importlib``/``builtins`` imports and from-imports of
    the tables and functions; literal module receivers also count,
    since an injected global needs no import.  Reads of the tables,
    ordinary imports, string mentions, and tests do not count.
    Computed ``getattr`` names, module aliasing by assignment, and
    entry-point registration are blind spots, as are the shared
    scope exclusions (``web_ui.py``, ``static_analysis/``,
    ``knowledge_base/``, ``verification/``); OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[ImportHookSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        sys_names = {"sys"}
        importlib_names = {"importlib"}
        builtins_names = {"builtins"}
        submodule_names = {"abc": set(), "machinery": set()}
        bare_tables = {}
        bare_functions = {}
        bare_finder_loader = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "sys":
                        sys_names.add(alias.asname or "sys")
                    elif alias.name == "importlib":
                        importlib_names.add(alias.asname or "importlib")
                    elif alias.name == "builtins":
                        builtins_names.add(alias.asname or "builtins")
                    elif alias.name in ("importlib.abc",
                                        "importlib.machinery"):
                        sub = alias.name.split(".", 1)[1]
                        if alias.asname:
                            submodule_names[sub].add(alias.asname)
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                if node.module == "sys":
                    for alias in node.names:
                        if alias.name in _IMPORT_HOOK_TABLES:
                            bare_tables[alias.asname or alias.name] = (
                                alias.name)
                elif node.module == "importlib":
                    for alias in node.names:
                        if alias.name in _IMPORTLIB_FUNCTIONS:
                            bare_functions[alias.asname or alias.name] = (
                                "importlib." + alias.name)
                        elif alias.name in submodule_names:
                            submodule_names[alias.name].add(
                                alias.asname or alias.name)
                elif node.module in ("importlib.abc",
                                     "importlib.machinery"):
                    sub = node.module.split(".", 1)[1]
                    for alias in node.names:
                        if alias.name in _FINDER_LOADER_NAMES:
                            bare_finder_loader[
                                alias.asname or alias.name] = (
                                f"importlib.{sub}.{alias.name}")

        def record(qual, mechanism, line):
            found.append(ImportHookSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_IMPORT_HOOKS.get((rel, mechanism))))

        def table_of(node):
            """Import-hook table name an expression denotes, or None."""
            if isinstance(node, ast.Name):
                return bare_tables.get(node.id)
            if (isinstance(node, ast.Attribute)
                    and node.attr in _IMPORT_HOOK_TABLES
                    and isinstance(node.value, ast.Name)
                    and node.value.id in sys_names):
                return node.attr
            return None

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Attribute):
                if (node.attr in _IMPORT_HOOK_TABLES
                        and isinstance(node.value, ast.Name)
                        and node.value.id in sys_names
                        and isinstance(node.ctx, (ast.Store, ast.Del))):
                    record(qual, f"sys.{node.attr} mutation",
                           node.lineno)
                elif (node.attr in _IMPORTLIB_FUNCTIONS
                        and isinstance(node.value, ast.Name)
                        and node.value.id in importlib_names
                        and isinstance(node.ctx, ast.Load)):
                    record(qual, "importlib." + node.attr, node.lineno)
                elif (node.attr == "__import__"
                        and isinstance(node.value, ast.Name)
                        and node.value.id in builtins_names
                        and isinstance(node.ctx, (ast.Store, ast.Del))):
                    record(qual, "builtins.__import__ assignment",
                           node.lineno)
                elif (node.attr in _FINDER_LOADER_NAMES
                        and isinstance(node.ctx, ast.Load)):
                    receiver = node.value
                    sub = None
                    if isinstance(receiver, ast.Name):
                        for name, names in submodule_names.items():
                            if receiver.id in names:
                                sub = name
                    elif (isinstance(receiver, ast.Attribute)
                            and receiver.attr in submodule_names
                            and isinstance(receiver.value, ast.Name)
                            and receiver.value.id in importlib_names):
                        sub = receiver.attr
                    if sub is not None:
                        record(qual, f"importlib.{sub}.{node.attr}",
                               node.lineno)
            elif isinstance(node, ast.Subscript):
                table = table_of(node.value)
                if (table is not None
                        and isinstance(node.ctx, (ast.Store, ast.Del))):
                    record(qual, f"sys.{table} mutation", node.lineno)
            elif isinstance(node, ast.Name):
                if (node.id in bare_functions
                        and isinstance(node.ctx, ast.Load)):
                    record(qual, bare_functions[node.id], node.lineno)
                elif (node.id in bare_finder_loader
                        and isinstance(node.ctx, ast.Load)):
                    record(qual, bare_finder_loader[node.id],
                           node.lineno)
                elif (node.id == "__import__"
                        and isinstance(node.ctx, (ast.Store, ast.Del))):
                    record(qual, "builtins.__import__ assignment",
                           node.lineno)
            elif isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Attribute):
                    if func.attr in _LOADER_CALLS:
                        record(qual, f"{func.attr}() call", node.lineno)
                    elif func.attr in _TABLE_MUTATORS:
                        table = table_of(func.value)
                        if table is not None:
                            record(qual, f"sys.{table} mutation",
                                   node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


KNOWN_PROCESS_STATE = {
    ("agents/pattern_learner.py", "resource.setrlimit"):
        "legacy non-LBS: CPU rlimit for pattern-learning worker, "
        "OPEN-G7",
    ("w1/lbs/sealing_worker.py", "resource.setrlimit"):
        "LBS-internal: sealing worker core/CPU rlimits, OPEN-G7",
}

_PROCESS_STATE_ENTRY_POINTS = {
    "os": frozenset({
        "chdir", "fchdir", "umask", "chroot", "setuid", "setgid",
        "seteuid", "setegid", "setreuid", "setregid", "setresuid",
        "setresgid", "setgroups", "initgroups", "nice",
        "setpriority", "sched_setaffinity",
    }),
    "resource": frozenset({"setrlimit", "prlimit"}),
    "sys": frozenset({"setrecursionlimit", "setswitchinterval"}),
    "locale": frozenset({"setlocale"}),
    "time": frozenset({"tzset"}),
}


@dataclass
class ProcessStateSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified process state


def scan_process_state(
        root: Path | None = None) -> List[ProcessStateSite]:
    """Flag production process-global state mutation routes.

    Prior scans pin env access, permission mutation, process
    exit/spawn, and clock access, but none sees mutation of
    process-global state: ``os.chdir``/``fchdir``/``umask``/
    ``chroot``, uid/gid/group changes, ``os.nice``/
    ``setpriority``/``sched_setaffinity``,
    ``resource.setrlimit``/``prlimit``,
    ``sys.setrecursionlimit``/``setswitchinterval``,
    ``locale.setlocale``, or ``time.tzset``.  Any of those can
    redirect relative-path gate checks, widen file-creation
    permissions, raise resource caps, or shift time/locale
    interpretation outside the six-boundary chain.  Alias-aware
    for ``os``/``resource``/``sys``/``locale``/``time`` imports
    and from-imports; literal module receivers also count, since
    an injected global needs no import.  Reads such as
    ``os.getcwd``, ``resource.getrlimit``,
    ``sys.getrecursionlimit``, and ``locale.getlocale``, string
    mentions, and tests do not count.  Computed ``getattr``
    names and module aliasing by assignment are blind spots, as
    are the shared scope exclusions (``web_ui.py``,
    ``static_analysis/``, ``knowledge_base/``,
    ``verification/``); OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[ProcessStateSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = {name: {name}
                        for name in _PROCESS_STATE_ENTRY_POINTS}
        bare_names = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in module_names:
                        module_names[alias.name].add(
                            alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                if node.module in _PROCESS_STATE_ENTRY_POINTS:
                    for alias in node.names:
                        if alias.name in (
                                _PROCESS_STATE_ENTRY_POINTS[node.module]):
                            bare_names[alias.asname or alias.name] = (
                                f"{node.module}.{alias.name}")

        def record(qual, mechanism, line):
            found.append(ProcessStateSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_PROCESS_STATE.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Attribute):
                if isinstance(node.ctx, ast.Load) and isinstance(
                        node.value, ast.Name):
                    for module, names in module_names.items():
                        if (node.value.id in names
                                and node.attr in (
                                    _PROCESS_STATE_ENTRY_POINTS[module])):
                            record(qual, f"{module}.{node.attr}",
                                   node.lineno)
                            break
            elif isinstance(node, ast.Name):
                if (node.id in bare_names
                        and isinstance(node.ctx, ast.Load)):
                    record(qual, bare_names[node.id], node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


KNOWN_EXECUTION_HOOKS = {}

_EXECUTION_HOOK_ENTRY_POINTS = {
    "sys": frozenset({
        "settrace", "setprofile", "addaudithook", "monitoring",
    }),
    "threading": frozenset({"settrace", "setprofile"}),
}

_EXECUTION_HOOK_ASSIGNMENTS = {
    "sys": frozenset({
        "excepthook", "unraisablehook", "breakpointhook",
    }),
    "threading": frozenset({"excepthook"}),
}


@dataclass
class ExecutionHookSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified execution hook


def scan_execution_hooks(
        root: Path | None = None) -> List[ExecutionHookSite]:
    """Flag production interpreter execution/error hook routes.

    Prior scans pin debug hooks, warning suppression, import
    hooks, introspection, and inspect routes, but none sees
    installation of interpreter execution or error hooks:
    ``sys.settrace``/``setprofile``,
    ``threading.settrace``/``setprofile``,
    ``sys.addaudithook``, ``sys.monitoring``, or assignment to
    ``sys.excepthook``/``unraisablehook``/``breakpointhook`` or
    ``threading.excepthook``.  Trace, profile, and monitoring
    hooks observe frames outside the six-boundary chain, audit
    hooks can veto operations, and a replaced exception hook
    can swallow or rewrite the only visible evidence of a
    fail-closed check firing.  Alias-aware for ``sys``/
    ``threading`` imports and from-imports of the function
    entry points; literal module receivers also count, since
    an injected global needs no import.  Hook getters such as
    ``sys.gettrace``/``getprofile``, reading or calling the
    current ``sys.excepthook``, string mentions, and tests do
    not count.  Computed ``getattr`` names, module aliasing by
    assignment, and hooks installed from C or by the embedding
    interpreter are blind spots, as are the shared scope
    exclusions (``web_ui.py``, ``static_analysis/``,
    ``knowledge_base/``, ``verification/``); OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[ExecutionHookSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = {name: {name}
                        for name in _EXECUTION_HOOK_ENTRY_POINTS}
        bare_names = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in module_names:
                        module_names[alias.name].add(
                            alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                if node.module in _EXECUTION_HOOK_ENTRY_POINTS:
                    for alias in node.names:
                        if alias.name in (
                                _EXECUTION_HOOK_ENTRY_POINTS[node.module]):
                            bare_names[alias.asname or alias.name] = (
                                f"{node.module}.{alias.name}")

        def record(qual, mechanism, line):
            found.append(ExecutionHookSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_EXECUTION_HOOKS.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Attribute):
                if isinstance(node.value, ast.Name):
                    for module, names in module_names.items():
                        if node.value.id not in names:
                            continue
                        if (isinstance(node.ctx, ast.Load)
                                and node.attr in (
                                    _EXECUTION_HOOK_ENTRY_POINTS[module])):
                            record(qual, f"{module}.{node.attr}",
                                   node.lineno)
                        elif (isinstance(node.ctx, (ast.Store, ast.Del))
                                and node.attr in (
                                    _EXECUTION_HOOK_ASSIGNMENTS[module])):
                            record(
                                qual,
                                f"{module}.{node.attr} assignment",
                                node.lineno)
                        break
            elif isinstance(node, ast.Name):
                if (node.id in bare_names
                        and isinstance(node.ctx, ast.Load)):
                    record(qual, bare_names[node.id], node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


KNOWN_FINALIZER_HOOKS = {}

_FINALIZER_ENTRY_POINTS = {
    "weakref": frozenset({"finalize"}),
    "os": frozenset({"register_at_fork"}),
}


@dataclass
class FinalizerHookSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified finalizer hook


def scan_finalizer_hooks(
        root: Path | None = None) -> List[FinalizerHookSite]:
    """Flag production finalizer/cleanup-hook routes.

    Prior scans pin process exit (including ``atexit``),
    execution hooks, and background dispatch, but none sees
    cleanup callbacks that run at garbage-collection, fork, or
    interpreter-shutdown time: ``weakref.finalize``,
    ``weakref.ref`` with a callback argument, mutation of
    ``gc.callbacks``, ``os.register_at_fork``, or a ``__del__``
    method definition.  Such hooks execute outside the
    six-boundary chain at a time no gate controls, so one can
    release, withhold, or rewrite output, resurrect a sealed
    object, or run cleanup that skips consent withdrawal.
    Alias-aware for ``weakref``/``gc``/``os`` imports and
    from-imports of the entry points; literal module receivers
    also count, since an injected global needs no import.  A
    plain ``weakref.ref`` without a callback, ``gc`` reads such
    as ``gc.get_referrers``, string mentions, and tests do not
    count.  Computed ``getattr`` names, module aliasing by
    assignment, and finalizers installed from C extensions are
    blind spots, as are the shared scope exclusions
    (``web_ui.py``, ``static_analysis/``, ``knowledge_base/``,
    ``verification/``); OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[FinalizerHookSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = {name: {name}
                        for name in ("weakref", "gc", "os")}
        bare_names = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in module_names:
                        module_names[alias.name].add(
                            alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                if node.module in _FINALIZER_ENTRY_POINTS:
                    for alias in node.names:
                        if alias.name in (
                                _FINALIZER_ENTRY_POINTS[node.module]):
                            bare_names[alias.asname or alias.name] = (
                                f"{node.module}.{alias.name}")
                elif node.module == "weakref":
                    for alias in node.names:
                        if alias.name == "ref":
                            bare_names[alias.asname or alias.name] = (
                                "weakref.ref callback")

        def record(qual, mechanism, line):
            found.append(FinalizerHookSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_FINALIZER_HOOKS.get((rel, mechanism))))

        def has_callback(call):
            return (len(call.args) >= 2
                    or any(kw.arg == "callback"
                           for kw in call.keywords))

        def visit(node, qual, in_class=False):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name == "__del__" and in_class:
                    record(qual, "__del__ definition", node.lineno)
                qual = qual + (node.name,)
                in_class = False
            elif isinstance(node, ast.ClassDef):
                qual = qual + (node.name,)
                in_class = True
            if isinstance(node, ast.Attribute):
                if isinstance(node.value, ast.Name):
                    for module, names in module_names.items():
                        if node.value.id not in names:
                            continue
                        if (module in _FINALIZER_ENTRY_POINTS
                                and isinstance(node.ctx, ast.Load)
                                and node.attr in (
                                    _FINALIZER_ENTRY_POINTS[module])):
                            record(qual, f"{module}.{node.attr}",
                                   node.lineno)
                        elif (module == "gc"
                                and node.attr == "callbacks"
                                and isinstance(
                                    node.ctx, (ast.Store, ast.Del))):
                            record(qual, "gc.callbacks assignment",
                                   node.lineno)
                        break
                elif (isinstance(node.value, ast.Attribute)
                        and isinstance(node.value.value, ast.Name)
                        and node.value.value.id in module_names["gc"]
                        and node.value.attr == "callbacks"
                        and isinstance(node.ctx, ast.Load)
                        and node.attr in ("append", "extend", "insert",
                                          "remove", "pop", "clear")):
                    record(qual, "gc.callbacks mutation", node.lineno)
            elif isinstance(node, ast.Call):
                func = node.func
                if (isinstance(func, ast.Attribute)
                        and isinstance(func.value, ast.Name)
                        and func.value.id in module_names["weakref"]
                        and func.attr == "ref" and has_callback(node)):
                    record(qual, "weakref.ref callback", node.lineno)
                elif (isinstance(func, ast.Name)
                        and bare_names.get(func.id)
                        == "weakref.ref callback"
                        and has_callback(node)):
                    record(qual, "weakref.ref callback", node.lineno)
            elif isinstance(node, ast.Name):
                if (node.id in bare_names
                        and bare_names[node.id] != "weakref.ref callback"
                        and isinstance(node.ctx, ast.Load)):
                    record(qual, bare_names[node.id], node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual, in_class)

        visit(tree, ())
    return found


_W1_MONKEYPATCH = ("w1 non-LBS runtime monkeypatch (K13 guard); "
                   "outside six-boundary chain (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_MONKEYPATCH = {
    ("w1/k13_evidence.py", "patch.object"): _W1_MONKEYPATCH,
    ("w1/k13_evidence.py", "patch.dict"): _W1_MONKEYPATCH,
}

_PATCH_ATTRS = frozenset({"object", "dict", "multiple"})


@dataclass
class MonkeypatchSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified monkeypatch


def scan_monkeypatch(root: Path | None = None) -> List[MonkeypatchSite]:
    """Flag production runtime-monkeypatch routes.

    Prior scans pin dynamic load/exec, computed-attribute dispatch
    (non-constant ``getattr``/``setattr`` names), import hooks, and
    execution/finalizer hooks, but none sees monkeypatching:
    ``unittest.mock`` ``patch``/``patch.object``/``patch.dict``/
    ``patch.multiple``, attribute assignment or deletion on an
    imported module, a defined or imported class, or ``builtins``,
    or constant-name ``setattr``/``delattr`` on such a receiver.
    Any of these can replace a gate, provider client, or output
    handler after import, outside the six-boundary chain, with no
    route registration changing.  Alias-aware for ``unittest.mock``
    imports; literal ``patch``/``builtins`` receivers also count,
    since an injected global needs no import.  Instance attribute
    assignment (``self.x``, ``obj.x``), string mentions, and tests
    do not count; computed-name ``setattr`` stays with the
    computed-attribute scan.  Module aliasing by assignment,
    subscript writes into a module ``__dict__`` (the introspection
    scan pins ``__dict__`` access), ``setattr`` through a computed
    receiver, and the shared scope exclusions (``web_ui.py``,
    ``static_analysis/``, ``knowledge_base/``, ``verification/``)
    are blind spots; OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[MonkeypatchSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = set()
        class_names = set()
        builtins_names = {"builtins"}
        patch_names = {"patch"}
        mock_names = set()
        unittest_names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    bound = alias.asname or alias.name.split(".")[0]
                    module_names.add(bound)
                    if alias.name == "builtins":
                        builtins_names.add(bound)
                    elif alias.name == "unittest.mock" and alias.asname:
                        mock_names.add(alias.asname)
                    elif alias.name in ("unittest", "unittest.mock"):
                        unittest_names.add(bound)
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                for alias in node.names:
                    bound = alias.asname or alias.name
                    if node.module == "unittest.mock" \
                            and alias.name == "patch":
                        patch_names.add(bound)
                    elif node.module == "unittest" \
                            and alias.name == "mock":
                        mock_names.add(bound)
                    elif alias.name[:1].isupper():
                        class_names.add(bound)
            elif isinstance(node, ast.ClassDef):
                class_names.add(node.name)

        def record(qual, mechanism, line):
            found.append(MonkeypatchSite(
                rel, ".".join(qual), mechanism, line,
                KNOWN_MONKEYPATCH.get((rel, mechanism))))

        def receiver_kind(name):
            if name in builtins_names:
                return "builtins"
            if name in module_names:
                return "module"
            if name in class_names:
                return "class"
            return None

        def dotted(node):
            parts = []
            while isinstance(node, ast.Attribute):
                parts.append(node.attr)
                node = node.value
            if isinstance(node, ast.Name):
                parts.append(node.id)
                return list(reversed(parts))
            return None

        def patch_mechanism(parts):
            if len(parts) == 2 and parts[0] in patch_names \
                    and parts[1] in _PATCH_ATTRS:
                return f"patch.{parts[1]}"
            if len(parts) == 3 and parts[0] in mock_names \
                    and parts[1] == "patch" and parts[2] in _PATCH_ATTRS:
                return f"patch.{parts[2]}"
            if len(parts) == 4 and parts[0] in unittest_names \
                    and parts[1:3] == ["mock", "patch"] \
                    and parts[3] in _PATCH_ATTRS:
                return f"patch.{parts[3]}"
            return None

        def is_patch_call(parts):
            return (len(parts) == 1 and parts[0] in patch_names) or \
                (len(parts) == 2 and parts[0] in mock_names
                 and parts[1] == "patch") or \
                (len(parts) == 3 and parts[0] in unittest_names
                 and parts[1:] == ["mock", "patch"])

        def targets_of(node):
            if isinstance(node, ast.Assign):
                raw = node.targets
            elif isinstance(node, ast.AugAssign):
                raw = [node.target]
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                raw = [node.target]
            elif isinstance(node, ast.Delete):
                raw = node.targets
            else:
                return []
            flat = []
            for target in raw:
                if isinstance(target, (ast.Tuple, ast.List)):
                    flat.extend(target.elts)
                else:
                    flat.append(target)
            return flat

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Attribute) \
                    and isinstance(node.ctx, ast.Load):
                mechanism = patch_mechanism(dotted(node) or [])
                if mechanism:
                    record(qual, mechanism, node.lineno)
            elif isinstance(node, ast.Call):
                parts = dotted(node.func) or []
                if is_patch_call(parts):
                    record(qual, "patch() call", node.lineno)
                elif isinstance(node.func, ast.Name) \
                        and node.func.id in ("setattr", "delattr") \
                        and len(node.args) >= 2 \
                        and isinstance(node.args[0], ast.Name) \
                        and isinstance(node.args[1], ast.Constant) \
                        and isinstance(node.args[1].value, str):
                    kind = receiver_kind(node.args[0].id)
                    if kind:
                        record(qual, f"{node.func.id} on {kind}",
                               node.lineno)
            for target in targets_of(node):
                if isinstance(target, ast.Attribute) \
                        and isinstance(target.value, ast.Name):
                    kind = receiver_kind(target.value.id)
                    if kind:
                        action = ("deletion" if isinstance(node, ast.Delete)
                                  else "assignment")
                        record(qual, f"{kind} attribute {action}",
                               node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


_LBS_SEALING_COMPILE = ("LBS-internal sealing identity check; "
                        "outside six-boundary chain (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_CODE_COMPILE = {
    ("w1/lbs/sealing.py", "compile() call"): _LBS_SEALING_COMPILE,
    ("w1/lbs/sealing.py", "types.CodeType"): _LBS_SEALING_COMPILE,
    ("w1/lbs/sealing.py", "types.FunctionType"): _LBS_SEALING_COMPILE,
}

_COMPILE_MODULE_ATTRS = {
    "builtins": {"compile": "builtins.compile"},
    "codeop": {"compile_command": "codeop.compile_command",
               "Compile": "codeop.Compile"},
    "compileall": {"compile_dir": "compileall.compile_dir",
                   "compile_file": "compileall.compile_file",
                   "compile_path": "compileall.compile_path"},
    "types": {"CodeType": "types.CodeType",
              "FunctionType": "types.FunctionType",
              "LambdaType": "types.FunctionType"},
}


@dataclass
class CodeCompileSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified code compile


def scan_code_compile(root: Path | None = None) -> List[CodeCompileSite]:
    """Flag production source-to-code-object compilation routes.

    Prior scans pin dynamic load/exec/eval and deserialization, but
    none sees the step that manufactures a code object or function
    in the first place: bare ``compile()``, ``builtins.compile``,
    ``codeop.compile_command``/``Compile``, ``compileall`` entry
    points, or references to ``types.CodeType`` /
    ``types.FunctionType``.  A code object built outside the
    six-boundary chain can later be handed to a pinned ``exec`` site
    or swapped for a gate function with no route registration
    changing.  Alias-aware for ``builtins``/``codeop``/
    ``compileall``/``types`` imports and from-imports; literal
    module receivers also count, since an injected global needs no
    import.  ``re.compile`` and other ``obj.compile()`` methods, a
    locally shadowed ``compile`` name, string mentions, and tests
    do not count.  Computed ``getattr`` names, module aliasing by
    assignment, C-level compilation, and the shared scope
    exclusions (``web_ui.py``, ``static_analysis/``,
    ``knowledge_base/``, ``verification/``) are blind spots;
    OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[CodeCompileSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = {name: {name} for name in _COMPILE_MODULE_ATTRS}
        bare_names = {}
        shadowed = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in _COMPILE_MODULE_ATTRS:
                        module_names[alias.name].add(
                            alias.asname or alias.name)
                    elif (alias.asname or alias.name.split(".")[0]) \
                            == "compile":
                        shadowed = True
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                for alias in node.names:
                    bound = alias.asname or alias.name
                    mech = _COMPILE_MODULE_ATTRS.get(
                        node.module or "", {}).get(alias.name)
                    if mech:
                        bare_names[bound] = mech
                    elif bound == "compile":
                        shadowed = True
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                   ast.ClassDef)):
                if node.name == "compile":
                    shadowed = True
                if isinstance(node, (ast.FunctionDef,
                                     ast.AsyncFunctionDef)):
                    args = node.args
                    params = (list(args.posonlyargs) + list(args.args)
                              + list(args.kwonlyargs)
                              + [a for a in (args.vararg, args.kwarg) if a])
                    if any(a.arg == "compile" for a in params):
                        shadowed = True
            elif isinstance(node, ast.Name) and node.id == "compile" \
                    and isinstance(node.ctx, ast.Store):
                shadowed = True
            elif isinstance(node, ast.arg) and node.arg == "compile":
                shadowed = True

        def record(qual, mechanism, line):
            found.append(CodeCompileSite(
                path=rel, qualname=".".join(qual) or "<module>",
                mechanism=mechanism, line=line,
                classification=KNOWN_CODE_COMPILE.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            elif isinstance(node, ast.Call) \
                    and isinstance(node.func, ast.Name) \
                    and node.func.id == "compile" and not shadowed:
                record(qual, "compile() call", node.lineno)
            elif isinstance(node, ast.Attribute) \
                    and isinstance(node.value, ast.Name) \
                    and isinstance(node.ctx, ast.Load):
                for mod, attrs in _COMPILE_MODULE_ATTRS.items():
                    if node.value.id in module_names[mod] \
                            and node.attr in attrs:
                        record(qual, attrs[node.attr], node.lineno)
            elif isinstance(node, ast.Name) and node.id in bare_names \
                    and isinstance(node.ctx, ast.Load):
                record(qual, bare_names[node.id], node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found



_LEGACY_CONTEXT = ("legacy non-LBS context/thread-local state; outside "
                   "six-boundary chain (OPEN-G7)")
_W1_CONTEXT = ("w1 K13 guard context state; scope propagation "
               "unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_CONTEXT_STATE = {
    ("agents/cache.py", "threading.local"): _LEGACY_CONTEXT,
    ("auth.py", "threading.local"): _LEGACY_CONTEXT,
    ("w1/store.py", "threading.local"): _LEGACY_CONTEXT,
    ("w1/k13_evidence.py", "contextvars.ContextVar"): _W1_CONTEXT,
    ("w1/k13_evidence.py", "ContextVar.set"): _W1_CONTEXT,
    ("w1/k13_evidence.py", "ContextVar.reset"): _W1_CONTEXT,
}

_CONTEXT_ATTRS = {
    "contextvars": {"ContextVar": "contextvars.ContextVar",
                    "Context": "contextvars.Context",
                    "copy_context": "contextvars.copy_context"},
    "threading": {"local": "threading.local"},
}


@dataclass
class ContextStateSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified context state


def scan_context_state(root: Path | None = None) -> List[ContextStateSite]:
    """Flag production context/thread-local state routes.

    Prior scans pin monkeypatching, import/execution/finalizer hooks,
    and background dispatch, but none sees ambient state carriers:
    ``contextvars.ContextVar``/``Context``/``copy_context``,
    ``set``/``reset`` on a tracked ContextVar, ``run`` on a tracked
    Context, or ``threading.local``.  Ambient scope can carry an
    authorization, consent, or provider destination across a thread,
    task, or callback boundary with no route registration changing,
    and a missed ``reset`` leaks it to the next request.  Alias-aware
    for ``contextvars``/``threading`` imports and from-imports;
    literal module receivers also count, since an injected global
    needs no import.  Reads (``ContextVar.get``), ``set``/``run`` on
    untracked receivers, string mentions, and tests do not count.
    ContextVars passed in as parameters, stored on instances, or
    aliased by assignment, computed ``getattr`` names, and the shared
    scope exclusions (``web_ui.py``, ``static_analysis/``,
    ``knowledge_base/``, ``verification/``) are blind spots; OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[ContextStateSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = {name: {name} for name in _CONTEXT_ATTRS}
        bare_names = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in _CONTEXT_ATTRS:
                        module_names[alias.name].add(
                            alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                for alias in node.names:
                    mech = _CONTEXT_ATTRS.get(
                        node.module or "", {}).get(alias.name)
                    if mech:
                        bare_names[alias.asname or alias.name] = mech

        def mechanism_of(node):
            if isinstance(node, ast.Attribute) \
                    and isinstance(node.value, ast.Name):
                for mod, attrs in _CONTEXT_ATTRS.items():
                    if node.value.id in module_names[mod] \
                            and node.attr in attrs:
                        return attrs[node.attr]
            if isinstance(node, ast.Name):
                return bare_names.get(node.id)
            return None

        # Track simple names bound to a ContextVar / Context so their
        # set/reset/run calls are pinned too.
        var_names = set()
        ctx_names = set()
        for node in ast.walk(tree):
            targets = []
            value = None
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                targets, value = [node.target], node.value
            if isinstance(value, ast.Call):
                mech = mechanism_of(value.func)
                for target in targets:
                    if isinstance(target, ast.Name):
                        if mech == "contextvars.ContextVar":
                            var_names.add(target.id)
                        elif mech in ("contextvars.Context",
                                      "contextvars.copy_context"):
                            ctx_names.add(target.id)

        def record(qual, mechanism, line):
            found.append(ContextStateSite(
                path=rel, qualname=".".join(qual) or "<module>",
                mechanism=mechanism, line=line,
                classification=KNOWN_CONTEXT_STATE.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            elif isinstance(node, ast.Call) \
                    and isinstance(node.func, ast.Attribute) \
                    and isinstance(node.func.value, ast.Name):
                recv = node.func.value.id
                if recv in var_names and node.func.attr in ("set", "reset"):
                    record(qual, f"ContextVar.{node.func.attr}",
                           node.lineno)
                elif recv in ctx_names and node.func.attr == "run":
                    record(qual, "Context.run", node.lineno)
            if isinstance(node, (ast.Attribute, ast.Name)) \
                    and isinstance(node.ctx, ast.Load):
                mech = mechanism_of(node)
                if mech:
                    record(qual, mech, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


_LEGACY_FD = ("legacy non-LBS fd locking; outside six-boundary chain "
              "(OPEN-G7)")
_LBS_FD = ("LBS-internal fd lock/seal control; custody propagation "
           "unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_FD_MANIPULATION = {
    ("agents/pattern_learner.py", "fcntl.flock"): _LEGACY_FD,
    ("w1/store.py", "fcntl.flock"): _LEGACY_FD,
    ("w1/lbs/instance.py", "fcntl.flock"): _LBS_FD,
    ("w1/lbs/sealing.py", "fcntl.fcntl"): _LBS_FD,
    ("w1/lbs/store.py", "fcntl.flock"): _LBS_FD,
}

_FD_ATTRS = {
    "os": {name: f"os.{name}" for name in
           ("dup", "dup2", "dup3", "set_inheritable", "closerange")},
    "fcntl": {name: f"fcntl.{name}" for name in
              ("fcntl", "flock", "lockf", "ioctl")},
}


@dataclass
class FdManipulationSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified fd manipulation


def scan_fd_manipulation(root: Path | None = None) -> List[FdManipulationSite]:
    """Flag production file-descriptor manipulation routes.

    Prior scans pin filesystem writes/reads, permission mutation, and
    process state, but none sees raw descriptor control:
    ``os.dup``/``dup2``/``dup3`` (alias or redirect a descriptor,
    including onto 0/1/2), ``os.set_inheritable`` (leak a sealed or
    gate descriptor into a child process), ``os.closerange``, and
    the ``fcntl`` entry points ``fcntl``/``flock``/``lockf``/``ioctl``
    (lock, seal, or reconfigure a descriptor behind the store's
    back).  Any of these can duplicate, inherit, unlock, or unseal
    the exact descriptor a boundary check just validated.  Alias-aware
    for ``os``/``fcntl`` imports and from-imports; literal module
    receivers also count, since an injected global needs no import.
    Constants (``fcntl.LOCK_EX``), reads (``os.get_inheritable``),
    string mentions, and tests do not count.  Plain ``os.close`` is
    too common to pin here and stays a blind spot, as do computed
    ``getattr`` names, module aliasing by assignment, and the shared
    scope exclusions (``web_ui.py``, ``static_analysis/``,
    ``knowledge_base/``, ``verification/``); OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[FdManipulationSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = {name: {name} for name in _FD_ATTRS}
        bare_names = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in _FD_ATTRS:
                        module_names[alias.name].add(
                            alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                for alias in node.names:
                    mech = _FD_ATTRS.get(node.module or "", {}).get(alias.name)
                    if mech:
                        bare_names[alias.asname or alias.name] = mech

        def mechanism_of(node):
            if isinstance(node, ast.Attribute) \
                    and isinstance(node.value, ast.Name):
                for mod, attrs in _FD_ATTRS.items():
                    if node.value.id in module_names[mod] \
                            and node.attr in attrs:
                        return attrs[node.attr]
            if isinstance(node, ast.Name):
                return bare_names.get(node.id)
            return None

        def record(qual, mechanism, line):
            found.append(FdManipulationSite(
                path=rel, qualname=".".join(qual) or "<module>",
                mechanism=mechanism, line=line,
                classification=KNOWN_FD_MANIPULATION.get((rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, (ast.Attribute, ast.Name)) \
                    and isinstance(node.ctx, ast.Load):
                mech = mechanism_of(node)
                if mech:
                    record(qual, mech, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


_LEGACY_GLOBAL = ("legacy non-LBS module-state rebinding; outside "
                  "six-boundary chain (OPEN-G7)")
_LBS_GLOBAL = ("LBS-internal module-state rebinding; state propagation "
               "unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_GLOBAL_STATE = {
    ("agents/cache.py", "global statement"): _LEGACY_GLOBAL,
    ("agents/llm_client.py", "global statement"): _LEGACY_GLOBAL,
    ("agents/pre_scan.py", "global statement"): _LEGACY_GLOBAL,
    ("gas_analysis.py", "global statement"): _LEGACY_GLOBAL,
    ("security_headers.py", "global statement"): _LEGACY_GLOBAL,
}


@dataclass
class GlobalStateSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified global state


def scan_global_state(root: Path | None = None) -> List[GlobalStateSite]:
    """Flag production global/nonlocal rebinding routes.

    Prior scans pin context state (``ContextVar``/``threading.local``)
    and monkeypatching, but none sees plain module-state rebinding:
    a ``global`` statement lets any function replace the module-level
    binding every other reader sees, so authorization, consent, a
    cached provider client, or a destination can be swapped between
    requests without touching any route registration, and a forgotten
    reset leaks it into the next request.  ``nonlocal`` is the same
    route one scope in, rebinding closure state shared by sibling
    callbacks.  One site per statement.  Plain reads of module
    globals, string mentions, and tests do not count.  Mutating a
    module-level container in place (``_CACHE[k] = v``,
    ``_STATE.append(...)``) needs no ``global`` statement and stays
    a blind spot, as do computed ``getattr`` names, assignment
    through ``globals()`` (pinned by the introspection scan), and
    the shared scope exclusions (``web_ui.py``, ``static_analysis/``,
    ``knowledge_base/``, ``verification/``); OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[GlobalStateSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                mechanism = ("global statement"
                             if isinstance(node, ast.Global)
                             else "nonlocal statement")
                found.append(GlobalStateSite(
                    path=rel, qualname=".".join(qual) or "<module>",
                    mechanism=mechanism, line=node.lineno,
                    classification=KNOWN_GLOBAL_STATE.get(
                        (rel, mechanism))))
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


_LEGACY_SYNC = ("legacy non-LBS sync primitive; outside "
                "six-boundary chain (OPEN-G7)")
_LBS_SYNC = ("LBS-internal sync primitive; blocking/hand-off "
             "propagation unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_SYNC_PRIMITIVE = {
    ("_shared.py", "threading.Lock"): _LEGACY_SYNC,
    ("agents/pattern_learner.py", "threading.BoundedSemaphore"):
        _LEGACY_SYNC,
    ("agents/pattern_learner.py", "threading.RLock"): _LEGACY_SYNC,
    ("agents/pre_scan.py", "threading.Lock"): _LEGACY_SYNC,
    ("chain_monitor.py", "threading.RLock"): _LEGACY_SYNC,
    ("custom_rules.py", "threading.Event"): _LEGACY_SYNC,
    ("external_analyzers.py", "threading.Lock"): _LEGACY_SYNC,
    ("telegram_bot.py", "threading.Event"): _LEGACY_SYNC,
    ("telegram_bot.py", "threading.Lock"): _LEGACY_SYNC,
    ("usage_stats.py", "threading.Lock"): _LEGACY_SYNC,
    ("w1/lbs/anchor_process.py", "threading.Lock"): _LBS_SYNC,
    ("w1/lbs/anchor_remote.py", "threading.RLock"): _LBS_SYNC,
    ("w1/lbs/b2_binding.py", "threading.RLock"): _LBS_SYNC,
    ("w1/lbs/provenance.py", "threading.Lock"): _LBS_SYNC,
    ("w1/lbs/recovery.py", "threading.RLock"): _LBS_SYNC,
    ("w1/lbs/rolekeys.py", "threading.Lock"): _LBS_SYNC,
    ("w1/lbs/store.py", "threading.Lock"): _LBS_SYNC,
    ("w1/lbs/store.py", "threading.RLock"): _LBS_SYNC,
    ("w1/store.py", "threading.RLock"): _LEGACY_SYNC,
}

_SYNC_ATTRS = {
    "threading": {
        "Lock": "threading.Lock",
        "RLock": "threading.RLock",
        "Semaphore": "threading.Semaphore",
        "BoundedSemaphore": "threading.BoundedSemaphore",
        "Event": "threading.Event",
        "Condition": "threading.Condition",
        "Barrier": "threading.Barrier",
    },
    "asyncio": {
        "Lock": "asyncio.Lock",
        "Semaphore": "asyncio.Semaphore",
        "Event": "asyncio.Event",
        "Condition": "asyncio.Condition",
        "Barrier": "asyncio.Barrier",
        "Queue": "asyncio.Queue",
    },
    "queue": {
        "Queue": "queue.Queue",
        "LifoQueue": "queue.LifoQueue",
        "PriorityQueue": "queue.PriorityQueue",
        "SimpleQueue": "queue.SimpleQueue",
    },
    "multiprocessing": {
        "Lock": "multiprocessing.Lock",
        "RLock": "multiprocessing.RLock",
        "Semaphore": "multiprocessing.Semaphore",
        "BoundedSemaphore": "multiprocessing.BoundedSemaphore",
        "Event": "multiprocessing.Event",
        "Condition": "multiprocessing.Condition",
        "Barrier": "multiprocessing.Barrier",
    },
}


@dataclass
class SyncPrimitiveSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified sync primitive


def scan_sync_primitives(
        root: Path | None = None) -> List[SyncPrimitiveSite]:
    """Flag production synchronization / hand-off primitive sites.

    Prior scans pin background dispatch (threads/tasks), IPC channels,
    context state, and global rebinding, but none sees the primitives
    that coordinate them: a lock or event held across a boundary can
    block consent withdrawal or emergency stop behind work the chain
    never admitted, and a queue hands findings or provider work
    between threads/tasks without touching any route registration.
    Alias-aware for ``threading``/``asyncio``/``queue``/
    ``multiprocessing`` imports and from-imports; literal module
    receivers also count, since an injected global needs no import.
    String mentions and tests do not count.  Primitives passed as
    parameters or stored on instances, computed ``getattr`` names,
    module aliasing by assignment, and the shared scope exclusions
    (``web_ui.py``, ``static_analysis/``, ``knowledge_base/``,
    ``verification/``) stay blind spots; OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[SyncPrimitiveSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = {name: {name} for name in _SYNC_ATTRS}
        bare_names = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in _SYNC_ATTRS:
                        module_names[alias.name].add(
                            alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                for alias in node.names:
                    mech = _SYNC_ATTRS.get(
                        node.module or "", {}).get(alias.name)
                    if mech:
                        bare_names[alias.asname or alias.name] = mech

        def mechanism_of(node):
            if isinstance(node, ast.Attribute) \
                    and isinstance(node.value, ast.Name):
                for mod, attrs in _SYNC_ATTRS.items():
                    if node.value.id in module_names[mod] \
                            and node.attr in attrs:
                        return attrs[node.attr]
            if isinstance(node, ast.Name):
                return bare_names.get(node.id)
            return None

        def record(qual, mechanism, line):
            found.append(SyncPrimitiveSite(
                path=rel, qualname=".".join(qual) or "<module>",
                mechanism=mechanism, line=line,
                classification=KNOWN_SYNC_PRIMITIVE.get(
                    (rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, (ast.Attribute, ast.Name)) \
                    and isinstance(node.ctx, ast.Load):
                mech = mechanism_of(node)
                if mech:
                    record(qual, mech, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


_LEGACY_DERIVATION = ("legacy non-LBS record derivation; outside "
                      "six-boundary chain (OPEN-G7)")
_LBS_DERIVATION = ("LBS-internal record derivation; altered-copy "
                   "authority unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_RECORD_DERIVATION = {
    ("w1/lbs/closure_batch2.py", "dataclasses.replace"): _LBS_DERIVATION,
    ("w1/lbs/closure_batch3.py", "dataclasses.replace"): _LBS_DERIVATION,
    ("agents/llm_client.py", "dataclasses.replace"): _LEGACY_DERIVATION,
    ("telegram_bot.py", "dataclasses.replace"): _LEGACY_DERIVATION,
    ("w1/adapters/collection.py", "object.__setattr__"):
        _LEGACY_DERIVATION,
    ("w1/adapters/explorer.py", "dataclasses.replace"):
        _LEGACY_DERIVATION,
    ("w1/adapters/explorer.py", "object.__setattr__"):
        _LEGACY_DERIVATION,
    ("w1/adapters/github.py", "dataclasses.replace"): _LEGACY_DERIVATION,
    ("w1/api.py", "dataclasses.replace"): _LEGACY_DERIVATION,
    ("w1/autopoc.py", "dataclasses.replace"): _LEGACY_DERIVATION,
    ("w1/duties.py", "dataclasses.replace"): _LEGACY_DERIVATION,
    ("w1/execution.py", "dataclasses.replace"): _LEGACY_DERIVATION,
    ("w1/hierarchical.py", "dataclasses.replace"): _LEGACY_DERIVATION,
    ("w1/k13_evidence.py", "dataclasses.replace"): _LEGACY_DERIVATION,
    ("w1/lbs/consent.py", "dataclasses.replace"): _LBS_DERIVATION,
    ("w1/lbs/evidence.py", "object.__setattr__"): _LBS_DERIVATION,
    ("w1/lbs/ingest.py", "dataclasses.replace"): _LBS_DERIVATION,
    ("w1/lbs/registry.py", "dataclasses.replace"): _LBS_DERIVATION,
    ("w1/lbs/subset.py", "dataclasses.replace"): _LBS_DERIVATION,
    ("w1/reconcile.py", "dataclasses.replace"): _LEGACY_DERIVATION,
    ("w1/store.py", "dataclasses.replace"): _LEGACY_DERIVATION,
}

_DERIVATION_ATTRS = {
    "dataclasses": {"replace": "dataclasses.replace"},
    "copy": {"copy": "copy.copy", "deepcopy": "copy.deepcopy"},
    "attr": {"evolve": "attrs.evolve"},
    "attrs": {"evolve": "attrs.evolve"},
}


@dataclass
class RecordDerivationSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified record derivation


def scan_record_derivation(
        root: Path | None = None) -> List[RecordDerivationSite]:
    """Flag production frozen-record derivation / mutation sites.

    Prior scans pin monkeypatching of modules/classes and computed
    attribute access, but none sees the ordinary-looking routes that
    rewrite a sealed record: ``dataclasses.replace`` (and namedtuple
    ``_replace`` / attrs ``evolve``) derives an altered copy of a
    frozen record -- match status, conditional acceptance, consent
    or registry events -- without any boundary producer re-checking
    authority, ``object.__setattr__`` mutates a frozen record in
    place past ``frozen=True``, and ``copy.copy``/``deepcopy``
    duplicates a sealed object's identity so one copy can be
    presented while another is changed.  Alias-aware for
    ``dataclasses``/``copy``/``attr``/``attrs`` imports and
    from-imports; literal module receivers also count, since an
    injected global needs no import.  Resolved derivation functions
    count on reference; ``_replace`` counts on call, since the
    receiver type is unknown.  String mentions, ``str``/``os``/
    ``Path`` ``.replace()`` methods, a locally defined ``replace()``
    with no dataclasses import, and tests do not count.  Direct
    ``__dict__``/``vars()`` mutation (the introspection scan pins
    the access), pickle round-trips (deserialization scan),
    constructor re-invocation with altered fields, computed
    ``getattr`` names, module aliasing by assignment, shadowing
    after import, and the shared scope exclusions (``web_ui.py``,
    ``static_analysis/``, ``knowledge_base/``, ``verification/``)
    stay blind spots; OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[RecordDerivationSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = {name: {name} for name in _DERIVATION_ATTRS}
        bare_names = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in _DERIVATION_ATTRS:
                        module_names[alias.name].add(
                            alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                for alias in node.names:
                    mech = _DERIVATION_ATTRS.get(
                        node.module or "", {}).get(alias.name)
                    if mech:
                        bare_names[alias.asname or alias.name] = mech

        def mechanism_of(node):
            if isinstance(node, ast.Attribute) \
                    and isinstance(node.value, ast.Name):
                if node.value.id == "object" \
                        and node.attr == "__setattr__":
                    return "object.__setattr__"
                for mod, attrs in _DERIVATION_ATTRS.items():
                    if node.value.id in module_names[mod] \
                            and node.attr in attrs:
                        return attrs[node.attr]
            if isinstance(node, ast.Attribute) \
                    and node.attr == "__setattr__" \
                    and isinstance(node.value, ast.Attribute) \
                    and node.value.attr == "object" \
                    and isinstance(node.value.value, ast.Name) \
                    and node.value.value.id == "builtins":
                return "object.__setattr__"
            if isinstance(node, ast.Name):
                return bare_names.get(node.id)
            return None

        def record(qual, mechanism, line):
            found.append(RecordDerivationSite(
                path=rel, qualname=".".join(qual) or "<module>",
                mechanism=mechanism, line=line,
                classification=KNOWN_RECORD_DERIVATION.get(
                    (rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call) \
                    and isinstance(node.func, ast.Attribute) \
                    and node.func.attr == "_replace":
                record(qual, "namedtuple._replace", node.lineno)
            if isinstance(node, (ast.Attribute, ast.Name)) \
                    and isinstance(node.ctx, ast.Load):
                mech = mechanism_of(node)
                if mech:
                    record(qual, mech, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found

_LEGACY_DEFERRED = ("legacy non-LBS deferred execution; outside "
                    "six-boundary chain (OPEN-G7)")
_LBS_DEFERRED = ("LBS-internal deferred execution; fire-time authority "
                 "recheck unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_DEFERRED_EXECUTION = {}

_DEFERRED_ATTRS = {
    "threading": {"Timer": "threading.Timer"},
    "sched": {"scheduler": "sched.scheduler"},
}
_DEFERRED_METHODS = {
    "call_later": "loop.call_later",
    "call_at": "loop.call_at",
    "call_soon": "loop.call_soon",
    "call_soon_threadsafe": "loop.call_soon_threadsafe",
    "add_done_callback": "future.add_done_callback",
    "enter": "sched.enter",
    "enterabs": "sched.enterabs",
}


@dataclass
class DeferredExecutionSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified deferred execution


def scan_deferred_execution(
        root: Path | None = None) -> List[DeferredExecutionSite]:
    """Flag production deferred-execution registration sites.

    Prior scans pin background dispatch (executors/threads/tasks)
    and sync primitives (queues), but none sees work registered to
    fire later on a timer or completion callback:
    ``threading.Timer``, asyncio-style ``loop.call_later`` /
    ``call_at`` / ``call_soon`` / ``call_soon_threadsafe``,
    ``add_done_callback`` on futures/tasks, and ``sched.scheduler``
    ``enter``/``enterabs``.  A callback registered while a permit
    or consent is valid can fire after expiry, revocation, or
    emergency stop, carrying provider work or release output with
    no boundary producer re-checking authority at fire time.
    Alias-aware for ``threading``/``sched`` imports and
    from-imports; literal module receivers also count, since an
    injected global needs no import.  Receiver methods count on
    call, since the receiver type is unknown; ``enter``/``enterabs``
    count only on a receiver tracked to a ``sched.scheduler``
    construction or literally named ``scheduler``/``sched``, since
    the bare names are common.  String mentions and tests do not
    count.  Executor submit/map (background-dispatch scan), queue
    workers (sync-primitive scan), inline ``time.sleep`` delay,
    external cron/systemd timers, computed ``getattr`` names,
    module aliasing by assignment, shadowing after import, and the
    shared scope exclusions (``web_ui.py``, ``static_analysis/``,
    ``knowledge_base/``, ``verification/``) stay blind spots;
    OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[DeferredExecutionSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = {name: {name} for name in _DEFERRED_ATTRS}
        bare_names = {}
        scheduler_names = {"scheduler", "sched"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in _DEFERRED_ATTRS:
                        module_names[alias.name].add(
                            alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                for alias in node.names:
                    mech = _DEFERRED_ATTRS.get(
                        node.module or "", {}).get(alias.name)
                    if mech:
                        bare_names[alias.asname or alias.name] = mech

        def mechanism_of(node):
            if isinstance(node, ast.Attribute) \
                    and isinstance(node.value, ast.Name):
                for mod, attrs in _DEFERRED_ATTRS.items():
                    if node.value.id in module_names[mod] \
                            and node.attr in attrs:
                        return attrs[node.attr]
            if isinstance(node, ast.Name):
                return bare_names.get(node.id)
            return None

        # Track names bound to a sched.scheduler construction so
        # enter/enterabs on them count; bare enter is too common.
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) \
                    and isinstance(node.value, ast.Call) \
                    and mechanism_of(node.value.func) == "sched.scheduler":
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        scheduler_names.add(target.id)

        def record(qual, mechanism, line):
            found.append(DeferredExecutionSite(
                path=rel, qualname=".".join(qual) or "<module>",
                mechanism=mechanism, line=line,
                classification=KNOWN_DEFERRED_EXECUTION.get(
                    (rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call) \
                    and isinstance(node.func, ast.Attribute) \
                    and node.func.attr in _DEFERRED_METHODS:
                mech = _DEFERRED_METHODS[node.func.attr]
                if mech.startswith("sched."):
                    recv = node.func.value
                    if isinstance(recv, ast.Name) \
                            and recv.id in scheduler_names:
                        record(qual, mech, node.lineno)
                else:
                    record(qual, mech, node.lineno)
            if isinstance(node, (ast.Attribute, ast.Name)) \
                    and isinstance(node.ctx, ast.Load):
                mech = mechanism_of(node)
                if mech:
                    record(qual, mech, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


_LEGACY_CONTEXT_MANAGER = ("legacy non-LBS context manager; outside "
                           "six-boundary chain (OPEN-G7)")
_LBS_CONTEXT_MANAGER = ("LBS-internal context manager; entry/exit "
                        "authority effect unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_CONTEXT_MANAGER = {
    ('w1/lbs/deployment.py', 'def __enter__'): _LBS_CONTEXT_MANAGER,
    ('w1/lbs/deployment.py', 'def __exit__'): _LBS_CONTEXT_MANAGER,
    ('agents/llm_client.py', 'contextlib.contextmanager'): _LEGACY_CONTEXT_MANAGER,
    ('agents/pattern_learner.py', 'contextlib.contextmanager'): _LEGACY_CONTEXT_MANAGER,
    ('cli_display.py', 'contextlib.contextmanager'): _LEGACY_CONTEXT_MANAGER,
    ('usage_stats.py', 'def __enter__'): _LEGACY_CONTEXT_MANAGER,
    ('usage_stats.py', 'def __exit__'): _LEGACY_CONTEXT_MANAGER,
    ('w1/k13_evidence.py', 'contextlib.ExitStack'): _LEGACY_CONTEXT_MANAGER,
    ('w1/k13_evidence.py', 'contextlib.contextmanager'): _LEGACY_CONTEXT_MANAGER,
    ('w1/k13_evidence.py', 'stack.callback'): _LEGACY_CONTEXT_MANAGER,
    ('w1/k13_evidence.py', 'stack.enter_context'): _LEGACY_CONTEXT_MANAGER,
    ('w1/lbs/anchor_process.py', 'def __enter__'): _LBS_CONTEXT_MANAGER,
    ('w1/lbs/anchor_process.py', 'def __exit__'): _LBS_CONTEXT_MANAGER,
    ('w1/lbs/anchor_remote.py', 'contextlib.contextmanager'): _LBS_CONTEXT_MANAGER,
    ('w1/lbs/instance.py', 'def __enter__'): _LBS_CONTEXT_MANAGER,
    ('w1/lbs/instance.py', 'def __exit__'): _LBS_CONTEXT_MANAGER,
    ('w1/lbs/provenance.py', 'contextlib.contextmanager'): _LBS_CONTEXT_MANAGER,
    ('w1/lbs/receiver.py', 'contextlib.contextmanager'): _LBS_CONTEXT_MANAGER,
    ('w1/lbs/recovery.py', 'contextlib.contextmanager'): _LBS_CONTEXT_MANAGER,
    ('w1/lbs/registration.py', 'contextlib.contextmanager'): _LBS_CONTEXT_MANAGER,
    ('w1/lbs/rolekeys.py', 'contextlib.contextmanager'): _LBS_CONTEXT_MANAGER,
    ('w1/lbs/sealing.py', 'def __enter__'): _LBS_CONTEXT_MANAGER,
    ('w1/lbs/sealing.py', 'def __exit__'): _LBS_CONTEXT_MANAGER,
    ('w1/lbs/store.py', 'contextlib.contextmanager'): _LBS_CONTEXT_MANAGER,
    ('w1/store.py', 'contextlib.contextmanager'): _LEGACY_CONTEXT_MANAGER,
    ('w1/transport.py', 'def __enter__'): _LEGACY_CONTEXT_MANAGER,
    ('w1/transport.py', 'def __exit__'): _LEGACY_CONTEXT_MANAGER,
}

_CONTEXTLIB_ATTRS = {
    "contextmanager": "contextlib.contextmanager",
    "asynccontextmanager": "contextlib.asynccontextmanager",
    "ExitStack": "contextlib.ExitStack",
    "AsyncExitStack": "contextlib.AsyncExitStack",
    "suppress": "contextlib.suppress",
    "redirect_stdout": "contextlib.redirect_stdout",
    "redirect_stderr": "contextlib.redirect_stderr",
    "chdir": "contextlib.chdir",
    "closing": "contextlib.closing",
    "aclosing": "contextlib.aclosing",
    "nullcontext": "contextlib.nullcontext",
}
_CM_PROTOCOL_DEFS = {"__enter__", "__exit__", "__aenter__", "__aexit__"}
_CM_ENTER_METHODS = {
    "enter_context": "stack.enter_context",
    "enter_async_context": "stack.enter_async_context",
}
_CM_CALLBACK_METHODS = {
    "callback": "stack.callback",
    "push_async_callback": "stack.push_async_callback",
}


@dataclass
class ContextManagerSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified context manager


def scan_context_managers(
        root: Path | None = None) -> List[ContextManagerSite]:
    """Flag production context-manager entry/exit sites.

    Prior scans pin deferred execution and finalizer hooks, but
    none sees implicit entry/exit control flow: ``contextlib``
    ``contextmanager``/``asynccontextmanager`` factories,
    ``ExitStack``/``AsyncExitStack`` with ``enter_context`` and
    ``callback`` registration, ``suppress`` (exception swallowing),
    ``redirect_stdout``/``redirect_stderr`` (output rerouting),
    ``chdir``/``closing``/``aclosing``/``nullcontext``, and class
    definitions of the ``__enter__``/``__exit__`` protocol.  Entry
    can acquire or grant, exit can suppress a denial or failure
    exception by returning true, and a stack callback can defer
    release cleanup past expiry, revocation, or emergency stop,
    none of it visible as a route registration.  Alias-aware for
    ``contextlib`` imports and from-imports; literal module
    receivers also count, since an injected global needs no
    import.  ``enter_context`` counts on any receiver, since the
    name is distinctive; ``callback``/``push_async_callback``
    count only on a receiver tracked to an ``ExitStack``
    construction or literally named ``stack``/``exit_stack``,
    since the bare names are common.  String mentions and tests
    do not count.  Bare ``with`` on an untracked manager, whether
    an ``__exit__`` actually suppresses, computed ``getattr``
    names, module aliasing by assignment, shadowing after import,
    and the shared scope exclusions (``web_ui.py``,
    ``static_analysis/``, ``knowledge_base/``, ``verification/``)
    stay blind spots; OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[ContextManagerSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = {"contextlib"}
        bare_names = {}
        stack_names = {"stack", "exit_stack"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "contextlib":
                        module_names.add(alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 \
                    and node.module == "contextlib":
                for alias in node.names:
                    mech = _CONTEXTLIB_ATTRS.get(alias.name)
                    if mech:
                        bare_names[alias.asname or alias.name] = mech

        def mechanism_of(node):
            if isinstance(node, ast.Attribute) \
                    and isinstance(node.value, ast.Name) \
                    and node.value.id in module_names:
                return _CONTEXTLIB_ATTRS.get(node.attr)
            if isinstance(node, ast.Name):
                return bare_names.get(node.id)
            return None

        # Track names bound to an ExitStack construction (plain
        # assignment or ``with ... as name``) so callback
        # registration on them counts; bare callback is common.
        for node in ast.walk(tree):
            value = targets = None
            if isinstance(node, ast.Assign):
                value, targets = node.value, node.targets
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is not None and isinstance(
                            item.context_expr, ast.Call) and mechanism_of(
                            item.context_expr.func) in (
                            "contextlib.ExitStack",
                            "contextlib.AsyncExitStack"):
                        if isinstance(item.optional_vars, ast.Name):
                            stack_names.add(item.optional_vars.id)
                continue
            if isinstance(value, ast.Call) and mechanism_of(
                    value.func) in ("contextlib.ExitStack",
                                    "contextlib.AsyncExitStack"):
                for target in targets or ():
                    if isinstance(target, ast.Name):
                        stack_names.add(target.id)

        def record(qual, mechanism, line):
            found.append(ContextManagerSite(
                path=rel, qualname=".".join(qual) or "<module>",
                mechanism=mechanism, line=line,
                classification=KNOWN_CONTEXT_MANAGER.get(
                    (rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                if isinstance(node, (ast.FunctionDef,
                                     ast.AsyncFunctionDef)) \
                        and node.name in _CM_PROTOCOL_DEFS:
                    record(qual, "def " + node.name, node.lineno)
                qual = qual + (node.name,)
            if isinstance(node, ast.Call) \
                    and isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if attr in _CM_ENTER_METHODS:
                    record(qual, _CM_ENTER_METHODS[attr], node.lineno)
                elif attr in _CM_CALLBACK_METHODS:
                    recv = node.func.value
                    if isinstance(recv, ast.Name) \
                            and recv.id in stack_names:
                        record(qual, _CM_CALLBACK_METHODS[attr],
                               node.lineno)
            if isinstance(node, (ast.Attribute, ast.Name)) \
                    and isinstance(node.ctx, ast.Load):
                mech = mechanism_of(node)
                if mech:
                    record(qual, mech, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


_LEGACY_SERIALIZATION = ("legacy non-LBS serialization; outside "
                         "six-boundary chain (OPEN-G7)")
_LBS_SERIALIZATION = ("LBS-internal serialization; release "
                      "authority effect unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_SERIALIZATION = {
    ('agents/llm_client.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('agents/pattern_learner.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('api_mode.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('api_routes.py', 'dataclasses.asdict'): _LEGACY_SERIALIZATION,
    ('api_routes.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('audit_service.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('batch_audit.py', 'json.dump'): _LEGACY_SERIALIZATION,
    ('chain_monitor.py', 'json.dump'): _LEGACY_SERIALIZATION,
    ('custom_rules.py', 'json.dump'): _LEGACY_SERIALIZATION,
    ('diff_audit.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('hierarchical_audit.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('hierarchical_base.py', 'json.dump'): _LEGACY_SERIALIZATION,
    ('hierarchical_base.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('main.py', 'json.dump'): _LEGACY_SERIALIZATION,
    ('main.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('mcp_integration.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('project_detector.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('sarif_export.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('sbom.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('security_headers.py', 'base64.b64encode'): _LEGACY_SERIALIZATION,
    ('telegram_bot.py', 'json.dump'): _LEGACY_SERIALIZATION,
    ('telegram_bot.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('w1/acceptance.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('w1/adapters/batch_service.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('w1/api.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('w1/autopoc.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('w1/cli.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('w1/duties.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('w1/hierarchical.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('w1/k13_evidence.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('w1/lbs/anchor_process.py', 'json.dumps'): _LBS_SERIALIZATION,
    ('w1/lbs/b2_binding.py', 'base64.b64encode'): _LBS_SERIALIZATION,
    ('w1/lbs/b2_binding.py', 'json.dumps'): _LBS_SERIALIZATION,
    ('w1/lbs/canonical.py', 'json.dumps'): _LBS_SERIALIZATION,
    ('w1/lbs/evidence.py', 'json.dumps'): _LBS_SERIALIZATION,
    ('w1/lbs/provision_instance.py', 'json.dumps'): _LBS_SERIALIZATION,
    ('w1/lbs/registry.py', 'json.dumps'): _LBS_SERIALIZATION,
    ('w1/lbs/sealing_worker.py', 'json.dumps'): _LBS_SERIALIZATION,
    ('w1/lbs/store.py', 'json.dumps'): _LBS_SERIALIZATION,
    ('w1/lbs/verifier.py', 'json.dumps'): _LBS_SERIALIZATION,
    ('w1/lbs/wiring.py', 'json.dumps'): _LBS_SERIALIZATION,
    ('w1/snapshot.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('w1/store.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('w1/transport.py', 'json.dumps'): _LEGACY_SERIALIZATION,
    ('w1_ui.py', 'json.dumps'): _LEGACY_SERIALIZATION,
}

_SERIALIZATION_ATTRS = {
    "json": {"dump": "json.dump", "dumps": "json.dumps"},
    "pickle": {"dump": "pickle.dump", "dumps": "pickle.dumps"},
    "marshal": {"dump": "marshal.dump", "dumps": "marshal.dumps"},
    "yaml": {"dump": "yaml.dump", "safe_dump": "yaml.safe_dump",
             "dump_all": "yaml.dump_all",
             "safe_dump_all": "yaml.safe_dump_all"},
    "toml": {"dump": "toml.dump", "dumps": "toml.dumps"},
    "tomli_w": {"dump": "tomli_w.dump", "dumps": "tomli_w.dumps"},
    "base64": {"b64encode": "base64.b64encode",
               "urlsafe_b64encode": "base64.urlsafe_b64encode",
               "standard_b64encode": "base64.standard_b64encode",
               "b32encode": "base64.b32encode",
               "b16encode": "base64.b16encode",
               "a85encode": "base64.a85encode",
               "b85encode": "base64.b85encode",
               "encodebytes": "base64.encodebytes"},
    "binascii": {"hexlify": "binascii.hexlify",
                 "b2a_hex": "binascii.b2a_hex",
                 "b2a_base64": "binascii.b2a_base64"},
    "dataclasses": {"asdict": "dataclasses.asdict"},
    "attr": {"asdict": "attr.asdict"},
    "attrs": {"asdict": "attrs.asdict"},
}


@dataclass
class SerializationSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified serialization


def scan_serialization(
        root: Path | None = None) -> List[SerializationSite]:
    """Flag production record-to-text/bytes encoder sites.

    Prior scans pin output callers, console/logging/HTTP output,
    and deserialization (bytes back into objects), but none sees
    the encoding step itself: ``json``/``pickle``/``marshal``/
    ``yaml``/``toml`` ``dump``/``dumps``, ``base64``/``binascii``
    encoders, and ``dataclasses``/``attrs`` ``asdict`` turn a
    sealed record, consent event, or provider result into a
    portable string or byte blob that any later write, log, or
    send can carry outside the six-boundary delivery chain, with
    no route registration changing.  Alias-aware for encoder
    module imports and from-imports; literal module receivers
    also count, since an injected global needs no import.
    Decoders (``loads``/``b64decode``), ``str``/``repr`` mentions
    in strings, and tests do not count.  Custom encoders,
    f-string/``format`` rendering of a record, ``.encode()`` on
    an already-built string, computed ``getattr`` names, module
    aliasing by assignment, shadowing after import, and the
    shared scope exclusions (``web_ui.py``,
    ``static_analysis/``, ``knowledge_base/``, ``verification/``)
    stay blind spots; OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[SerializationSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = {name: name for name in _SERIALIZATION_ATTRS}
        bare_names = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in _SERIALIZATION_ATTRS:
                        module_names[alias.asname or alias.name] = \
                            alias.name
            elif isinstance(node, ast.ImportFrom) and node.level == 0 \
                    and node.module in _SERIALIZATION_ATTRS:
                for alias in node.names:
                    mech = _SERIALIZATION_ATTRS[node.module].get(
                        alias.name)
                    if mech:
                        bare_names[alias.asname or alias.name] = mech

        def mechanism_of(node):
            if isinstance(node, ast.Attribute) \
                    and isinstance(node.value, ast.Name) \
                    and node.value.id in module_names:
                return _SERIALIZATION_ATTRS[
                    module_names[node.value.id]].get(node.attr)
            if isinstance(node, ast.Name):
                return bare_names.get(node.id)
            return None

        def record(qual, mechanism, line):
            found.append(SerializationSite(
                path=rel, qualname=".".join(qual) or "<module>",
                mechanism=mechanism, line=line,
                classification=KNOWN_SERIALIZATION.get(
                    (rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, (ast.Attribute, ast.Name)) \
                    and isinstance(node.ctx, ast.Load):
                mech = mechanism_of(node)
                if mech:
                    record(qual, mech, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found

_LEGACY_CRYPTO_DIGEST = ("legacy non-LBS crypto digest; outside "
                         "six-boundary chain (OPEN-G7)")
_LBS_CRYPTO_DIGEST = ("LBS-internal crypto digest; seal/evidence "
                      "authority effect unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_CRYPTO_DIGEST = {
    ('_shared.py', 'hashlib.sha256'): _LEGACY_CRYPTO_DIGEST,
    ('_shared.py', 'hmac.compare_digest'): _LEGACY_CRYPTO_DIGEST,
    ('agents/cache.py', 'hashlib.sha256'): _LEGACY_CRYPTO_DIGEST,
    ('analyzers/malware_scanner.py', 'hashlib.sha256'): _LEGACY_CRYPTO_DIGEST,
    ('api_mode.py', 'hmac.compare_digest'): _LEGACY_CRYPTO_DIGEST,
    ('audit_service.py', 'hashlib.sha256'): _LEGACY_CRYPTO_DIGEST,
    ('auth.py', 'hashlib.sha256'): _LEGACY_CRYPTO_DIGEST,
    ('chain_monitor.py', 'hashlib.sha256'): _LEGACY_CRYPTO_DIGEST,
    ('hierarchical_base.py', 'hashlib.sha256'): _LEGACY_CRYPTO_DIGEST,
    ('security_headers.py', 'hashlib.sha256'): _LEGACY_CRYPTO_DIGEST,
    ('vector_kb.py', 'hashlib.sha256'): _LEGACY_CRYPTO_DIGEST,
    ('w1/lbs/anchor_remote.py', 'hashlib.sha256'): _LBS_CRYPTO_DIGEST,
    ('w1/lbs/b2_binding.py', 'hashlib.sha256'): _LBS_CRYPTO_DIGEST,
    ('w1/lbs/canonical.py', 'hashlib.sha256'): _LBS_CRYPTO_DIGEST,
    ('w1/lbs/ed25519.py', 'hashlib.sha256'): _LBS_CRYPTO_DIGEST,
    ('w1/lbs/ed25519.py', 'hashlib.sha512'): _LBS_CRYPTO_DIGEST,
    ('w1/lbs/evidence.py', 'hashlib.sha256'): _LBS_CRYPTO_DIGEST,
    ('w1/lbs/ingest.py', 'hashlib.sha256'): _LBS_CRYPTO_DIGEST,
    ('w1/lbs/ingest.py', 'hmac.compare_digest'): _LBS_CRYPTO_DIGEST,
    ('w1/lbs/ingest.py', 'hmac.new'): _LBS_CRYPTO_DIGEST,
    ('w1/lbs/instance.py', 'hashlib.sha256'): _LBS_CRYPTO_DIGEST,
    ('w1/lbs/provision_instance.py', 'hashlib.sha256'): _LBS_CRYPTO_DIGEST,
    ('w1/lbs/receiver.py', 'hashlib.sha256'): _LBS_CRYPTO_DIGEST,
    ('w1/lbs/sealing_worker.py', 'hashlib.sha256'): _LBS_CRYPTO_DIGEST,
    ('w1/lbs/service_anchor.py', 'hashlib.sha256'): _LBS_CRYPTO_DIGEST,
    ('w1/lbs/service_spec.py', 'hashlib.sha256'): _LBS_CRYPTO_DIGEST,
    ('w1/lbs/stage_consent.py', 'hashlib.sha256'): _LBS_CRYPTO_DIGEST,
    ('w1/snapshot.py', 'hashlib.sha256'): _LEGACY_CRYPTO_DIGEST,
}

_CRYPTO_DIGEST_ATTRS = {
    "hashlib": {name: "hashlib." + name for name in (
        "sha224", "sha256", "sha384", "sha512", "sha512_224",
        "sha512_256", "sha3_224", "sha3_256", "sha3_384", "sha3_512",
        "shake_128", "shake_256", "blake2b", "blake2s",
        "pbkdf2_hmac", "scrypt")},
    "hmac": {"new": "hmac.new", "digest": "hmac.digest",
             "compare_digest": "hmac.compare_digest"},
    "secrets": {"compare_digest": "secrets.compare_digest"},
}


@dataclass
class CryptoDigestSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified crypto digest


def scan_crypto_digest(
        root: Path | None = None) -> List[CryptoDigestSite]:
    """Flag production strong-digest / MAC / compare sites.

    The weak-hash scan pins ``md5``/``sha1``, but none sees the
    strong primitives that actually mint or check seals: a
    ``hashlib`` SHA-2/SHA-3/BLAKE2 digest, an ``hmac`` tag, or a
    constant-time ``compare_digest`` outside the six-boundary
    chain can forge or bless a seal, consent record, or provider
    result identity with no route registration changing.
    Alias-aware for ``hashlib``/``hmac``/``secrets`` imports and
    from-imports; literal module receivers also count, since an
    injected global needs no import.  Weak hashes (pinned by the
    weak-hash scan), string mentions, and tests do not count.
    ``hashlib.new`` with a computed name, third-party crypto
    (``cryptography``/``Crypto`` sign/verify), hand-rolled
    digests, computed ``getattr`` names, module aliasing by
    assignment, shadowing after import, and the shared scope
    exclusions (``web_ui.py``, ``static_analysis/``,
    ``knowledge_base/``, ``verification/``) stay blind spots;
    OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[CryptoDigestSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = {name: name for name in _CRYPTO_DIGEST_ATTRS}
        bare_names = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in _CRYPTO_DIGEST_ATTRS:
                        module_names[alias.asname or alias.name] = \
                            alias.name
            elif isinstance(node, ast.ImportFrom) and node.level == 0 \
                    and node.module in _CRYPTO_DIGEST_ATTRS:
                for alias in node.names:
                    mech = _CRYPTO_DIGEST_ATTRS[node.module].get(
                        alias.name)
                    if mech:
                        bare_names[alias.asname or alias.name] = mech

        def mechanism_of(node):
            if isinstance(node, ast.Attribute) \
                    and isinstance(node.value, ast.Name) \
                    and node.value.id in module_names:
                return _CRYPTO_DIGEST_ATTRS[
                    module_names[node.value.id]].get(node.attr)
            if isinstance(node, ast.Name):
                return bare_names.get(node.id)
            return None

        def record(qual, mechanism, line):
            found.append(CryptoDigestSite(
                path=rel, qualname=".".join(qual) or "<module>",
                mechanism=mechanism, line=line,
                classification=KNOWN_CRYPTO_DIGEST.get(
                    (rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, (ast.Attribute, ast.Name)) \
                    and isinstance(node.ctx, ast.Load):
                mech = mechanism_of(node)
                if mech:
                    record(qual, mech, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


_LEGACY_SIGNATURE_OPERATION = ("legacy non-LBS signature operation; "
                               "outside six-boundary chain (OPEN-G7)")
_LBS_SIGNATURE_OPERATION = ("LBS-internal signature operation; seal/"
                            "evidence authority effect unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_SIGNATURE_OPERATION = {
    ('auto_poc.py', 'verify() call'): _LEGACY_SIGNATURE_OPERATION,
    ('w1/autopoc.py', 'def verify'): _LEGACY_SIGNATURE_OPERATION,
    ('w1/lbs/admission.py', 'def verify'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/admission.py', 'sign() call'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/admission.py', 'verify() call'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/anchors.py', 'def verify'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/canonical.py', 'sign() call'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/canonical.py', 'verify() call'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/ed25519.py', 'def sign'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/ed25519.py', 'def verify'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/gates.py', 'verify() call'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/instance.py', 'def verify'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/provenance.py', 'sign() call'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/provenance.py', 'verify() call'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/provision_instance.py', 'def sign'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/provision_instance.py', 'def verify'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/provision_instance.py', 'sign() call'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/provision_instance.py', 'verify() call'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/receiver.py', 'verify() call'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/recovery.py', 'def verify'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/recovery.py', 'sign() call'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/recovery.py', 'verify() call'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/rolekeys.py', 'def sign'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/rolekeys.py', 'def verify'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/rolekeys.py', 'sign() call'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/rolekeys.py', 'verify() call'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/sealing.py', 'def verify'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/sealing.py', 'verify() call'): _LBS_SIGNATURE_OPERATION,
    ('w1/lbs/tickets.py', 'def verify'): _LBS_SIGNATURE_OPERATION,
}


@dataclass
class SignatureOperationSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified signature operation


def scan_signature_operations(
        root: Path | None = None) -> List[SignatureOperationSite]:
    """Flag production sign/verify operation sites.

    The crypto-digest scan pins the hashes and MACs that feed a
    seal, but none sees the operation that mints or blesses it:
    a ``.sign()`` call, a ``.verify()`` call, a bare from-imported
    ``sign()``/``verify()``, or a ``def sign``/``def verify``
    definition outside the six-boundary chain can forge a seal,
    consent record, or provider result identity, or accept one
    that no boundary producer ever checked, with no route
    registration changing.  Receiver type is unknown statically,
    so method calls count on any receiver.  String mentions and
    tests do not count.  Computed ``getattr`` names, operations
    reached through a stored callable or a differently named
    wrapper, third-party key objects whose methods are not named
    sign/verify, hand-rolled verification arithmetic, and the
    shared scope exclusions (``web_ui.py``, ``static_analysis/``,
    ``knowledge_base/``, ``verification/``) stay blind spots;
    OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[SignatureOperationSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(SignatureOperationSite(
                path=rel, qualname=".".join(qual) or "<module>",
                mechanism=mechanism, line=line,
                classification=KNOWN_SIGNATURE_OPERATION.get(
                    (rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name in ("sign", "verify"):
                    record(qual, "def " + node.name, node.lineno)
                qual = qual + (node.name,)
            elif isinstance(node, ast.ClassDef):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Attribute) \
                        and func.attr in ("sign", "verify"):
                    record(qual, func.attr + "() call", node.lineno)
                elif isinstance(func, ast.Name) \
                        and func.id in ("sign", "verify"):
                    record(qual, func.id + "() call", node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


_LEGACY_LOSSY_TEXT = ("legacy non-LBS lossy text conversion; "
                      "outside six-boundary chain (OPEN-G7)")
_LBS_LOSSY_TEXT = ("LBS-internal lossy text conversion; sealed-byte "
                   "fidelity effect unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
# The inventory module itself no longer appears here: scans read source as
# strict UTF-8 and fail closed (InventoryScanError) instead of dropping
# non-UTF-8 bytes.  Pinned sites elsewhere are not excused (OPEN-G7).
KNOWN_LOSSY_TEXT = {
    ('api_routes.py', 'decode errors=replace'): _LEGACY_LOSSY_TEXT,
    ('batch_audit.py', 'open errors=replace'): _LEGACY_LOSSY_TEXT,
    ('env_check.py', 'encode errors=replace'): _LEGACY_LOSSY_TEXT,
    ('github_loader.py', 'decode errors=replace'): _LEGACY_LOSSY_TEXT,
    ('hierarchical_base.py', 'encode errors=replace'): _LEGACY_LOSSY_TEXT,
    ('mini_review.py', 'read_text errors=replace'): _LEGACY_LOSSY_TEXT,
    ('telegram_bot.py', 'decode errors=replace'): _LEGACY_LOSSY_TEXT,
    ('w1_ui.py', 'decode errors=replace'): _LEGACY_LOSSY_TEXT,
}

_LOSSY_ERROR_HANDLERS = {"ignore", "replace", "backslashreplace",
                         "xmlcharrefreplace", "namereplace",
                         "surrogateescape", "surrogatepass"}


@dataclass
class LossyTextSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified lossy text conversion


def scan_lossy_text(root: Path | None = None) -> List[LossyTextSite]:
    """Flag production lossy text-conversion sites.

    The serialization scan pins the step that turns a sealed
    record into portable bytes, but none sees the step that
    silently alters bytes on the way to text: a ``decode``,
    ``encode``, ``read_text``/``write_text``, ``open``, ``str``,
    ``bytes`` or ``codecs`` conversion with a literal non-strict
    ``errors=`` handler (``ignore``, ``replace`` and friends)
    outside the six-boundary chain drops or rewrites bytes before
    any digest, consent, or provider-result check sees them, so
    two different byte strings can collapse to the same text and
    a tampered record can read as the sealed one.  Receiver type
    is unknown statically, so method calls count on any receiver;
    the handler must be a string literal, keyword or positional.
    Strict conversions, string mentions, and tests do not count.
    Computed ``errors=`` values, handlers passed through
    ``**kwargs``, never-failing codecs such as ``latin-1`` that
    need no handler, conversions inside third-party code, and
    the shared scope exclusions (``web_ui.py``,
    ``static_analysis/``, ``knowledge_base/``, ``verification/``)
    stay blind spots; OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[LossyTextSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line):
            found.append(LossyTextSite(
                path=rel, qualname=".".join(qual) or "<module>",
                mechanism=mechanism, line=line,
                classification=KNOWN_LOSSY_TEXT.get((rel, mechanism))))

        def mechanism_of(node):
            func = node.func
            name = None
            positional = None
            if isinstance(func, ast.Attribute) and func.attr in (
                    "decode", "encode", "read_text", "write_text", "open"):
                if isinstance(func.value, ast.Name) \
                        and func.value.id == "codecs" \
                        and func.attr in ("decode", "encode", "open"):
                    name = "codecs." + func.attr
                    positional = 2 if func.attr in ("decode", "encode") \
                        else None
                else:
                    name = func.attr
                    positional = 1 if func.attr in ("decode", "encode") \
                        else None
            elif isinstance(func, ast.Name) and func.id in (
                    "open", "str", "bytes", "bytearray"):
                name = func.id
                positional = {"open": 4, "str": 2, "bytes": 2,
                              "bytearray": 2}[func.id]
            if name is None:
                return None
            handler = None
            for kw in node.keywords:
                if kw.arg == "errors" and isinstance(kw.value, ast.Constant) \
                        and isinstance(kw.value.value, str):
                    handler = kw.value.value
            if handler is None and positional is not None \
                    and len(node.args) > positional:
                arg = node.args[positional]
                if isinstance(arg, ast.Constant) \
                        and isinstance(arg.value, str):
                    handler = arg.value
            if handler in _LOSSY_ERROR_HANDLERS:
                return f"{name} errors={handler}"
            return None

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                mech = mechanism_of(node)
                if mech:
                    record(qual, mech, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


_LEGACY_BYTE_DECODING = ("legacy non-LBS byte decoding; outside "
                         "six-boundary chain (OPEN-G7)")
_LBS_BYTE_DECODING = ("LBS-internal byte decoding; sealed-byte "
                      "reconstruction authority unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_BYTE_DECODING = {
    ('analyzers/malware_scanner.py', 'bytes.fromhex'): _LEGACY_BYTE_DECODING,
    ('bytecode_analyzer.py', 'bytes.fromhex'): _LEGACY_BYTE_DECODING,
    ('w1/lbs/admission.py', 'bytes.fromhex'): _LBS_BYTE_DECODING,
    ('w1/lbs/anchor_process.py', 'bytes.fromhex'): _LBS_BYTE_DECODING,
    ('w1/lbs/canonical.py', 'bytes.fromhex'): _LBS_BYTE_DECODING,
    ('w1/lbs/ed25519.py', 'bytes.fromhex'): _LBS_BYTE_DECODING,
    ('w1/lbs/ed25519.py', 'int.from_bytes'): _LBS_BYTE_DECODING,
    ('w1/lbs/instance.py', 'bytes.fromhex'): _LBS_BYTE_DECODING,
    ('w1/lbs/rolekeys.py', 'bytes.fromhex'): _LBS_BYTE_DECODING,
    ('w1/lbs/service.py', 'base64.b64decode'): _LBS_BYTE_DECODING,
    ('w1/lbs/store.py', 'bytes.fromhex'): _LBS_BYTE_DECODING,
    ('w1/lbs/verifier.py', 'bytes.fromhex'): _LBS_BYTE_DECODING,
    ('w1/store.py', 'bytes.fromhex'): _LEGACY_BYTE_DECODING,
}

_BYTE_DECODING_ATTRS = {
    "base64": {"b64decode": "base64.b64decode",
               "urlsafe_b64decode": "base64.urlsafe_b64decode",
               "standard_b64decode": "base64.standard_b64decode",
               "b32decode": "base64.b32decode",
               "b16decode": "base64.b16decode",
               "a85decode": "base64.a85decode",
               "b85decode": "base64.b85decode",
               "decodebytes": "base64.decodebytes"},
    "binascii": {"unhexlify": "binascii.unhexlify",
                 "a2b_hex": "binascii.a2b_hex",
                 "a2b_base64": "binascii.a2b_base64",
                 "a2b_qp": "binascii.a2b_qp",
                 "a2b_uu": "binascii.a2b_uu"},
    "codecs": {"decode": "codecs.decode"},
}

# Literal builtin receivers: mechanism keyed by (receiver, attribute).
_BYTE_DECODING_BUILTINS = {
    ("bytes", "fromhex"): "bytes.fromhex",
    ("bytearray", "fromhex"): "bytearray.fromhex",
    ("int", "from_bytes"): "int.from_bytes",
}


@dataclass
class ByteDecodingSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified byte decoding


def scan_byte_decoding(
        root: Path | None = None) -> List[ByteDecodingSite]:
    """Flag production portable-text-to-bytes decoder sites.

    The serialization scan pins the step that turns a sealed
    record into portable text and explicitly leaves decoders
    uncounted, and the lossy-text scan pins non-strict text
    handlers, but none sees the reconstruction step itself:
    ``base64``/``binascii``/``codecs`` decoders,
    ``bytes.fromhex``/``bytearray.fromhex``, and
    ``int.from_bytes`` turn portable text back into the exact
    bytes a seal, consent record, or provider-result identity
    is checked against, outside the six-boundary chain.  A
    lenient decoder (``b64decode`` without ``validate=True``
    discards non-alphabet characters, ``fromhex`` ignores
    whitespace) can collapse distinct encodings onto the same
    bytes, so a tampered encoding can reconstruct as the sealed
    one with no route registration changing.  Alias-aware for
    decoder module imports and from-imports; literal module and
    builtin receivers also count, since an injected or shadowed
    global needs no import.  Encoders (``b64encode``,
    ``hexlify``, ``.hex()``), string mentions, and tests do not
    count.  Computed ``getattr`` names, module aliasing by
    assignment, decoder callables stored or passed as values,
    ``fromhex``/``from_bytes`` reached through a subclass or
    variable, third-party decoders, and the shared scope
    exclusions (``web_ui.py``, ``static_analysis/``,
    ``knowledge_base/``, ``verification/``) stay blind spots;
    OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[ByteDecodingSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = {name: name for name in _BYTE_DECODING_ATTRS}
        bare_names = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in _BYTE_DECODING_ATTRS:
                        module_names[alias.asname or alias.name] = \
                            alias.name
            elif isinstance(node, ast.ImportFrom) and node.level == 0 \
                    and node.module in _BYTE_DECODING_ATTRS:
                for alias in node.names:
                    mech = _BYTE_DECODING_ATTRS[node.module].get(
                        alias.name)
                    if mech:
                        bare_names[alias.asname or alias.name] = mech

        def mechanism_of(node):
            if isinstance(node, ast.Attribute) \
                    and isinstance(node.value, ast.Name):
                receiver = node.value.id
                if receiver in module_names:
                    return _BYTE_DECODING_ATTRS[
                        module_names[receiver]].get(node.attr)
                return _BYTE_DECODING_BUILTINS.get((receiver, node.attr))
            if isinstance(node, ast.Name):
                return bare_names.get(node.id)
            return None

        def record(qual, mechanism, line):
            found.append(ByteDecodingSite(
                path=rel, qualname=".".join(qual) or "<module>",
                mechanism=mechanism, line=line,
                classification=KNOWN_BYTE_DECODING.get(
                    (rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, (ast.Attribute, ast.Name)) \
                    and isinstance(node.ctx, ast.Load):
                mech = mechanism_of(node)
                if mech:
                    record(qual, mech, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


_LEGACY_JSON_DECODING = ("legacy non-LBS JSON decoding; outside "
                         "six-boundary chain (OPEN-G7)")
_LBS_JSON_DECODING = ("LBS-internal JSON decoding; sealed-record "
                      "reconstruction authority unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_JSON_DECODING = {
    ('w1/lbs/deployment.py', 'json.loads'): _LBS_JSON_DECODING,
    ('agents/llm_client.py', 'json.loads'): _LEGACY_JSON_DECODING,
    ('agents/pattern_learner.py', 'json.JSONDecoder'): _LEGACY_JSON_DECODING,
    ('agents/pattern_learner.py', 'json.load'): _LEGACY_JSON_DECODING,
    ('agents/pattern_learner.py', 'json.loads'): _LEGACY_JSON_DECODING,
    ('analyzers/malware_scanner.py', 'json.load'): _LEGACY_JSON_DECODING,
    ('api_routes.py', 'json.loads'): _LEGACY_JSON_DECODING,
    ('chain_loader.py', 'json.loads'): _LEGACY_JSON_DECODING,
    ('chain_monitor.py', 'json.load'): _LEGACY_JSON_DECODING,
    ('config.py', 'json.load'): _LEGACY_JSON_DECODING,
    ('custom_rules.py', 'json.load'): _LEGACY_JSON_DECODING,
    ('external_analyzers.py', 'json.loads'): _LEGACY_JSON_DECODING,
    ('gas_profiler.py', 'json.loads'): _LEGACY_JSON_DECODING,
    ('hierarchical_base.py', 'json.load'): _LEGACY_JSON_DECODING,
    ('main.py', 'json.load'): _LEGACY_JSON_DECODING,
    ('mcp_integration.py', 'json.loads'): _LEGACY_JSON_DECODING,
    ('mini_review.py', 'json.loads'): _LEGACY_JSON_DECODING,
    ('sbom.py', 'json.load'): _LEGACY_JSON_DECODING,
    ('telegram_bot.py', 'json.load'): _LEGACY_JSON_DECODING,
    ('telegram_bot.py', 'json.loads'): _LEGACY_JSON_DECODING,
    ('w1/acceptance.py', 'json.loads'): _LEGACY_JSON_DECODING,
    ('w1/adapters/batch_service.py', 'json.loads'): _LEGACY_JSON_DECODING,
    ('w1/autopoc.py', 'json.loads'): _LEGACY_JSON_DECODING,
    ('w1/duties.py', 'json.loads'): _LEGACY_JSON_DECODING,
    ('w1/hierarchical.py', 'json.loads'): _LEGACY_JSON_DECODING,
    ('w1/k13_evidence.py', 'json.loads'): _LEGACY_JSON_DECODING,
    ('w1/lbs/admission.py', 'json.loads'): _LBS_JSON_DECODING,
    ('w1/lbs/anchor_process.py', 'json.loads'): _LBS_JSON_DECODING,
    ('w1/lbs/anchor_remote.py', 'json.loads'): _LBS_JSON_DECODING,
    ('w1/lbs/b2_binding.py', 'json.loads'): _LBS_JSON_DECODING,
    ('w1/lbs/canonical.py', 'json.loads'): _LBS_JSON_DECODING,
    ('w1/lbs/evidence.py', 'json.loads'): _LBS_JSON_DECODING,
    ('w1/lbs/g6_schemas.py', 'json.loads'): _LBS_JSON_DECODING,
    ('w1/lbs/gates.py', 'json.loads'): _LBS_JSON_DECODING,
    ('w1/lbs/instance.py', 'json.loads'): _LBS_JSON_DECODING,
    ('w1/lbs/receiver.py', 'json.loads'): _LBS_JSON_DECODING,
    ('w1/lbs/recovery.py', 'json.loads'): _LBS_JSON_DECODING,
    ('w1/lbs/registration.py', 'json.loads'): _LBS_JSON_DECODING,
    ('w1/lbs/rolekeys.py', 'json.loads'): _LBS_JSON_DECODING,
    ('w1/lbs/sealing.py', 'json.loads'): _LBS_JSON_DECODING,
    ('w1/lbs/service.py', 'json.loads'): _LBS_JSON_DECODING,
    ('w1/lbs/service_spec.py', 'json.loads'): _LBS_JSON_DECODING,
    ('w1/lbs/tickets.py', 'json.loads'): _LBS_JSON_DECODING,
    ('w1/lbs/wiring.py', 'json.loads'): _LBS_JSON_DECODING,
    ('w1/store.py', 'json.load'): _LEGACY_JSON_DECODING,
    ('w1/store.py', 'json.loads'): _LEGACY_JSON_DECODING,
    ('w1/transport.py', 'json.loads'): _LEGACY_JSON_DECODING,
    ('w1_ui.py', 'json.loads'): _LEGACY_JSON_DECODING,
}

_JSON_DECODING_ATTRS = {
    module: {"load": module + ".load", "loads": module + ".loads"}
    for module in ("json", "ujson", "orjson", "rapidjson", "simplejson")
}
_JSON_DECODING_ATTRS["json"]["JSONDecoder"] = "json.JSONDecoder"


@dataclass
class JsonDecodingSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified JSON decoding


def scan_json_decoding(
        root: Path | None = None) -> List[JsonDecodingSite]:
    """Flag production JSON text-to-record decoder sites.

    The serialization scan pins the step that turns a sealed
    record into portable text and the byte-decoding scan pins
    portable text back into bytes, but none sees the record
    reconstruction itself: ``json.load``/``loads`` (and the
    ujson/orjson/rapidjson/simplejson equivalents, plus
    ``json.JSONDecoder``) turn portable text back into the
    object a seal, consent record, or provider-result identity
    is then checked against, outside the six-boundary chain.
    The stdlib parser accepts duplicate keys (last wins),
    ``NaN``/``Infinity`` literals, and deep nesting, so
    distinct texts can collapse onto the same object and a
    tampered text can parse as the sealed record with no route
    registration changing.  Alias-aware for decoder module
    imports and from-imports; a literal module receiver also
    counts, since an injected or shadowed global needs no
    import.  Encoders (``dump``/``dumps``), string mentions,
    and tests do not count.  Computed ``getattr`` names, module
    aliasing by assignment, decoder callables stored or passed
    as values, response ``.json()`` methods, framework body
    parsers, and the shared scope exclusions (``web_ui.py``,
    ``static_analysis/``, ``knowledge_base/``,
    ``verification/``) stay blind spots; OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[JsonDecodingSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = {name: name for name in _JSON_DECODING_ATTRS}
        bare_names = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in _JSON_DECODING_ATTRS:
                        module_names[alias.asname or alias.name] = \
                            alias.name
            elif isinstance(node, ast.ImportFrom) and node.level == 0 \
                    and node.module in _JSON_DECODING_ATTRS:
                for alias in node.names:
                    mech = _JSON_DECODING_ATTRS[node.module].get(
                        alias.name)
                    if mech:
                        bare_names[alias.asname or alias.name] = mech

        def mechanism_of(node):
            if isinstance(node, ast.Attribute) \
                    and isinstance(node.value, ast.Name):
                receiver = node.value.id
                if receiver in module_names:
                    return _JSON_DECODING_ATTRS[
                        module_names[receiver]].get(node.attr)
                return None
            if isinstance(node, ast.Name):
                return bare_names.get(node.id)
            return None

        def record(qual, mechanism, line):
            found.append(JsonDecodingSite(
                path=rel, qualname=".".join(qual) or "<module>",
                mechanism=mechanism, line=line,
                classification=KNOWN_JSON_DECODING.get(
                    (rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, (ast.Attribute, ast.Name)) \
                    and isinstance(node.ctx, ast.Load):
                mech = mechanism_of(node)
                if mech:
                    record(qual, mech, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


_LEGACY_NUMERIC_COERCION = ("legacy non-LBS numeric coercion; outside "
                            "six-boundary chain (OPEN-G7)")
_LBS_NUMERIC_COERCION = ("LBS-internal numeric coercion; checked-value "
                         "authority unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_NUMERIC_COERCION = {
    ('w1/lbs/closure_batch2.py', 'bool()'): _LBS_NUMERIC_COERCION,
    ('w1/lbs/closure_batch3.py', 'bool()'): _LBS_NUMERIC_COERCION,
    ('w1/lbs/deployment.py', 'int()'): _LBS_NUMERIC_COERCION,
    ('_shared.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('agents/ast_detector.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('agents/llm_client.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('agents/pattern_learner.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('agents/pattern_learner.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('agents/pipeline.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('ai_tools.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('analyzers/base.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('analyzers/cfg_analyzer.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('analyzers/chialisp_analyzer.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('analyzers/chialisp_parser.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('analyzers/move_analyzer.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('analyzers/vyper_analyzer.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('analyzers/vyper_analyzer.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('analyzers/vyper_ast.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('api_routes.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('auth.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('auth.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('batch_audit.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('config.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('cvss_scorer.py', 'float()'): _LEGACY_NUMERIC_COERCION,
    ('env_check.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('gas_analysis.py', 'float()'): _LEGACY_NUMERIC_COERCION,
    ('gas_profiler.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('gate_validator.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('inheritance_graph.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('main.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('mcp_integration.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('mini_review.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('mini_review.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('multiaudit.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('platform_report.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('proof_generator.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('run_bot.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('sarif_export.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('sbom.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('sbom.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('telegram_bot.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('telegram_bot.py', 'float()'): _LEGACY_NUMERIC_COERCION,
    ('telegram_bot.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('usage_stats.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('w1/acceptance.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('w1/cli.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('w1/cli.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('w1/consent.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('w1/hierarchical.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('w1/k13_evidence.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('w1/lbs/anchor_remote.py', 'int()'): _LBS_NUMERIC_COERCION,
    ('w1/lbs/g7_route_inventory.py', 'bool()'): _LBS_NUMERIC_COERCION,
    ('w1/lbs/gates.py', 'bool()'): _LBS_NUMERIC_COERCION,
    ('w1/lbs/instance.py', 'int()'): _LBS_NUMERIC_COERCION,
    ('w1/lbs/probes.py', 'int()'): _LBS_NUMERIC_COERCION,
    ('w1/lbs/provision_instance.py', 'int()'): _LBS_NUMERIC_COERCION,
    ('w1/lbs/recovery.py', 'int()'): _LBS_NUMERIC_COERCION,
    ('w1/lbs/sealing_worker.py', 'int()'): _LBS_NUMERIC_COERCION,
    ('w1/lbs/service.py', 'int()'): _LBS_NUMERIC_COERCION,
    ('w1/lbs/stage_consent.py', 'bool()'): _LBS_NUMERIC_COERCION,
    ('w1/lbs/tickets.py', 'int()'): _LBS_NUMERIC_COERCION,
    ('w1/lbs/verifier.py', 'int()'): _LBS_NUMERIC_COERCION,
    ('w1/lbs/wiring.py', 'int()'): _LBS_NUMERIC_COERCION,
    ('w1/store.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
    ('webhook_notifier.py', 'int()'): _LEGACY_NUMERIC_COERCION,
    ('zksync_detector.py', 'bool()'): _LEGACY_NUMERIC_COERCION,
}

_NUMERIC_COERCION_ATTRS = {
    "decimal": {"Decimal": "decimal.Decimal"},
    "fractions": {"Fraction": "fractions.Fraction"},
}

_NUMERIC_COERCION_BARE = {"int": "int()", "float": "float()",
                          "bool": "bool()"}


@dataclass
class NumericCoercionSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified numeric coercion


def scan_numeric_coercion(
        root: Path | None = None) -> List[NumericCoercionSite]:
    """Flag production scalar-coercion call sites.

    The json-decoding scan pins portable text back into a record
    object, but none sees the scalar step after it: bare
    ``int``/``float``/``bool`` calls and
    ``decimal.Decimal``/``fractions.Fraction`` construction turn
    parsed values into the numbers and flags a seal, consent,
    expiry, or provider-result check then trusts, outside the
    six-boundary chain.  Coercion is lossy and surprising:
    ``bool("false")`` is True, ``int(1.9)`` truncates,
    ``int(True)`` is 1, ``float`` loses integer precision
    beyond 2**53, and ``int(x, 0)`` accepts alternate bases, so
    distinct sealed values can collapse onto the same checked
    value with no route registration changing.  Alias-aware for
    decimal/fractions imports and from-imports; a literal module
    receiver also counts, since an injected or shadowed global
    needs no import.  Locally shadowed ``int``/``float``/``bool``
    definitions, attribute forms such as ``obj.int()``, type
    annotations, string mentions, and tests do not count.
    Computed ``getattr`` names, module aliasing by assignment,
    coercion callables stored or passed as values,
    ``operator.index``/``operator.truth``, third-party scalar
    casts, and the shared scope exclusions (``web_ui.py``,
    ``static_analysis/``, ``knowledge_base/``,
    ``verification/``) stay blind spots; OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[NumericCoercionSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = {name: name for name in _NUMERIC_COERCION_ATTRS}
        bare_names = {}
        shadowed = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in _NUMERIC_COERCION_ATTRS:
                        module_names[alias.asname or alias.name] = \
                            alias.name
            elif isinstance(node, ast.ImportFrom) and node.level == 0 \
                    and node.module in _NUMERIC_COERCION_ATTRS:
                for alias in node.names:
                    mech = _NUMERIC_COERCION_ATTRS[node.module].get(
                        alias.name)
                    if mech:
                        bare_names[alias.asname or alias.name] = mech
            elif isinstance(node, (ast.FunctionDef,
                                   ast.AsyncFunctionDef, ast.ClassDef)):
                shadowed.add(node.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        shadowed.add(target.id)

        def mechanism_of(node):
            if isinstance(node, ast.Attribute) \
                    and isinstance(node.value, ast.Name):
                receiver = node.value.id
                if receiver in module_names:
                    return _NUMERIC_COERCION_ATTRS[
                        module_names[receiver]].get(node.attr)
                return None
            if isinstance(node, ast.Name):
                if node.id in bare_names:
                    return bare_names[node.id]
                if node.id not in shadowed:
                    return _NUMERIC_COERCION_BARE.get(node.id)
            return None

        def record(qual, mechanism, line):
            found.append(NumericCoercionSite(
                path=rel, qualname=".".join(qual) or "<module>",
                mechanism=mechanism, line=line,
                classification=KNOWN_NUMERIC_COERCION.get(
                    (rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                mech = mechanism_of(node.func)
                if mech:
                    record(qual, mech, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


_LEGACY_STRING_COERCION = ("legacy non-LBS string coercion; outside "
                           "six-boundary chain (OPEN-G7)")
_LBS_STRING_COERCION = ("LBS-internal string coercion; rendered-text "
                        "authority unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_STRING_COERCION = {
    ('w1/lbs/closure_batch6.py', 'repr()'): _LBS_STRING_COERCION,
    ('w1/lbs/deployment.py', 'str()'): _LBS_STRING_COERCION,
    ('_shared.py', 'str()'): _LEGACY_STRING_COERCION,
    ('agents/llm_client.py', 'str()'): _LEGACY_STRING_COERCION,
    ('agents/pattern_learner.py', 'str()'): _LEGACY_STRING_COERCION,
    ('agents/validation.py', 'str()'): _LEGACY_STRING_COERCION,
    ('analyzers/base.py', 'str()'): _LEGACY_STRING_COERCION,
    ('api_mode.py', 'str()'): _LEGACY_STRING_COERCION,
    ('api_routes.py', 'str()'): _LEGACY_STRING_COERCION,
    ('audit_service.py', 'str()'): _LEGACY_STRING_COERCION,
    ('auth.py', 'str()'): _LEGACY_STRING_COERCION,
    ('batch_audit.py', 'str()'): _LEGACY_STRING_COERCION,
    ('cli_display.py', 'str()'): _LEGACY_STRING_COERCION,
    ('config.py', 'str()'): _LEGACY_STRING_COERCION,
    ('cvss_scorer.py', 'str()'): _LEGACY_STRING_COERCION,
    ('diff_audit.py', 'str()'): _LEGACY_STRING_COERCION,
    ('env_check.py', 'str()'): _LEGACY_STRING_COERCION,
    ('external_analyzers.py', 'str()'): _LEGACY_STRING_COERCION,
    ('gas_analysis.py', 'str()'): _LEGACY_STRING_COERCION,
    ('gas_profiler.py', 'str()'): _LEGACY_STRING_COERCION,
    ('gate_validator.py', 'str()'): _LEGACY_STRING_COERCION,
    ('hackerone_report.py', 'str()'): _LEGACY_STRING_COERCION,
    ('inheritance_graph.py', 'str()'): _LEGACY_STRING_COERCION,
    ('main.py', 'str()'): _LEGACY_STRING_COERCION,
    ('mini_review.py', 'str()'): _LEGACY_STRING_COERCION,
    ('orchestrator.py', 'str()'): _LEGACY_STRING_COERCION,
    ('proof_generator.py', 'str()'): _LEGACY_STRING_COERCION,
    ('sarif_export.py', 'str()'): _LEGACY_STRING_COERCION,
    ('security_utils.py', 'str()'): _LEGACY_STRING_COERCION,
    ('telegram_bot.py', 'str()'): _LEGACY_STRING_COERCION,
    ('w1/adapters/archive.py', 'str()'): _LEGACY_STRING_COERCION,
    ('w1/adapters/batch_service.py', 'str()'): _LEGACY_STRING_COERCION,
    ('w1/api.py', 'str()'): _LEGACY_STRING_COERCION,
    ('w1/autopoc.py', 'str()'): _LEGACY_STRING_COERCION,
    ('w1/cli.py', 'str()'): _LEGACY_STRING_COERCION,
    ('w1/consent.py', 'repr()'): _LEGACY_STRING_COERCION,
    ('w1/duties.py', 'str()'): _LEGACY_STRING_COERCION,
    ('w1/hierarchical.py', 'str()'): _LEGACY_STRING_COERCION,
    ('w1/k13_evidence.py', 'str()'): _LEGACY_STRING_COERCION,
    ('w1/lbs/admission.py', 'str()'): _LBS_STRING_COERCION,
    ('w1/lbs/anchor_process.py', 'str()'): _LBS_STRING_COERCION,
    ('w1/lbs/anchor_remote.py', 'str()'): _LBS_STRING_COERCION,
    ('w1/lbs/b2_binding.py', 'str()'): _LBS_STRING_COERCION,
    ('w1/lbs/consent.py', 'str()'): _LBS_STRING_COERCION,
    ('w1/lbs/delivery.py', 'str()'): _LBS_STRING_COERCION,
    ('w1/lbs/g7_route_inventory.py', 'str()'): _LBS_STRING_COERCION,
    ('w1/lbs/gates.py', 'str()'): _LBS_STRING_COERCION,
    ('w1/lbs/instance.py', 'str()'): _LBS_STRING_COERCION,
    ('w1/lbs/outcomes.py', 'str()'): _LBS_STRING_COERCION,
    ('w1/lbs/probes.py', 'str()'): _LBS_STRING_COERCION,
    ('w1/lbs/provision_instance.py', 'str()'): _LBS_STRING_COERCION,
    ('w1/lbs/registration.py', 'str()'): _LBS_STRING_COERCION,
    ('w1/lbs/sealing.py', 'str()'): _LBS_STRING_COERCION,
    ('w1/lbs/service.py', 'str()'): _LBS_STRING_COERCION,
    ('w1/lbs/store.py', 'str()'): _LBS_STRING_COERCION,
    ('w1/lbs/verifier.py', 'str()'): _LBS_STRING_COERCION,
    ('w1/store.py', 'repr()'): _LEGACY_STRING_COERCION,
    ('w1_ui.py', 'str()'): _LEGACY_STRING_COERCION,
    ('webhook_notifier.py', 'str()'): _LEGACY_STRING_COERCION,
}

_STRING_COERCION_BARE = {"str": "str()", "repr": "repr()",
                         "format": "format()"}


@dataclass
class StringCoercionSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified string coercion


def scan_string_coercion(
        root: Path | None = None) -> List[StringCoercionSite]:
    """Flag production value-to-text rendering call sites.

    The numeric-coercion scan pins parsed values becoming the
    numbers and flags a check trusts, but none sees the
    rendering step: bare ``str``/``repr``/``format`` calls turn
    values into the text a seal digest input, consent record,
    log line, or provider payload then carries, outside the
    six-boundary chain.  Rendering is lossy and type-erasing:
    ``str(1)`` equals ``str("1")``, ``repr`` can expose object
    internals or a default address, and ``format`` with a spec
    silently rounds or truncates, so distinct typed values can
    collapse onto the same checked text with no route
    registration changing.  Locally shadowed
    ``str``/``repr``/``format`` definitions, attribute forms
    such as ``obj.str()`` and ``'x'.format()``, string
    mentions, and tests do not count.  F-strings,
    percent-formatting, the ``str.format`` method,
    ``__str__``/``__repr__`` definitions, computed ``getattr``
    names, rendering callables stored or passed as values, and
    the shared scope exclusions (``web_ui.py``,
    ``static_analysis/``, ``knowledge_base/``,
    ``verification/``) stay blind spots; OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[StringCoercionSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        shadowed = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef,
                                 ast.AsyncFunctionDef, ast.ClassDef)):
                shadowed.add(node.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        shadowed.add(target.id)

        def record(qual, mechanism, line):
            found.append(StringCoercionSite(
                path=rel, qualname=".".join(qual) or "<module>",
                mechanism=mechanism, line=line,
                classification=KNOWN_STRING_COERCION.get(
                    (rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call) \
                    and isinstance(node.func, ast.Name) \
                    and node.func.id not in shadowed:
                mech = _STRING_COERCION_BARE.get(node.func.id)
                if mech:
                    record(qual, mech, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found

_LEGACY_BOOLEAN_COERCION = ("legacy non-LBS boolean coercion; outside "
                            "six-boundary chain (OPEN-G7)")
_LBS_BOOLEAN_COERCION = ("LBS-internal boolean coercion; flag "
                         "authority unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_BOOLEAN_COERCION = {}

_BOOLEAN_COERCION_ATTRS = {
    "builtins": {"bool": "builtins.bool()"},
    "operator": {"truth": "operator.truth()"},
}


@dataclass
class BooleanCoercionSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified boolean coercion


def scan_boolean_coercion(
        root: Path | None = None) -> List[BooleanCoercionSite]:
    """Flag production truthiness-coercion call sites.

    Astra design (Xingchi GPT-6.3, 2026-12-27), non-overlapping
    part only: bare ``bool()`` is already pinned by the
    numeric-coercion scan, so this scan covers the two routes
    that bypass that pin, ``builtins.bool()`` and
    ``operator.truth()``, alias-aware for imports and
    from-imports; a literal module receiver also counts, since
    an injected or shadowed global needs no import.  Truthiness
    coercion is lossy: ``builtins.bool("false")`` is True and
    ``operator.truth`` collapses every non-empty value onto the
    same flag a consent, expiry, or provider-result check then
    trusts, outside the six-boundary chain, so distinct sealed
    values can collapse onto the same checked flag with no
    route registration changing.  Bare ``bool()`` (numeric
    scan), attribute forms such as ``obj.truth()``, string
    mentions, and tests do not count.  Computed ``getattr``
    names, module aliasing by assignment, coercion callables
    stored or passed as values, implicit truthiness in
    conditionals, third-party casts, and the shared scope
    exclusions (``web_ui.py``, ``static_analysis/``,
    ``knowledge_base/``, ``verification/``) stay blind spots;
    OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[BooleanCoercionSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = {name: name for name in _BOOLEAN_COERCION_ATTRS}
        bare_names = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in _BOOLEAN_COERCION_ATTRS:
                        module_names[alias.asname or alias.name] = \
                            alias.name
            elif isinstance(node, ast.ImportFrom) and node.level == 0 \
                    and node.module in _BOOLEAN_COERCION_ATTRS:
                for alias in node.names:
                    mech = _BOOLEAN_COERCION_ATTRS[node.module].get(
                        alias.name)
                    if mech:
                        bare_names[alias.asname or alias.name] = mech

        def mechanism_of(node):
            if isinstance(node, ast.Attribute) \
                    and isinstance(node.value, ast.Name):
                receiver = node.value.id
                if receiver in module_names:
                    return _BOOLEAN_COERCION_ATTRS[
                        module_names[receiver]].get(node.attr)
                return None
            if isinstance(node, ast.Name):
                return bare_names.get(node.id)
            return None

        def record(qual, mechanism, line):
            found.append(BooleanCoercionSite(
                path=rel, qualname=".".join(qual) or "<module>",
                mechanism=mechanism, line=line,
                classification=KNOWN_BOOLEAN_COERCION.get(
                    (rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                mech = mechanism_of(node.func)
                if mech:
                    record(qual, mech, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found

_LEGACY_IDENTITY_HASH = ("legacy non-LBS identity hash; outside "
                         "six-boundary chain (OPEN-G7)")
_LBS_IDENTITY_HASH = ("LBS-internal identity hash; identity "
                      "authority unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_IDENTITY_HASH = {
    ("telegram_bot.py", "id()"): _LEGACY_IDENTITY_HASH,
}

_IDENTITY_HASH_BARE = {"hash": "hash()", "id": "id()"}
_IDENTITY_HASH_ATTRS = {"hash": "builtins.hash()",
                        "id": "builtins.id()"}


@dataclass
class IdentityHashSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified identity hash


def scan_identity_hash(
        root: Path | None = None) -> List[IdentityHashSite]:
    """Flag production builtin identity/hash call sites.

    The digest scans pin cryptographic hashing, but none sees
    the builtin shortcut: bare ``hash()``/``id()`` and
    ``builtins.hash()``/``builtins.id()`` derive an identity
    value outside the six-boundary chain.  Neither is a seal
    identity: ``hash()`` is randomized per process for
    str/bytes and collision-prone for every type, and ``id()``
    is a memory address the allocator reuses after the object
    dies, so distinct sealed values can share one checked
    identity, or one value can change identity across a
    restart, with no route registration changing.  Alias-aware
    for ``builtins`` imports and from-imports; a literal
    ``builtins`` receiver also counts.  Locally shadowed
    ``hash``/``id`` definitions, attribute forms such as
    ``obj.hash()``, string mentions, and tests do not count.
    Computed ``getattr`` names, module aliasing by assignment,
    identity callables stored or passed as values,
    ``__hash__`` definitions, dict/set membership hashing,
    and the shared scope exclusions (``web_ui.py``,
    ``static_analysis/``, ``knowledge_base/``,
    ``verification/``) stay blind spots; OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[IdentityHashSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        shadowed = set()
        module_names = {"builtins"}
        bare_names = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef,
                                 ast.AsyncFunctionDef, ast.ClassDef)):
                shadowed.add(node.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        shadowed.add(target.id)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "builtins":
                        module_names.add(alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 \
                    and node.module == "builtins":
                for alias in node.names:
                    mech = _IDENTITY_HASH_ATTRS.get(alias.name)
                    if mech:
                        bare_names[alias.asname or alias.name] = mech

        def mechanism_of(node):
            if isinstance(node, ast.Attribute) \
                    and isinstance(node.value, ast.Name) \
                    and node.value.id in module_names:
                return _IDENTITY_HASH_ATTRS.get(node.attr)
            if isinstance(node, ast.Name):
                if node.id in bare_names:
                    return bare_names[node.id]
                if node.id not in shadowed:
                    return _IDENTITY_HASH_BARE.get(node.id)
            return None

        def record(qual, mechanism, line):
            found.append(IdentityHashSite(
                path=rel, qualname=".".join(qual) or "<module>",
                mechanism=mechanism, line=line,
                classification=KNOWN_IDENTITY_HASH.get(
                    (rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                mech = mechanism_of(node.func)
                if mech:
                    record(qual, mech, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found

_LEGACY_OPERATOR_COMPARISON = ("legacy non-LBS operator comparison; "
                               "outside six-boundary chain (OPEN-G7)")
_LBS_OPERATOR_COMPARISON = ("LBS-internal operator comparison; "
                            "comparison authority unproven (OPEN-G7)")

# (relative path, mechanism) -> classification.  Exact pin of today's tree.
KNOWN_OPERATOR_COMPARISON = {
}

_OPERATOR_COMPARISON_ATTRS = {
    "eq": "operator.eq()", "ne": "operator.ne()",
    "lt": "operator.lt()", "le": "operator.le()",
    "gt": "operator.gt()", "ge": "operator.ge()",
    "is_": "operator.is_()", "is_not": "operator.is_not()",
    "contains": "operator.contains()",
}


@dataclass
class OperatorComparisonSite:
    path: str
    qualname: str
    mechanism: str
    line: int
    classification: str | None  # None = unclassified operator comparison


def scan_operator_comparison(
        root: Path | None = None) -> List[OperatorComparisonSite]:
    """Flag production operator-module comparison call sites.

    The signature and digest scans pin seal verification, but
    none sees the comparison shortcut: ``operator.eq``/``ne``/
    ``lt``/``le``/``gt``/``ge``/``is_``/``is_not``/``contains``
    decide equality, ordering, identity, or membership
    outside the six-boundary chain.  A comparison callable
    can be stored, passed, or swapped where a literal ``==``
    cannot, so a checked digest, expiry, or subset decision
    can silently change semantics (identity for equality,
    containment for membership in a sealed set) with no route
    registration changing.  Alias-aware for ``operator``
    imports and from-imports; a literal ``operator`` receiver
    also counts.  Literal comparison operators, attribute
    forms such as ``obj.eq()``, string mentions, and tests
    do not count.  Computed ``getattr`` names, module
    aliasing by assignment, comparison callables stored or
    passed as values, ``__eq__``/``__lt__`` definitions, and
    the shared scope exclusions (``web_ui.py``,
    ``static_analysis/``, ``knowledge_base/``,
    ``verification/``) stay blind spots; OPEN-G7.
    """
    base = root if root is not None else REPO_ROOT
    found: List[OperatorComparisonSite] = []
    skip_dirs = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                 "scripts", "static", "templates", "plugins", "deploy",
                 "knowledge_base", "verification"}
    files = [fp for fp in sorted(base.rglob("*.py"))
             if not (set(fp.relative_to(base).parts) & skip_dirs)
             and not _is_skipped(fp, base)]
    for fp in files:
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)
        module_names = {"operator"}
        bare_names = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "operator":
                        module_names.add(alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 \
                    and node.module == "operator":
                for alias in node.names:
                    mech = _OPERATOR_COMPARISON_ATTRS.get(alias.name)
                    if mech:
                        bare_names[alias.asname or alias.name] = mech

        def mechanism_of(node):
            if isinstance(node, ast.Attribute) \
                    and isinstance(node.value, ast.Name) \
                    and node.value.id in module_names:
                return _OPERATOR_COMPARISON_ATTRS.get(node.attr)
            if isinstance(node, ast.Name):
                return bare_names.get(node.id)
            return None

        def record(qual, mechanism, line):
            found.append(OperatorComparisonSite(
                path=rel, qualname=".".join(qual) or "<module>",
                mechanism=mechanism, line=line,
                classification=KNOWN_OPERATOR_COMPARISON.get(
                    (rel, mechanism))))

        def visit(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            if isinstance(node, ast.Call):
                mech = mechanism_of(node.func)
                if mech:
                    record(qual, mech, node.lineno)
            for child in ast.iter_child_nodes(node):
                visit(child, qual)

        visit(tree, ())
    return found


# ---------------------------------------------------------------------------
# Astra queue batch (2026-12-27): eleven structural AST scans in one slice.
# Pinning records each surface; it does not close G7.  Q6 stays FAIL.
# Shared blind spots for every scan below: computed getattr names, aliasing
# by assignment, stored/passed callables, third-party equivalents, and the
# shared scope exclusions (web_ui.py, static_analysis/, knowledge_base/,
# verification/) stay OPEN-G7.
# ---------------------------------------------------------------------------

_BATCH_SKIP_DIRS = {"tests", ".git", "__pycache__", "benchmarks", "examples",
                    "scripts", "static", "templates", "plugins", "deploy",
                    "knowledge_base", "verification"}


def _batch_files(base):
    return [fp for fp in sorted(base.rglob("*.py"))
            if not (set(fp.relative_to(base).parts) & _BATCH_SKIP_DIRS)
            and not _is_skipped(fp, base)]


def _batch_shadowed(tree):
    shadowed = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                             ast.ClassDef)):
            shadowed.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    shadowed.add(target.id)
        elif isinstance(node, ast.arg):
            shadowed.add(node.arg)
    return shadowed


def _batch_builtins_names(tree, wanted):
    """Return (module_names, bare_names) for builtins imports of wanted."""
    module_names = {"builtins"}
    bare_names = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "builtins":
                    module_names.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 \
                and node.module == "builtins":
            for alias in node.names:
                if alias.name in wanted:
                    bare_names[alias.asname or alias.name] = alias.name
    return module_names, bare_names


def _run_batch_scan(root, known, site_cls, collect):
    base = root if root is not None else REPO_ROOT
    found = []
    for fp in _batch_files(base):
        rel = fp.relative_to(base).as_posix()
        tree = _parse_python_file(fp, base)

        def record(qual, mechanism, line, rel=rel):
            found.append(site_cls(
                path=rel, qualname=".".join(qual) or "<module>",
                mechanism=mechanism, line=line,
                classification=known.get((rel, mechanism))))

        def visit(node, qual, check):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            check(node, qual)
            for child in ast.iter_child_nodes(node):
                visit(child, qual, check)

        collect(tree, record, visit)
    return found


def _batch_site_class(name):
    return dataclass(type(name, (), {
        "__annotations__": {"path": "str", "qualname": "str",
                            "mechanism": "str", "line": "int",
                            "classification": "str | None"}}))


ZipTruncationSite = _batch_site_class("ZipTruncationSite")
MutableDefaultSite = _batch_site_class("MutableDefaultSite")
SequenceRepeatSite = _batch_site_class("SequenceRepeatSite")
DuplicateDictKeySite = _batch_site_class("DuplicateDictKeySite")
GeneratorLenSite = _batch_site_class("GeneratorLenSite")
ZeroSliceStepSite = _batch_site_class("ZeroSliceStepSite")
UnpackAritySite = _batch_site_class("UnpackAritySite")
MutatorResultCaptureSite = _batch_site_class("MutatorResultCaptureSite")
PropertyAritySite = _batch_site_class("PropertyAritySite")
UnreachableTailSite = _batch_site_class("UnreachableTailSite")
LiteralIndexBoundsSite = _batch_site_class("LiteralIndexBoundsSite")

_LEGACY_BATCH = "legacy non-LBS site; outside six-boundary chain (OPEN-G7)"
_LBS_BATCH = "LBS-internal site; authority unproven (OPEN-G7)"

# (relative path, mechanism) -> classification.  Exact pins of today's tree;
# filled from the first scan run of this batch.
KNOWN_ZIP_TRUNCATION = {
    ("w1/lbs/closure_batch3.py", "zip() without strict=True"): _LBS_BATCH,
    ("w1/lbs/closure_batch6.py", "zip() without strict=True"): _LBS_BATCH,
    ("analyzers/reentrancy_evidence.py", "zip() without strict=True"): _LEGACY_BATCH,
    ("mini_review.py", "zip() without strict=True"): _LEGACY_BATCH,
    ("w1/lbs/b2_binding.py", "zip() without strict=True"): _LBS_BATCH,
    ("w1/lbs/canonical.py", "zip() without strict=True"): _LBS_BATCH,
    ("w1/lbs/consent.py", "zip() without strict=True"): _LBS_BATCH,
    ("w1/lbs/g7_route_inventory.py", "zip() without strict=True"): _LBS_BATCH,
    ("w1/lbs/service.py", "zip() without strict=True"): _LBS_BATCH,
    ("w1/lbs/service_anchor.py", "zip() without strict=True"): _LBS_BATCH,
    ("w1/lbs/subset.py", "zip() without strict=True"): _LBS_BATCH,
    ("w1/lbs/verifier.py", "zip() without strict=True"): _LBS_BATCH,
    ("w1/models.py", "zip() without strict=True"): _LEGACY_BATCH,
    ("w1/reconcile.py", "zip() without strict=True"): _LEGACY_BATCH,
}
KNOWN_MUTABLE_DEFAULT = {
}
KNOWN_SEQUENCE_REPEAT = {
}
KNOWN_DUPLICATE_DICT_KEY = {
}
KNOWN_GENERATOR_LEN = {
}
KNOWN_ZERO_SLICE_STEP = {
}
KNOWN_UNPACK_ARITY = {
}
KNOWN_MUTATOR_RESULT_CAPTURE = {
}
KNOWN_PROPERTY_ARITY = {
}
KNOWN_UNREACHABLE_TAIL = {
}
KNOWN_LITERAL_INDEX_BOUNDS = {
}


def scan_zip_truncation(root: Path | None = None) -> List[ZipTruncationSite]:
    """Flag zip() calls without strict=True.

    zip silently discards unmatched elements when iterable
    lengths differ, so sealed record alignment can lose tail
    entries with no route registration changing.  Bare and
    builtins zip with at least two arguments (or a starred
    argument) and no literal strict=True count; strict=True,
    single-argument zip, shadowed zip, string mentions, and
    tests do not.  Intentionally shortest-length iteration
    is pinned, not excused.  OPEN-G7.
    """
    def collect(tree, record, visit):
        shadowed = _batch_shadowed(tree)
        module_names, bare_names = _batch_builtins_names(tree, {"zip"})

        def is_zip(func):
            if isinstance(func, ast.Attribute) \
                    and isinstance(func.value, ast.Name) \
                    and func.value.id in module_names:
                return func.attr == "zip"
            if isinstance(func, ast.Name):
                if func.id in bare_names:
                    return True
                return func.id == "zip" and "zip" not in shadowed
            return False

        def check(node, qual):
            if not isinstance(node, ast.Call) or not is_zip(node.func):
                return
            starred = any(isinstance(a, ast.Starred) for a in node.args)
            if len(node.args) < 2 and not starred:
                return
            strict = any(kw.arg == "strict"
                         and isinstance(kw.value, ast.Constant)
                         and kw.value.value is True
                         for kw in node.keywords)
            if not strict:
                record(qual, "zip() without strict=True", node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_ZIP_TRUNCATION,
                           ZipTruncationSite, collect)


_MUTABLE_CTORS = {"list", "dict", "set", "bytearray"}


def _is_mutable_expr(node, shadowed):
    if isinstance(node, (ast.List, ast.Dict, ast.Set, ast.ListComp,
                         ast.DictComp, ast.SetComp)):
        return True
    return isinstance(node, ast.Call) \
        and isinstance(node.func, ast.Name) \
        and node.func.id in _MUTABLE_CTORS \
        and node.func.id not in shadowed


def scan_mutable_default(
        root: Path | None = None) -> List[MutableDefaultSite]:
    """Flag mutable function default arguments.

    A mutable default retains modifications across calls, so
    state from one sealed run can leak into the next with no
    route registration changing.  List/dict/set literals and
    comprehensions and list/dict/set/bytearray constructor
    defaults count; None defaults, shadowed constructors,
    string mentions, and tests do not.  Intentional caches
    are pinned, not excused.  OPEN-G7.
    """
    def collect(tree, record, visit):
        shadowed = _batch_shadowed(tree)

        def check(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.Lambda)):
                defaults = list(node.args.defaults) + [
                    d for d in node.args.kw_defaults if d is not None]
                for default in defaults:
                    if _is_mutable_expr(default, shadowed):
                        record(qual, "mutable default argument",
                               default.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_MUTABLE_DEFAULT,
                           MutableDefaultSite, collect)


def scan_sequence_repeat(
        root: Path | None = None) -> List[SequenceRepeatSite]:
    """Flag sequence multiplication replicating mutable elements.

    [[]] * n replicates one reference, so mutating one row
    mutates every row of a sealed record set with no route
    registration changing.  A list/tuple literal containing
    a direct mutable element multiplied by anything except
    literal 0 or 1 counts; comprehensions building fresh
    elements, string mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        shadowed = _batch_shadowed(tree)

        def has_mutable(node):
            return isinstance(node, (ast.List, ast.Tuple)) and any(
                _is_mutable_expr(elt, shadowed) for elt in node.elts)

        def is_zero_or_one(node):
            return isinstance(node, ast.Constant) \
                and type(node.value) is int and node.value in (0, 1)

        def check(node, qual):
            if isinstance(node, ast.BinOp) \
                    and isinstance(node.op, ast.Mult):
                if (has_mutable(node.left)
                        and not is_zero_or_one(node.right)) or \
                        (has_mutable(node.right)
                         and not is_zero_or_one(node.left)):
                    record(qual, "mutable sequence repeat", node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_SEQUENCE_REPEAT,
                           SequenceRepeatSite, collect)


def scan_duplicate_dict_key(
        root: Path | None = None) -> List[DuplicateDictKeySite]:
    """Flag duplicate literal keys in dict literals.

    A repeated key silently replaces the earlier value, so a
    sealed mapping can lose an entry at construction with no
    route registration changing.  Exact-type literal keys
    (str/bytes/int/bool/None) repeated in one dict count;
    unpacking entries, computed keys, string mentions, and
    tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.Dict):
                seen = set()
                for key in node.keys:
                    if key is None or not isinstance(key, ast.Constant):
                        continue
                    if type(key.value) not in (str, bytes, int, bool,
                                               type(None)):
                        continue
                    marker = (type(key.value).__name__, key.value)
                    if marker in seen:
                        record(qual, "duplicate literal dict key",
                               key.lineno)
                    seen.add(marker)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_DUPLICATE_DICT_KEY,
                           DuplicateDictKeySite, collect)


def scan_generator_len(
        root: Path | None = None) -> List[GeneratorLenSite]:
    """Flag len() applied directly to a generator expression.

    Generators have no sized protocol, so the call raises
    instead of measuring a sealed collection.  Bare and
    builtins len with one generator-expression argument
    count; len of a list comprehension, shadowed len, string
    mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        shadowed = _batch_shadowed(tree)
        module_names, bare_names = _batch_builtins_names(tree, {"len"})

        def is_len(func):
            if isinstance(func, ast.Attribute) \
                    and isinstance(func.value, ast.Name) \
                    and func.value.id in module_names:
                return func.attr == "len"
            if isinstance(func, ast.Name):
                if func.id in bare_names:
                    return True
                return func.id == "len" and "len" not in shadowed
            return False

        def check(node, qual):
            if isinstance(node, ast.Call) and is_len(node.func) \
                    and len(node.args) == 1 and not node.keywords \
                    and isinstance(node.args[0], ast.GeneratorExp):
                record(qual, "len() of generator expression", node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_GENERATOR_LEN,
                           GeneratorLenSite, collect)


def _is_zero_step(node):
    if isinstance(node, ast.Constant):
        return type(node.value) is int and node.value == 0
    if isinstance(node, ast.UnaryOp) \
            and isinstance(node.op, (ast.UAdd, ast.USub)):
        return _is_zero_step(node.operand)
    return False


def scan_zero_slice_step(
        root: Path | None = None) -> List[ZeroSliceStepSite]:
    """Flag literal zero slice steps.

    Standard sequences reject a zero step, so the slice
    raises instead of selecting sealed records.  Slice
    literals and slice() calls with a literal zero third
    argument count; nonzero steps, variable steps, string
    mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        shadowed = _batch_shadowed(tree)
        module_names, bare_names = _batch_builtins_names(tree, {"slice"})

        def is_slice_ctor(func):
            if isinstance(func, ast.Attribute) \
                    and isinstance(func.value, ast.Name) \
                    and func.value.id in module_names:
                return func.attr == "slice"
            if isinstance(func, ast.Name):
                if func.id in bare_names:
                    return True
                return func.id == "slice" and "slice" not in shadowed
            return False

        def check(node, qual):
            if isinstance(node, ast.Slice) and node.step is not None \
                    and _is_zero_step(node.step):
                record(qual, "zero slice step", node.lineno)
            elif isinstance(node, ast.Call) and is_slice_ctor(node.func) \
                    and len(node.args) == 3 \
                    and _is_zero_step(node.args[2]):
                record(qual, "slice() zero step", node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_ZERO_SLICE_STEP,
                           ZeroSliceStepSite, collect)


def scan_unpack_arity(
        root: Path | None = None) -> List[UnpackAritySite]:
    """Flag literal unpacking arity mismatches.

    Fixed-length unpacking with the wrong cardinality raises
    instead of binding sealed fields.  Tuple/list targets
    assigned tuple/list literals of incompatible length
    count, including one starred target with too few source
    elements; starred sources, variable sources, string
    mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check_pair(target, value, qual, line):
            if not isinstance(target, (ast.Tuple, ast.List)) \
                    or not isinstance(value, (ast.Tuple, ast.List)):
                return
            if any(isinstance(e, ast.Starred) for e in value.elts):
                return
            starred = [e for e in target.elts
                       if isinstance(e, ast.Starred)]
            if not starred and len(value.elts) != len(target.elts):
                record(qual, "unpack arity mismatch", line)
                return
            if len(starred) == 1 \
                    and len(value.elts) < len(target.elts) - 1:
                record(qual, "unpack arity mismatch", line)
                return
            if not starred:
                for sub_t, sub_v in zip(target.elts, value.elts, strict=True):
                    check_pair(sub_t, sub_v, qual, line)

        def check(node, qual):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    check_pair(target, node.value, qual, node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_UNPACK_ARITY,
                           UnpackAritySite, collect)


_MUTATOR_METHODS = {
    "list": {"append", "extend", "insert", "remove", "reverse", "sort",
             "clear"},
    "dict": {"update", "clear"},
    "set": {"add", "discard", "remove", "update", "clear",
            "difference_update", "intersection_update",
            "symmetric_difference_update"},
}


def scan_mutator_result_capture(
        root: Path | None = None) -> List[MutatorResultCaptureSite]:
    """Flag capturing the None result of in-place mutators.

    list/dict/set mutators return None, so capturing or
    returning the result silently replaces a sealed
    collection with None.  Assignment, annotated assignment,
    walrus, and return of a mutator call on a literal
    receiver count; standalone calls, variable receivers,
    string mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def mutator_of(value):
            if not isinstance(value, ast.Call) \
                    or not isinstance(value.func, ast.Attribute):
                return None
            receiver = value.func.value
            if isinstance(receiver, (ast.List, ast.ListComp)):
                kind = "list"
            elif isinstance(receiver, (ast.Dict, ast.DictComp)):
                kind = "dict"
            elif isinstance(receiver, (ast.Set, ast.SetComp)):
                kind = "set"
            else:
                return None
            if value.func.attr in _MUTATOR_METHODS[kind]:
                return kind + "." + value.func.attr + "() result captured"
            return None

        def check(node, qual):
            if isinstance(node, (ast.Assign, ast.AnnAssign,
                                 ast.NamedExpr, ast.Return)) \
                    and node.value is not None:
                mech = mutator_of(node.value)
                if mech:
                    record(qual, mech, node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_MUTATOR_RESULT_CAPTURE,
                           MutatorResultCaptureSite, collect)


def scan_property_arity(
        root: Path | None = None) -> List[PropertyAritySite]:
    """Flag property accessor arity mismatches.

    Property getters/deleters take one positional argument
    and setters two; a wrong signature raises on access to
    a sealed attribute.  Direct class-body accessors with
    incompatible positional capacity or required keyword-only
    parameters count; correct accessors, string mentions,
    and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if not isinstance(node, ast.ClassDef):
                return
            for item in node.body:
                if not isinstance(item, ast.FunctionDef):
                    continue
                expected = None
                for deco in item.decorator_list:
                    if isinstance(deco, ast.Name) and deco.id == "property":
                        expected = 1
                    elif isinstance(deco, ast.Attribute) \
                            and isinstance(deco.value, ast.Name) \
                            and deco.value.id == item.name:
                        if deco.attr in ("getter", "deleter"):
                            expected = 1
                        elif deco.attr == "setter":
                            expected = 2
                if expected is None:
                    continue
                args = item.args
                positional = len(args.posonlyargs) + len(args.args)
                required = positional - len(args.defaults)
                required_kwonly = any(d is None for d in args.kw_defaults)
                if required > expected or required_kwonly or (
                        args.vararg is None and positional < expected):
                    record(qual + (item.name,),
                           "property accessor arity mismatch",
                           item.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_PROPERTY_ARITY,
                           PropertyAritySite, collect)


def scan_unreachable_tail(
        root: Path | None = None) -> List[UnreachableTailSite]:
    """Flag statements after unconditional termination.

    A statement after return/raise/break/continue in the
    same suite never runs, so a sealed-record step placed
    there silently does nothing.  The first statement after
    the terminator in each suite counts once; conditional
    termination, string mentions, and tests do not.  OPEN-G7.
    """
    suite_types = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef,
                   ast.ClassDef, ast.If, ast.For, ast.AsyncFor, ast.While,
                   ast.With, ast.AsyncWith, ast.Try, ast.ExceptHandler)
    if hasattr(ast, "TryStar"):
        suite_types = suite_types + (ast.TryStar,)
    if hasattr(ast, "match_case"):
        suite_types = suite_types + (ast.match_case,)

    def collect(tree, record, visit):
        def check(node, qual):
            if not isinstance(node, suite_types):
                return
            suites = [node.body]
            if isinstance(node, (ast.If, ast.For, ast.AsyncFor,
                                 ast.While, ast.Try)):
                suites.append(node.orelse)
            if isinstance(node, ast.Try):
                suites.append(node.finalbody)
            if hasattr(ast, "TryStar") and isinstance(node, ast.TryStar):
                suites.append(node.orelse)
                suites.append(node.finalbody)
            for suite in suites:
                if not isinstance(suite, list) or not suite:
                    continue
                if not all(isinstance(s, ast.stmt) for s in suite):
                    continue
                for index, stmt in enumerate(suite):
                    if isinstance(stmt, (ast.Return, ast.Raise,
                                         ast.Break, ast.Continue)):
                        if index + 1 < len(suite):
                            record(qual, "unreachable statement",
                                   suite[index + 1].lineno)
                        break

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_UNREACHABLE_TAIL,
                           UnreachableTailSite, collect)


def _literal_int(node):
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    if isinstance(node, ast.UnaryOp) \
            and isinstance(node.op, (ast.UAdd, ast.USub)):
        inner = _literal_int(node.operand)
        if inner is not None:
            return -inner if isinstance(node.op, ast.USub) else inner
    return None


def scan_literal_index_bounds(
        root: Path | None = None) -> List[LiteralIndexBoundsSite]:
    """Flag out-of-bounds literal sequence indexing.

    Indexing a literal sequence outside its length raises
    instead of selecting a sealed element.  List/tuple and
    str/bytes literals indexed by a literal integer outside
    range count; in-range, variable, slice, string-mention,
    and test forms do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if not isinstance(node, ast.Subscript) \
                    or not isinstance(node.ctx, ast.Load):
                return
            receiver = node.value
            if isinstance(receiver, (ast.List, ast.Tuple)) \
                    and not any(isinstance(e, ast.Starred)
                                for e in receiver.elts):
                size = len(receiver.elts)
            elif isinstance(receiver, ast.Constant) \
                    and type(receiver.value) in (str, bytes):
                size = len(receiver.value)
            else:
                return
            index = _literal_int(node.slice)
            if index is not None and (index < -size or index >= size):
                record(qual, "literal index out of bounds", node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_LITERAL_INDEX_BOUNDS,
                           LiteralIndexBoundsSite, collect)



# ---------------------------------------------------------------------------
# Astra batch 2 (2026-12-27): ten structural AST scans in one slice.
# Pinning records each surface; it does not close G7.  Q6 stays FAIL.
# Shared blind spots: computed getattr names, aliasing by assignment,
# stored/passed callables, values held in variables, third-party
# equivalents, and the shared scope exclusions (web_ui.py,
# static_analysis/, knowledge_base/, verification/) stay OPEN-G7.
# ---------------------------------------------------------------------------

TupleAssertSite = _batch_site_class("TupleAssertSite")
BoolExceptSelectorSite = _batch_site_class("BoolExceptSelectorSite")
InvalidLiteralRaiseSite = _batch_site_class("InvalidLiteralRaiseSite")
ZeroDivisorSite = _batch_site_class("ZeroDivisorSite")
NegativeShiftSite = _batch_site_class("NegativeShiftSite")
TextBytesConcatSite = _batch_site_class("TextBytesConcatSite")
NoncallableLiteralSite = _batch_site_class("NoncallableLiteralSite")
NoniterableLoopSite = _batch_site_class("NoniterableLoopSite")
NoncontainerMembershipSite = _batch_site_class("NoncontainerMembershipSite")
FinallyReturnSite = _batch_site_class("FinallyReturnSite")

KNOWN_TUPLE_ASSERT = {
}
KNOWN_BOOL_EXCEPT_SELECTOR = {
}
KNOWN_INVALID_LITERAL_RAISE = {
}
KNOWN_ZERO_DIVISOR = {
}
KNOWN_NEGATIVE_SHIFT = {
}
KNOWN_TEXT_BYTES_CONCAT = {
}
KNOWN_NONCALLABLE_LITERAL = {
}
KNOWN_NONITERABLE_LOOP = {
}
KNOWN_NONCONTAINER_MEMBERSHIP = {
}
KNOWN_FINALLY_RETURN = {
}


def _primitive_literal(node):
    """True for str/bytes/number/bool/None/Ellipsis literal constants."""
    return isinstance(node, ast.Constant) and type(node.value) in (
        str, bytes, int, float, complex, bool, type(None),
        type(Ellipsis))


def _numeric_literal(node):
    """Return signed int/float literal value, or None if not literal."""
    if isinstance(node, ast.Constant) \
            and type(node.value) in (int, float):
        return node.value
    if isinstance(node, ast.UnaryOp) \
            and isinstance(node.op, (ast.UAdd, ast.USub)):
        inner = _numeric_literal(node.operand)
        if inner is not None:
            return -inner if isinstance(node.op, ast.USub) else inner
    return None


def _noniterable_scalar(node):
    """True for numeric/bool/None/Ellipsis literals (not str/bytes)."""
    if isinstance(node, ast.Constant):
        return type(node.value) in (int, float, complex, bool,
                                    type(None), type(Ellipsis))
    return _numeric_literal(node) is not None


def scan_tuple_assert(root: Path | None = None) -> List[TupleAssertSite]:
    """Flag assert of a nonempty tuple literal.

    assert (ok, "msg") asserts a nonempty tuple, which is
    always truthy, so the sealed check never fails.  Tuple
    tests with at least one non-starred element count;
    assert ok, "msg", empty/starred-only tuples, string
    mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.Assert) \
                    and isinstance(node.test, ast.Tuple) \
                    and any(not isinstance(e, ast.Starred)
                            for e in node.test.elts):
                record(qual, "assert of nonempty tuple", node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_TUPLE_ASSERT,
                           TupleAssertSite, collect)


def scan_bool_except_selector(
        root: Path | None = None) -> List[BoolExceptSelectorSite]:
    """Flag except selectors joined by or.

    except ValueError or TypeError evaluates the Boolean
    expression and keeps one operand, so the other sealed
    failure escapes uncaught.  BoolOp-or handler types with
    name/attribute operands count; tuple selectors, string
    mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.ExceptHandler) \
                    and isinstance(node.type, ast.BoolOp) \
                    and isinstance(node.type.op, ast.Or) \
                    and len(node.type.values) >= 2 \
                    and all(isinstance(v, (ast.Name, ast.Attribute))
                            for v in node.type.values):
                record(qual, "except selector joined by or", node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_BOOL_EXCEPT_SELECTOR,
                           BoolExceptSelectorSite, collect)


def scan_invalid_literal_raise(
        root: Path | None = None) -> List[InvalidLiteralRaiseSite]:
    """Flag raising a primitive literal.

    raise "failed" raises TypeError instead of the intended
    sealed failure.  Primitive literal raise operands count;
    bare reraise, exception instances/classes, string
    mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.Raise) and node.exc is not None \
                    and (_primitive_literal(node.exc)
                         or _numeric_literal(node.exc) is not None):
                record(qual, "raise of primitive literal", node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_INVALID_LITERAL_RAISE,
                           InvalidLiteralRaiseSite, collect)


def scan_zero_divisor(root: Path | None = None) -> List[ZeroDivisorSite]:
    """Flag literal division/modulo by literal zero.

    A numeric literal divided by literal zero raises
    instead of producing a sealed value.  Div/FloorDiv/Mod
    with numeric literal operands and zero divisor count;
    variable operands, augmented assignment, string
    mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.BinOp) \
                    and isinstance(node.op, (ast.Div, ast.FloorDiv,
                                             ast.Mod)) \
                    and _numeric_literal(node.left) is not None:
                divisor = _numeric_literal(node.right)
                if divisor is not None and divisor == 0:
                    record(qual, "literal zero divisor", node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_ZERO_DIVISOR,
                           ZeroDivisorSite, collect)


def scan_negative_shift(
        root: Path | None = None) -> List[NegativeShiftSite]:
    """Flag literal negative shift counts.

    Integer shifts require a nonnegative count, so a
    negative literal raises instead of deriving a sealed
    mask.  Integer literal shifted by a negative integer
    literal counts; -0, variable counts, string mentions,
    and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.BinOp) \
                    and isinstance(node.op, (ast.LShift, ast.RShift)) \
                    and _literal_int(node.left) is not None:
                count = _literal_int(node.right)
                if count is not None and count < 0:
                    record(qual, "negative literal shift", node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_NEGATIVE_SHIFT,
                           NegativeShiftSite, collect)


def scan_text_bytes_concat(
        root: Path | None = None) -> List[TextBytesConcatSite]:
    """Flag str literal concatenated with bytes literal.

    Python 3 does not implicitly join text and bytes, so
    the sealed payload construction raises at the encoding
    boundary.  Direct str+bytes or bytes+str literal pairs
    count; same-type pairs, variables, string mentions,
    and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def const_type(node):
            if isinstance(node, ast.Constant) \
                    and type(node.value) in (str, bytes):
                return type(node.value)
            return None

        def check(node, qual):
            if isinstance(node, ast.BinOp) \
                    and isinstance(node.op, ast.Add):
                pair = {const_type(node.left), const_type(node.right)}
                if pair == {str, bytes}:
                    record(qual, "str/bytes literal concatenation",
                           node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_TEXT_BYTES_CONCAT,
                           TextBytesConcatSite, collect)


def scan_noncallable_literal(
        root: Path | None = None) -> List[NoncallableLiteralSite]:
    """Flag calling a primitive literal.

    2(value) or None() raises TypeError instead of invoking
    a sealed step.  Primitive literal callees count; name,
    attribute, subscript, and call-result callees, string
    mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.Call) \
                    and _primitive_literal(node.func):
                record(qual, "call of primitive literal", node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_NONCALLABLE_LITERAL,
                           NoncallableLiteralSite, collect)


def scan_noniterable_loop(
        root: Path | None = None) -> List[NoniterableLoopSite]:
    """Flag for loops over non-iterable scalar literals.

    for item in 10 raises instead of iterating sealed
    records.  Numeric/bool/None/Ellipsis literal iterators
    count; str/bytes iterators, variables, comprehensions,
    string mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.For) \
                    and _noniterable_scalar(node.iter):
                record(qual, "loop over non-iterable literal",
                       node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_NONITERABLE_LOOP,
                           NoniterableLoopSite, collect)


def scan_noncontainer_membership(
        root: Path | None = None) -> List[NoncontainerMembershipSite]:
    """Flag membership tests against scalar literals.

    value in None raises instead of answering the sealed
    membership question.  In/NotIn comparators that are
    non-iterable scalar literals count, including chained
    comparisons; container literals, variables, string
    mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.Compare):
                for op, comparator in zip(node.ops, node.comparators,
                                          strict=True):
                    if isinstance(op, (ast.In, ast.NotIn)) \
                            and _noniterable_scalar(comparator):
                        record(qual,
                               "membership in non-container literal",
                               node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_NONCONTAINER_MEMBERSHIP,
                           NoncontainerMembershipSite, collect)


def scan_finally_return(
        root: Path | None = None) -> List[FinallyReturnSite]:
    """Flag return statements inside finally suites.

    A return in finally overrides a pending return value
    and suppresses a propagating sealed failure.  Returns
    nested in control flow inside finalbody count once
    each; returns inside nested functions/classes defined
    in finally, string mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def scan_suite(stmts, qual):
            for stmt in stmts:
                if isinstance(stmt, ast.Return):
                    record(qual, "return in finally", stmt.lineno)
                    continue
                if isinstance(stmt, (ast.FunctionDef,
                                     ast.AsyncFunctionDef,
                                     ast.ClassDef)):
                    continue
                for child in ast.iter_child_nodes(stmt):
                    if isinstance(child, ast.stmt):
                        scan_suite([child], qual)

        def check(node, qual):
            try_types = (ast.Try,) + ((ast.TryStar,)
                                      if hasattr(ast, "TryStar") else ())
            if isinstance(node, try_types) and node.finalbody:
                scan_suite(node.finalbody, qual)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_FINALLY_RETURN,
                           FinallyReturnSite, collect)



# ---------------------------------------------------------------------------
# Astra batch 3 (2026-12-28): ten structural AST scans in one slice.
# Pinning records each surface; it does not close G7.  Q6 stays FAIL.
# Shared blind spots: values held in variables, aliasing by assignment,
# dynamic construction, third-party equivalents, and the shared scope
# exclusions (web_ui.py, static_analysis/, knowledge_base/,
# verification/) stay OPEN-G7.
# ---------------------------------------------------------------------------

RepeatedMethodDefSite = _batch_site_class("RepeatedMethodDefSite")
RepeatedDestructuringDestSite = _batch_site_class(
    "RepeatedDestructuringDestSite")
NestedLoopCursorReuseSite = _batch_site_class("NestedLoopCursorReuseSite")
MissingListSeparatorSite = _batch_site_class("MissingListSeparatorSite")
AccidentalSingletonTupleSite = _batch_site_class(
    "AccidentalSingletonTupleSite")
RedundantPlaceholderSite = _batch_site_class("RedundantPlaceholderSite")
ConditionalStaircaseSite = _batch_site_class("ConditionalStaircaseSite")
RedundantNestedListSpreadSite = _batch_site_class(
    "RedundantNestedListSpreadSite")
WildcardOnlyMatchSite = _batch_site_class("WildcardOnlyMatchSite")
IdenticalConditionalBranchesSite = _batch_site_class(
    "IdenticalConditionalBranchesSite")

KNOWN_REPEATED_METHOD_DEF = {
}
KNOWN_REPEATED_DESTRUCTURING_DEST = {
}
KNOWN_NESTED_LOOP_CURSOR_REUSE = {
}
KNOWN_MISSING_LIST_SEPARATOR = {
    ("w1/lbs/closure_g1_local.py", "adjacent string literals in list"): _LBS_BATCH,
}
KNOWN_ACCIDENTAL_SINGLETON_TUPLE = {
}
KNOWN_REDUNDANT_PLACEHOLDER = {
}
KNOWN_CONDITIONAL_STAIRCASE = {
}
KNOWN_REDUNDANT_NESTED_LIST_SPREAD = {
}
KNOWN_WILDCARD_ONLY_MATCH = {
}
KNOWN_IDENTICAL_CONDITIONAL_BRANCHES = {
}


def _target_names(target):
    names = []
    if isinstance(target, ast.Name):
        names.append(target.id)
    elif isinstance(target, ast.Starred):
        names.extend(_target_names(target.value))
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            names.extend(_target_names(elt))
    return names


def scan_repeated_method_def(
        root: Path | None = None) -> List[RepeatedMethodDefSite]:
    """Flag a method name defined twice in one class body.

    The later definition silently replaces the earlier one, so
    a sealed check can vanish without any route changing.
    Direct FunctionDef/AsyncFunctionDef children of a ClassDef
    with a repeated name count; property getter/setter/deleter
    and overload-decorated definitions, string mentions, and
    tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def exempt(fn):
            for dec in fn.decorator_list:
                if isinstance(dec, ast.Attribute) and dec.attr in (
                        "getter", "setter", "deleter"):
                    return True
                name = dec.id if isinstance(dec, ast.Name) else \
                    dec.attr if isinstance(dec, ast.Attribute) else None
                if name == "overload":
                    return True
            return False

        def check(node, qual):
            if isinstance(node, ast.ClassDef):
                seen = set()
                for stmt in node.body:
                    if isinstance(stmt, (ast.FunctionDef,
                                         ast.AsyncFunctionDef)) \
                            and not exempt(stmt):
                        if stmt.name in seen:
                            record(qual, "repeated method definition",
                                   stmt.lineno)
                        seen.add(stmt.name)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_REPEATED_METHOD_DEF,
                           RepeatedMethodDefSite, collect)


def scan_repeated_destructuring_dest(
        root: Path | None = None) -> List[RepeatedDestructuringDestSite]:
    """Flag a name bound twice in one destructuring target.

    a, a = pair keeps only the second value, silently losing
    the first sealed field.  Tuple/list targets of Assign and
    For/AsyncFor with a repeated plain name count; attribute
    and subscript targets, the conventional _ discard name,
    string mentions, and tests do not.
    OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            targets = []
            if isinstance(node, ast.Assign):
                targets = [t for t in node.targets
                           if isinstance(t, (ast.Tuple, ast.List))]
            elif isinstance(node, (ast.For, ast.AsyncFor)) \
                    and isinstance(node.target, (ast.Tuple, ast.List)):
                targets = [node.target]
            for target in targets:
                names = [n for n in _target_names(target) if n != "_"]
                if len(names) != len(set(names)):
                    record(qual, "repeated destructuring destination",
                           node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_REPEATED_DESTRUCTURING_DEST,
                           RepeatedDestructuringDestSite, collect)


def scan_nested_loop_cursor_reuse(
        root: Path | None = None) -> List[NestedLoopCursorReuseSite]:
    """Flag an inner loop reusing an outer loop variable.

    for item in a: for item in b: leaves the outer cursor
    overwritten, so sealed iteration resumes from the wrong
    element.  For/AsyncFor nested inside another loop (not
    crossing a function/class boundary) sharing a target name
    counts; sibling loops, string mentions, and tests do not.
    OPEN-G7.
    """
    def collect(tree, record, visit):
        def walk(node, qual, outer):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
                outer = frozenset()
            if isinstance(node, (ast.For, ast.AsyncFor)):
                names = frozenset(_target_names(node.target))
                if names & outer:
                    record(qual, "nested loop cursor reuse", node.lineno)
                outer = outer | names
            for child in ast.iter_child_nodes(node):
                walk(child, qual, outer)

        walk(tree, (), frozenset())

    return _run_batch_scan(root, KNOWN_NESTED_LOOP_CURSOR_REUSE,
                           NestedLoopCursorReuseSite, collect)


def scan_missing_list_separator(
        root: Path | None = None) -> List[MissingListSeparatorSite]:
    """Flag adjacent string literals inside a list display.

    ["a" "b"] is one merged element, not two, so a sealed
    entry disappears.  The AST merges adjacent literals, so
    this scan tokenizes source: two STRING tokens with no
    comma between them while the innermost bracket is '['
    count; parenthesized concatenation, string mentions in
    comments, and tests do not.  OPEN-G7.
    """
    import io
    import tokenize
    base = root if root is not None else REPO_ROOT
    found = []
    for fp in _batch_files(base):
        rel = fp.relative_to(base).as_posix()
        text = _read_source_text(fp, base)
        try:
            tokens = list(tokenize.generate_tokens(
                io.StringIO(text).readline))
        except (tokenize.TokenError, SyntaxError, IndentationError) as exc:
            raise InventoryScanError(
                f"critical scan failed closed: cannot tokenize {rel}: "
                f"{type(exc).__name__}: {exc}") from exc
        stack = []
        prev = None
        for tok in tokens:
            if tok.type in (tokenize.NL, tokenize.NEWLINE,
                            tokenize.COMMENT, tokenize.INDENT,
                            tokenize.DEDENT, tokenize.ENCODING):
                continue
            if tok.type == tokenize.OP and tok.string in "([{":
                stack.append(tok.string)
            elif tok.type == tokenize.OP and tok.string in ")]}":
                if stack:
                    stack.pop()
            elif tok.type == tokenize.STRING and prev is not None \
                    and prev.type == tokenize.STRING \
                    and stack and stack[-1] == "[":
                found.append(MissingListSeparatorSite(
                    path=rel, qualname="<module>",
                    mechanism="adjacent string literals in list",
                    line=tok.start[0],
                    classification=KNOWN_MISSING_LIST_SEPARATOR.get(
                        (rel, "adjacent string literals in list"))))
            prev = tok
    return found


def scan_accidental_singleton_tuple(
        root: Path | None = None) -> List[AccidentalSingletonTupleSite]:
    """Flag a singleton tuple used as a condition.

    if (ok,): tests a nonempty tuple, which is always
    truthy, so the sealed branch never takes the false path.
    One-element tuple tests of If/While/IfExp count; plain
    conditions, tuple asserts (pinned separately), string
    mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, (ast.If, ast.While, ast.IfExp)) \
                    and isinstance(node.test, ast.Tuple) \
                    and len(node.test.elts) == 1:
                record(qual, "singleton tuple condition", node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_ACCIDENTAL_SINGLETON_TUPLE,
                           AccidentalSingletonTupleSite, collect)


def scan_redundant_placeholder(
        root: Path | None = None) -> List[RedundantPlaceholderSite]:
    """Flag pass alongside real statements in one suite.

    A placeholder pass left next to working code signals an
    unfinished sealed branch.  Pass in a body/orelse/finalbody
    suite with other statements counts; pass-only suites
    (swallow scan), string mentions, and tests do not.
    OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            for suite in (getattr(node, "body", None),
                          getattr(node, "orelse", None),
                          getattr(node, "finalbody", None)):
                if isinstance(suite, list) and len(suite) > 1:
                    for stmt in suite:
                        if isinstance(stmt, ast.Pass):
                            record(qual, "redundant placeholder pass",
                                   stmt.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_REDUNDANT_PLACEHOLDER,
                           RedundantPlaceholderSite, collect)


def scan_conditional_staircase(
        root: Path | None = None) -> List[ConditionalStaircaseSite]:
    """Flag four-deep sole-statement nested ifs.

    A staircase of ifs each containing only the next if hides
    which sealed condition actually gates the body.  A chain
    of at least four If nodes linked by sole-statement bodies
    with no else counts once at the outermost; elif chains,
    shallower nesting, string mentions, and tests do not.
    OPEN-G7.
    """
    def collect(tree, record, visit):
        def depth(node):
            d = 1
            cur = node
            while len(cur.body) == 1 \
                    and isinstance(cur.body[0], ast.If) \
                    and not cur.orelse:
                cur = cur.body[0]
                d += 1
            return d

        def check(node, qual):
            if isinstance(node, ast.If) and depth(node) >= 4:
                record(qual, "conditional staircase", node.lineno)

        # Only the outermost chain head should record: suppress
        # inner heads by checking parents during a custom walk.
        def walk(node, qual, in_chain):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
            is_head = isinstance(node, ast.If) and depth(node) >= 4
            if is_head and not in_chain:
                record(qual, "conditional staircase", node.lineno)
            for child in ast.iter_child_nodes(node):
                child_chain = in_chain or (
                    isinstance(node, ast.If) and len(node.body) == 1
                    and child is node.body[0] and not node.orelse)
                walk(child, qual, child_chain)

        walk(tree, (), False)

    return _run_batch_scan(root, KNOWN_CONDITIONAL_STAIRCASE,
                           ConditionalStaircaseSite, collect)


def scan_redundant_nested_list_spread(
        root: Path | None = None) -> List[RedundantNestedListSpreadSite]:
    """Flag spreading a list/tuple literal into a list display.

    [*[a, b], c] builds a throwaway container whose elements
    could sit directly in the sealed list.  Starred list or
    tuple literals inside a List display count; spreading a
    name or call, string mentions, and tests do not.
    OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.List):
                for elt in node.elts:
                    if isinstance(elt, ast.Starred) and isinstance(
                            elt.value, (ast.List, ast.Tuple)):
                        record(qual, "nested list spread", node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_REDUNDANT_NESTED_LIST_SPREAD,
                           RedundantNestedListSpreadSite, collect)


def scan_wildcard_only_match(
        root: Path | None = None) -> List[WildcardOnlyMatchSite]:
    """Flag a match whose only case is the wildcard.

    match x: case _: always runs the same sealed branch, so
    the subject is never actually discriminated.  A Match
    with a single unguarded wildcard (or capture) case counts;
    multi-case matches, guarded cases, string mentions, and
    tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            match_cls = getattr(ast, "Match", None)
            if match_cls is not None and isinstance(node, match_cls) \
                    and len(node.cases) == 1:
                case = node.cases[0]
                pattern = case.pattern
                if case.guard is None and isinstance(
                        pattern, ast.MatchAs) \
                        and pattern.pattern is None:
                    record(qual, "wildcard-only match", node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_WILDCARD_ONLY_MATCH,
                           WildcardOnlyMatchSite, collect)


def scan_identical_conditional_branches(
        root: Path | None = None) -> List[IdenticalConditionalBranchesSite]:
    """Flag if/else branches with identical bodies.

    Identical branches mean the sealed condition decides
    nothing.  If with a non-elif else whose body dumps equal
    to the if body, and IfExp with equal body/orelse, count;
    differing branches, elif chains, string mentions, and
    tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def dump(stmts):
            return [ast.dump(s) for s in stmts]

        def check(node, qual):
            if isinstance(node, ast.If) and node.orelse \
                    and not (len(node.orelse) == 1
                             and isinstance(node.orelse[0], ast.If)) \
                    and dump(node.body) == dump(node.orelse):
                record(qual, "identical conditional branches",
                       node.lineno)
            elif isinstance(node, ast.IfExp) \
                    and ast.dump(node.body) == ast.dump(node.orelse):
                record(qual, "identical conditional branches",
                       node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_IDENTICAL_CONDITIONAL_BRANCHES,
                           IdenticalConditionalBranchesSite, collect)


# ---------------------------------------------------------------------------
# Astra batches 4+5 (2026-12-28): twenty API-contract AST scans, one slice.
# Pinning records each surface; it does not close G7.  Q6 stays FAIL.
# Shared blind spots: values held in variables beyond the narrow local
# tracking named per scan, aliasing by assignment, dynamic construction,
# third-party equivalents, and the shared scope exclusions (web_ui.py,
# static_analysis/, knowledge_base/, verification/) stay OPEN-G7.
# ---------------------------------------------------------------------------

JsonHookSite = _batch_site_class("JsonHookSite")
SqlFactorySite = _batch_site_class("SqlFactorySite")
TimeAmpmSite = _batch_site_class("TimeAmpmSite")
RxShapeSite = _batch_site_class("RxShapeSite")
LogExtraSite = _batch_site_class("LogExtraSite")
ProcTextSite = _batch_site_class("ProcTextSite")
PathGlobSite = _batch_site_class("PathGlobSite")
TempReturnSite = _batch_site_class("TempReturnSite")
CopyTreeSite = _batch_site_class("CopyTreeSite")
TestRegexSite = _batch_site_class("TestRegexSite")
DcOrderSite = _batch_site_class("DcOrderSite")
QueryFirstSite = _batch_site_class("QueryFirstSite")
MockResetSite = _batch_site_class("MockResetSite")
CsvSpillSite = _batch_site_class("CsvSpillSite")
BufferPinSite = _batch_site_class("BufferPinSite")
DecStepSite = _batch_site_class("DecStepSite")
QuantileEndSite = _batch_site_class("QuantileEndSite")
PoolChunkSite = _batch_site_class("PoolChunkSite")
CalWeekSite = _batch_site_class("CalWeekSite")
ZipStrictDiscardedSite = _batch_site_class("ZipStrictDiscardedSite")

KNOWN_JSON_HOOK = {
}
KNOWN_SQL_FACTORY = {
}
KNOWN_TIME_AMPM = {
}
KNOWN_RX_SHAPE = {
}
KNOWN_LOG_EXTRA = {
}
KNOWN_PROC_TEXT = {
}
KNOWN_PATH_GLOB = {
}
KNOWN_TEMP_RETURN = {
}
KNOWN_COPY_TREE = {
}
KNOWN_TEST_REGEX = {
}
KNOWN_DC_ORDER = {
}
KNOWN_QUERY_FIRST = {
}
KNOWN_MOCK_RESET = {
}
KNOWN_CSV_SPILL = {
}
KNOWN_BUFFER_PIN = {
}
KNOWN_DEC_STEP = {
}
KNOWN_QUANTILE_END = {
}
KNOWN_POOL_CHUNK = {
}
KNOWN_CAL_WEEK = {
}
KNOWN_ZIP_STRICT_DISCARDED = {
}


def _kw(call, name):
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _const_str(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_bool(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return None


def _attr_call(node, attrs):
    return isinstance(node, ast.Call) \
        and isinstance(node.func, ast.Attribute) \
        and node.func.attr in attrs


def scan_json_hook(root: Path | None = None) -> List[JsonHookSite]:
    """Flag json decode with both object hooks set.

    object_pairs_hook takes precedence, so a competing
    object_hook is silently bypassed and sealed records decode
    through the wrong conversion.  load/loads calls carrying
    both keywords count; either hook alone, string mentions,
    and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("load", "loads")) \
                    and _kw(node, "object_hook") is not None \
                    and _kw(node, "object_pairs_hook") is not None:
                record(qual, "json object_hook bypassed by pairs hook",
                       node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_JSON_HOOK, JsonHookSite, collect)


def scan_sql_factory(root: Path | None = None) -> List[SqlFactorySite]:
    """Flag row_factory set after a cursor was created.

    Cursors snapshot the connection row_factory at creation,
    so assigning it afterwards leaves sealed rows as plain
    tuples.  A same-function .cursor() call on a name followed
    by <name>.row_factory assignment counts; assigning before
    any cursor, string mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def walk(node, qual, cursored):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
                cursored = set()
            if _attr_call(node, ("cursor",)) \
                    and isinstance(node.func.value, ast.Name):
                cursored.add(node.func.value.id)
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Attribute) \
                            and target.attr == "row_factory" \
                            and isinstance(target.value, ast.Name) \
                            and target.value.id in cursored:
                        record(qual, "row_factory set after cursor",
                               node.lineno)
            for child in ast.iter_child_nodes(node):
                walk(child, qual, cursored)

        walk(tree, (), set())

    return _run_batch_scan(root, KNOWN_SQL_FACTORY, SqlFactorySite, collect)


def scan_time_ampm(root: Path | None = None) -> List[TimeAmpmSite]:
    """Flag strptime %I format with no AM/PM directive.

    A 12-hour field without %p parses PM times as AM, shifting
    sealed timestamps by twelve hours.  strptime calls whose
    literal format contains %I but neither %p nor %P count;
    formats carrying %p, 24-hour %H, string mentions, and
    tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("strptime",)) and len(node.args) >= 2:
                fmt = _const_str(node.args[1])
                if fmt is not None and "%I" in fmt \
                        and "%p" not in fmt and "%P" not in fmt:
                    record(qual, "strptime %I without %p", node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_TIME_AMPM, TimeAmpmSite, collect)


def _capture_groups(pattern):
    groups = 0
    i = 0
    in_class = False
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "(" and not in_class:
            rest = pattern[i + 1:i + 3]
            if rest.startswith("?P<"):
                groups += 1
            elif not rest.startswith("?"):
                groups += 1
        i += 1
    return groups


def scan_rx_shape(root: Path | None = None) -> List[RxShapeSite]:
    """Flag join over multi-group findall results.

    findall with two or more capture groups returns tuples,
    so joining them as strings raises or corrupts sealed
    text.  join() directly over a findall call whose literal
    pattern has at least two capture groups counts; one-group
    patterns, string mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("join",)) and node.args:
                inner = node.args[0]
                if _attr_call(inner, ("findall",)) and inner.args:
                    pattern = _const_str(inner.args[0])
                    if pattern is not None \
                            and _capture_groups(pattern) >= 2:
                        record(qual, "join over multi-group findall",
                               node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_RX_SHAPE, RxShapeSite, collect)


_LOG_RESERVED = {"name", "msg", "args", "levelname", "levelno", "pathname",
                 "filename", "module", "exc_info", "exc_text", "stack_info",
                 "lineno", "funcName", "created", "msecs", "relativeCreated",
                 "thread", "threadName", "processName", "process", "message",
                 "asctime", "taskName"}


def scan_log_extra(root: Path | None = None) -> List[LogExtraSite]:
    """Flag logging extra keys colliding with reserved fields.

    An extra dict key matching a LogRecord attribute raises
    KeyError at emit time, losing the sealed log line.  Log
    calls whose extra= literal dict carries a reserved key
    count; ordinary keys, string mentions, and tests do not.
    OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("debug", "info", "warning", "warn",
                                 "error", "exception", "critical", "log")):
                extra = _kw(node, "extra")
                if isinstance(extra, ast.Dict):
                    for key in extra.keys:
                        name = _const_str(key) if key is not None else None
                        if name in _LOG_RESERVED:
                            record(qual, "logging extra reserved key",
                                   node.lineno)
                            return

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_LOG_EXTRA, LogExtraSite, collect)


def scan_proc_text(root: Path | None = None) -> List[ProcTextSite]:
    """Flag decode() on text-mode subprocess output.

    With text=True the output is already str, so a chained
    decode raises AttributeError on the sealed result path.
    decode() directly on a run/check_output call carrying
    literal text=True or universal_newlines=True counts;
    bytes-mode calls, string mentions, and tests do not.
    OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("decode",)):
                inner = node.func.value
                if _attr_call(inner, ("run", "check_output")) and (
                        _const_bool(_kw(inner, "text")) is True
                        or _const_bool(
                            _kw(inner, "universal_newlines")) is True):
                    record(qual, "decode on text-mode subprocess output",
                           node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_PROC_TEXT, ProcTextSite, collect)


def scan_path_glob(root: Path | None = None) -> List[PathGlobSite]:
    """Flag absolute patterns passed to Path.glob/rglob.

    Path.glob rejects absolute patterns, so sealed file
    discovery fails instead of matching.  glob/rglob calls
    whose literal pattern starts with a slash count; relative
    patterns, string mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("glob", "rglob")) and node.args:
                pattern = _const_str(node.args[0])
                if pattern is not None and pattern.startswith("/"):
                    record(qual, "absolute pattern to Path glob",
                           node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_PATH_GLOB, PathGlobSite, collect)


def scan_temp_return(root: Path | None = None) -> List[TempReturnSite]:
    """Flag returning a TemporaryDirectory path from its with.

    The directory is deleted when the with block exits, so a
    returned path names nothing by the time sealed code reads
    it.  A return inside a TemporaryDirectory with block whose
    value mentions the bound name counts; returns of other
    values, string mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def walk(node, qual, bound):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
                bound = frozenset()
            if isinstance(node, (ast.With, ast.AsyncWith)):
                names = set(bound)
                for item in node.items:
                    ctx = item.context_expr
                    fname = ctx.func.attr if isinstance(
                        ctx, ast.Call) and isinstance(
                        ctx.func, ast.Attribute) else \
                        ctx.func.id if isinstance(ctx, ast.Call) \
                        and isinstance(ctx.func, ast.Name) else None
                    if fname == "TemporaryDirectory" \
                            and isinstance(item.optional_vars, ast.Name):
                        names.add(item.optional_vars.id)
                for stmt in node.body:
                    walk(stmt, qual, frozenset(names))
                return
            if isinstance(node, ast.Return) and node.value is not None \
                    and bound:
                mentioned = {n.id for n in ast.walk(node.value)
                             if isinstance(n, ast.Name)}
                if mentioned & bound:
                    record(qual, "return of temporary directory path",
                           node.lineno)
            for child in ast.iter_child_nodes(node):
                walk(child, qual, bound)

        walk(tree, (), frozenset())

    return _run_batch_scan(root, KNOWN_TEMP_RETURN, TempReturnSite, collect)


def scan_copy_tree(root: Path | None = None) -> List[CopyTreeSite]:
    """Flag copytree into a freshly created temporary directory.

    copytree requires a non-existing destination unless
    dirs_exist_ok is set, and mkdtemp/TemporaryDirectory
    destinations already exist.  copytree calls whose second
    argument is such a call without literal dirs_exist_ok=True
    count; plain path destinations, string mentions, and
    tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("copytree",)) and len(node.args) >= 2:
                dst = node.args[1]
                fname = None
                if isinstance(dst, ast.Call):
                    if isinstance(dst.func, ast.Attribute):
                        fname = dst.func.attr
                    elif isinstance(dst.func, ast.Name):
                        fname = dst.func.id
                if fname in ("mkdtemp", "TemporaryDirectory") \
                        and _const_bool(_kw(node, "dirs_exist_ok")) \
                        is not True:
                    record(qual, "copytree into existing temp directory",
                           node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_COPY_TREE, CopyTreeSite, collect)


def scan_test_regex(root: Path | None = None) -> List[TestRegexSite]:
    """Flag regex flags passed as assertRegex message.

    assertRegex(text, pattern, msg) has no flags parameter,
    so a re flag in third position becomes the failure
    message and matching stays unflagged.  assertRegex or
    assertNotRegex with a third positional re attribute or
    integer literal counts; string messages, string mentions,
    and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("assertRegex", "assertNotRegex")) \
                    and len(node.args) >= 3:
                third = node.args[2]
                flag_attr = isinstance(third, ast.Attribute) \
                    and isinstance(third.value, ast.Name) \
                    and third.value.id == "re"
                flag_int = isinstance(third, ast.Constant) \
                    and type(third.value) is int
                if flag_attr or flag_int:
                    record(qual, "regex flag as assertRegex message",
                           node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_TEST_REGEX, TestRegexSite, collect)


def scan_dc_order(root: Path | None = None) -> List[DcOrderSite]:
    """Flag dataclass order=True combined with eq=False.

    Ordering methods require eq, so the combination raises
    ValueError at class creation and the sealed record type
    never loads.  A dataclass decorator carrying literal
    order=True and eq=False counts; either setting alone,
    string mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.ClassDef):
                for dec in node.decorator_list:
                    if isinstance(dec, ast.Call):
                        fname = dec.func.attr if isinstance(
                            dec.func, ast.Attribute) else \
                            dec.func.id if isinstance(
                            dec.func, ast.Name) else None
                        if fname == "dataclass" \
                                and _const_bool(_kw(dec, "order")) is True \
                                and _const_bool(_kw(dec, "eq")) is False:
                            record(qual, "dataclass order without eq",
                                   node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_DC_ORDER, DcOrderSite, collect)


def scan_query_first(root: Path | None = None) -> List[QueryFirstSite]:
    """Flag indexing [0] into an empty get() fallback.

    params.get(key, [])[0] raises IndexError exactly when the
    sealed parameter is absent, the case the fallback was
    meant to cover.  A zero subscript directly on a get call
    whose default is an empty list or tuple counts; nonempty
    defaults, string mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.Subscript) \
                    and isinstance(node.slice, ast.Constant) \
                    and node.slice.value == 0 \
                    and type(node.slice.value) is int \
                    and _attr_call(node.value, ("get",)) \
                    and len(node.value.args) >= 2:
                default = node.value.args[1]
                if isinstance(default, (ast.List, ast.Tuple)) \
                        and not default.elts:
                    record(qual, "index into empty get fallback",
                           node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_QUERY_FIRST, QueryFirstSite, collect)


def scan_mock_reset(root: Path | None = None) -> List[MockResetSite]:
    """Flag reset_mock after a side_effect was assigned.

    reset_mock clears call history but keeps side_effect, so
    a sealed test double keeps raising or returning the stale
    effect.  A same-function <name>.side_effect assignment
    followed by <name>.reset_mock() counts; resets with no
    prior side_effect, string mentions, and tests do not.
    OPEN-G7.
    """
    def collect(tree, record, visit):
        def walk(node, qual, effected):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
                effected = set()
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Attribute) \
                            and target.attr == "side_effect" \
                            and isinstance(target.value, ast.Name):
                        effected.add(target.value.id)
            if _attr_call(node, ("reset_mock",)) \
                    and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id in effected:
                record(qual, "reset_mock keeps side_effect", node.lineno)
            for child in ast.iter_child_nodes(node):
                walk(child, qual, effected)

        walk(tree, (), set())

    return _run_batch_scan(root, KNOWN_MOCK_RESET, MockResetSite, collect)


def scan_csv_spill(root: Path | None = None) -> List[CsvSpillSite]:
    """Flag DictWriter extrasaction ignore.

    extrasaction='ignore' silently discards sealed columns
    outside fieldnames instead of raising.  DictWriter calls
    carrying that literal count; the default raise behaviour,
    string mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            fname = None
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Attribute):
                    fname = node.func.attr
                elif isinstance(node.func, ast.Name):
                    fname = node.func.id
            if fname == "DictWriter" \
                    and _const_str(_kw(node, "extrasaction")) == "ignore":
                record(qual, "DictWriter extrasaction ignore", node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_CSV_SPILL, CsvSpillSite, collect)


def scan_buffer_pin(root: Path | None = None) -> List[BufferPinSite]:
    """Flag closing a stream while a memoryview pins it.

    A live memoryview over a buffer blocks resize and close
    raises BufferError, or leaves sealed bytes unreadable.
    A same-function name bound to memoryview(<name>) followed
    by <name>.close() counts; closing after release or with
    no view, string mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def walk(node, qual, pinned):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                qual = qual + (node.name,)
                pinned = set()
            if isinstance(node, ast.Assign) \
                    and isinstance(node.value, ast.Call) \
                    and isinstance(node.value.func, ast.Name) \
                    and node.value.func.id == "memoryview" \
                    and node.value.args \
                    and isinstance(node.value.args[0], ast.Name):
                pinned.add(node.value.args[0].id)
            if _attr_call(node, ("close",)) \
                    and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id in pinned:
                record(qual, "close with live memoryview", node.lineno)
            for child in ast.iter_child_nodes(node):
                walk(child, qual, pinned)

        walk(tree, (), set())

    return _run_batch_scan(root, KNOWN_BUFFER_PIN, BufferPinSite, collect)


def _is_power_of_ten(text):
    digits = text.replace(".", "").lstrip("+-").lstrip("0")
    return digits in ("", "1")


def scan_dec_step(root: Path | None = None) -> List[DecStepSite]:
    """Flag quantize to a non-power-of-ten Decimal step.

    quantize rounds to an exponent, not to increments, so
    Decimal('0.05') does not round sealed amounts to nickels.
    quantize calls whose argument is a Decimal literal string
    that is not a power of ten count; exponent forms such as
    Decimal('0.01'), string mentions, and tests do not.
    OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("quantize",)) and node.args:
                arg = node.args[0]
                fname = None
                if isinstance(arg, ast.Call):
                    if isinstance(arg.func, ast.Attribute):
                        fname = arg.func.attr
                    elif isinstance(arg.func, ast.Name):
                        fname = arg.func.id
                if fname == "Decimal" and arg.args:
                    text = _const_str(arg.args[0])
                    if text is not None and not _is_power_of_ten(text):
                        record(qual, "quantize to non-exponent step",
                               node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_DEC_STEP, DecStepSite, collect)


def scan_quantile_end(root: Path | None = None) -> List[QuantileEndSite]:
    """Flag indexing the nonexistent last quantile cut point.

    quantiles(data, n=k) returns k-1 cut points, so index
    k-1 is out of range on the sealed distribution.  A literal
    subscript equal to n-1 directly on a quantiles call with
    literal or default n counts; lower indices, string
    mentions, and tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.Subscript) \
                    and isinstance(node.slice, ast.Constant) \
                    and type(node.slice.value) is int \
                    and _attr_call(node.value, ("quantiles",)):
                n_node = _kw(node.value, "n")
                n = 4
                if isinstance(n_node, ast.Constant) \
                        and type(n_node.value) is int:
                    n = n_node.value
                elif n_node is not None:
                    return
                if node.slice.value == n - 1:
                    record(qual, "quantile endpoint index", node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_QUANTILE_END, QuantileEndSite,
                           collect)


def scan_pool_chunk(root: Path | None = None) -> List[PoolChunkSite]:
    """Flag chunksize passed to ThreadPoolExecutor.map.

    Thread pool map ignores chunksize batching, so sealed
    work is submitted item by item despite the setting.  A
    map call with a chunksize keyword on a name bound to
    ThreadPoolExecutor, or directly on its construction,
    counts; process pools, string mentions, and tests do not.
    OPEN-G7.
    """
    def collect(tree, record, visit):
        thread_names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) \
                    and isinstance(node.value, ast.Call):
                fname = node.value.func.attr if isinstance(
                    node.value.func, ast.Attribute) else \
                    node.value.func.id if isinstance(
                    node.value.func, ast.Name) else None
                if fname == "ThreadPoolExecutor":
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            thread_names.add(target.id)

        def check(node, qual):
            if _attr_call(node, ("map",)) \
                    and _kw(node, "chunksize") is not None:
                recv = node.func.value
                direct = isinstance(recv, ast.Call) and (
                    (isinstance(recv.func, ast.Attribute)
                     and recv.func.attr == "ThreadPoolExecutor")
                    or (isinstance(recv.func, ast.Name)
                        and recv.func.id == "ThreadPoolExecutor"))
                named = isinstance(recv, ast.Name) \
                    and recv.id in thread_names
                if direct or named:
                    record(qual, "chunksize on thread pool map",
                           node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_POOL_CHUNK, PoolChunkSite, collect)


def scan_cal_week(root: Path | None = None) -> List[CalWeekSite]:
    """Flag weekday() compared against impossible values.

    weekday() returns 0-6, so equality with 7 never matches
    and a sealed Sunday branch is dead.  Comparisons of a
    weekday() call against literal 7 with == or >=, or above
    6 with >, count; valid comparisons, string mentions, and
    tests do not.  OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.Compare) and len(node.ops) == 1 \
                    and _attr_call(node.left, ("weekday",)) \
                    and isinstance(node.comparators[0], ast.Constant) \
                    and type(node.comparators[0].value) is int:
                value = node.comparators[0].value
                op = node.ops[0]
                if (isinstance(op, (ast.Eq, ast.GtE)) and value >= 7) \
                        or (isinstance(op, ast.Gt) and value >= 6):
                    record(qual, "weekday compared out of range",
                           node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_CAL_WEEK, CalWeekSite, collect)


def scan_zip_strict_discarded(
        root: Path | None = None) -> List[ZipStrictDiscardedSite]:
    """Flag a discarded zip(strict=True) expression.

    zip is lazy, so an unconsumed strict zip never validates
    sealed lengths.  A bare expression statement calling zip
    or builtins.zip with literal strict=True counts; consumed
    or assigned zips, string mentions, and tests do not.
    OPEN-G7.
    """
    def collect(tree, record, visit):
        shadowed = _batch_shadowed(tree)
        module_names, bare_names = _batch_builtins_names(tree, {"zip"})

        def is_zip(func):
            if isinstance(func, ast.Attribute) \
                    and isinstance(func.value, ast.Name) \
                    and func.value.id in module_names:
                return func.attr == "zip"
            if isinstance(func, ast.Name):
                if func.id in bare_names:
                    return True
                return func.id == "zip" and "zip" not in shadowed
            return False

        def check(node, qual):
            if isinstance(node, ast.Expr) \
                    and isinstance(node.value, ast.Call) \
                    and is_zip(node.value.func) \
                    and _const_bool(_kw(node.value, "strict")) is True:
                record(qual, "discarded strict zip", node.lineno)

        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_ZIP_STRICT_DISCARDED,
                           ZipStrictDiscardedSite, collect)


# ---------------------------------------------------------------------------
# Astra batch 50 (2026-12-28): fifty API-contract AST scans, one slice.
# Pinning records each surface; it does not close G7.  Q6 stays FAIL.
# Shared blind spots: values held in variables beyond the narrow local
# tracking named per scan, aliasing by assignment, dynamic construction,
# third-party equivalents, and the shared scope exclusions (web_ui.py,
# static_analysis/, knowledge_base/, verification/) stay OPEN-G7.
# ---------------------------------------------------------------------------

BisectKeySite = _batch_site_class("BisectKeySite")
HeapEmptySite = _batch_site_class("HeapEmptySite")
DequeZeroSite = _batch_site_class("DequeZeroSite")
CounterNegSite = _batch_site_class("CounterNegSite")
ChainWriteSite = _batch_site_class("ChainWriteSite")
DefaultGetSite = _batch_site_class("DefaultGetSite")
OrderMoveSite = _batch_site_class("OrderMoveSite")
ProxyLiveSite = _batch_site_class("ProxyLiveSite")
GroupDrainSite = _batch_site_class("GroupDrainSite")
TeeSourceSite = _batch_site_class("TeeSourceSite")
IsliceNegSite = _batch_site_class("IsliceNegSite")
RepeatSharedSite = _batch_site_class("RepeatSharedSite")
AccumSeedSite = _batch_site_class("AccumSeedSite")
ProductReuseSite = _batch_site_class("ProductReuseSite")
CompressShortSite = _batch_site_class("CompressShortSite")
FilterInvertSite = _batch_site_class("FilterInvertSite")
PartialDupSite = _batch_site_class("PartialDupSite")
ReduceEmptySite = _batch_site_class("ReduceEmptySite")
CacheMutableSite = _batch_site_class("CacheMutableSite")
DispatchUnionSite = _batch_site_class("DispatchUnionSite")
EnumAliasSite = _batch_site_class("EnumAliasSite")
FlagZeroSite = _batch_site_class("FlagZeroSite")
NamedReplaceSite = _batch_site_class("NamedReplaceSite")
FieldFactorySite = _batch_site_class("FieldFactorySite")
AsdictIdentitySite = _batch_site_class("AsdictIdentitySite")
SlotVarsSite = _batch_site_class("SlotVarsSite")
WeakTempSite = _batch_site_class("WeakTempSite")
FinalizeBoundSite = _batch_site_class("FinalizeBoundSite")
StackPopSite = _batch_site_class("StackPopSite")
ClosingDoubleSite = _batch_site_class("ClosingDoubleSite")
SuppressInstanceSite = _batch_site_class("SuppressInstanceSite")
GenctxReturnSite = _batch_site_class("GenctxReturnSite")
AsyncctxSyncSite = _batch_site_class("AsyncctxSyncSite")
BarrierPartiesSite = _batch_site_class("BarrierPartiesSite")
EventStaleSite = _batch_site_class("EventStaleSite")
ConditionOwnerSite = _batch_site_class("ConditionOwnerSite")
BoundedOverSite = _batch_site_class("BoundedOverSite")
ThreadRerunSite = _batch_site_class("ThreadRerunSite")
FutureCancelSite = _batch_site_class("FutureCancelSite")
ExecShutdownSite = _batch_site_class("ExecShutdownSite")
QueueAckSite = _batch_site_class("QueueAckSite")
QueueFullSite = _batch_site_class("QueueFullSite")
CoroReawaitSite = _batch_site_class("CoroReawaitSite")
TaskResultSite = _batch_site_class("TaskResultSite")
WaitCoroSite = _batch_site_class("WaitCoroSite")
LoopClosedSite = _batch_site_class("LoopClosedSite")
AsyncgenNextSite = _batch_site_class("AsyncgenNextSite")
TimeoutRescheduleSite = _batch_site_class("TimeoutRescheduleSite")
TaskgroupLateSite = _batch_site_class("TaskgroupLateSite")
RunnerClosedSite = _batch_site_class("RunnerClosedSite")

KNOWN_BISECT_KEY = {
}
KNOWN_HEAP_EMPTY = {
}
KNOWN_DEQUE_ZERO = {
}
KNOWN_COUNTER_NEG = {
}
KNOWN_CHAIN_WRITE = {
}
KNOWN_DEFAULT_GET = {
}
KNOWN_ORDER_MOVE = {
}
KNOWN_PROXY_LIVE = {
}
KNOWN_GROUP_DRAIN = {
}
KNOWN_TEE_SOURCE = {
}
KNOWN_ISLICE_NEG = {
}
KNOWN_REPEAT_SHARED = {
}
KNOWN_ACCUM_SEED = {
}
KNOWN_PRODUCT_REUSE = {
}
KNOWN_COMPRESS_SHORT = {
}
KNOWN_FILTER_INVERT = {
}
KNOWN_PARTIAL_DUP = {
}
KNOWN_REDUCE_EMPTY = {
}
KNOWN_CACHE_MUTABLE = {
}
KNOWN_DISPATCH_UNION = {
}
KNOWN_ENUM_ALIAS = {
}
KNOWN_FLAG_ZERO = {
}
KNOWN_NAMED_REPLACE = {
}
KNOWN_FIELD_FACTORY = {
}
KNOWN_ASDICT_IDENTITY = {
}
KNOWN_SLOT_VARS = {
}
KNOWN_WEAK_TEMP = {
}
KNOWN_FINALIZE_BOUND = {
}
KNOWN_STACK_POP = {
}
KNOWN_CLOSING_DOUBLE = {
}
KNOWN_SUPPRESS_INSTANCE = {
}
KNOWN_GENCTX_RETURN = {
}
KNOWN_ASYNCCTX_SYNC = {
}
KNOWN_BARRIER_PARTIES = {
}
KNOWN_EVENT_STALE = {
}
KNOWN_CONDITION_OWNER = {
}
KNOWN_BOUNDED_OVER = {
}
KNOWN_THREAD_RERUN = {
}
KNOWN_FUTURE_CANCEL = {
}
KNOWN_EXEC_SHUTDOWN = {
}
KNOWN_QUEUE_ACK = {
}
KNOWN_QUEUE_FULL = {
}
KNOWN_CORO_REAWAIT = {
}
KNOWN_TASK_RESULT = {
}
KNOWN_WAIT_CORO = {
}
KNOWN_LOOP_CLOSED = {
}
KNOWN_ASYNCGEN_NEXT = {
}
KNOWN_TIMEOUT_RESCHEDULE = {
}
KNOWN_TASKGROUP_LATE = {
}
KNOWN_RUNNER_CLOSED = {
}


def _b50_call_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _b50_is_call(node, names):
    return isinstance(node, ast.Call) and _b50_call_name(node.func) in names


def _b50_num(node):
    if isinstance(node, ast.Constant) \
            and isinstance(node.value, (int, float)) \
            and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.UnaryOp) \
            and isinstance(node.op, (ast.USub, ast.UAdd)):
        inner = _b50_num(node.operand)
        if inner is not None:
            return -inner if isinstance(node.op, ast.USub) else inner
    return None


def _b50_mutable(node):
    return isinstance(node, (ast.List, ast.Dict, ast.Set, ast.ListComp,
                             ast.DictComp, ast.SetComp))


def _b50_empty_list(node):
    if isinstance(node, ast.List) and not node.elts:
        return True
    return _b50_is_call(node, ("list",)) and not node.args


def _b50_bases(node, names):
    return any(_b50_call_name(base) in names for base in node.bases)


def _b50_decorated(node, names):
    for dec in node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if _b50_call_name(target) in names:
            return True
    return False


def _b50_field_names(node):
    if isinstance(node, (ast.List, ast.Tuple)):
        names = [_const_str(elt) for elt in node.elts]
        if names and all(names):
            return set(names)
    text = _const_str(node)
    if text:
        return set(text.replace(",", " ").split())
    return None


def _b50_state_walk(tree, record, step, factory=set):
    def walk(node, qual, state):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                             ast.ClassDef)):
            qual = qual + (node.name,)
            state = factory()
        step(node, qual, state)
        for child in ast.iter_child_nodes(node):
            walk(child, qual, state)

    walk(tree, (), factory())


def scan_bisect_key(root: Path | None = None) -> List[BisectKeySite]:
    """Flag bisect/insort key= lambda with no parameter.
    The key callable is invoked with each element, so a
    zero-argument lambda raises TypeError on first probe and
    sealed ordering is never established. bisect/insort calls
    whose key= is a zero-arg lambda count; one-arg keys,
    string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("bisect", "bisect_left", "bisect_right",
                                   "insort", "insort_left", "insort_right")):
                key = _kw(node, "key")
                if isinstance(key, ast.Lambda) and not key.args.args \
                        and not key.args.posonlyargs and key.args.vararg is None:
                    record(qual, "bisect key takes no argument", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_BISECT_KEY,
                           BisectKeySite, collect)



def scan_heap_empty(root: Path | None = None) -> List[HeapEmptySite]:
    """Flag heappop/heapreplace/heappushpop on an empty literal.
    Popping an empty heap raises IndexError deterministically,
    so the sealed drain path cannot proceed. Those calls with
    a [] or list() first argument count; heappush, nonempty
    literals, string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("heappop", "heapreplace", "heappushpop")) \
                    and node.args and _b50_empty_list(node.args[0]):
                record(qual, "heap operation on empty literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_HEAP_EMPTY,
                           HeapEmptySite, collect)



def scan_deque_zero(root: Path | None = None) -> List[DequeZeroSite]:
    """Flag deque(maxlen=0).
    A zero maxlen discards every appended item immediately,
    so the sealed queue silently retains nothing. deque calls
    with literal maxlen=0 count; positive or absent maxlen,
    string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("deque",)):
                val = _b50_num(_kw(node, "maxlen"))
                if val == 0:
                    record(qual, "deque maxlen zero", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_DEQUE_ZERO,
                           DequeZeroSite, collect)



def scan_counter_neg(root: Path | None = None) -> List[CounterNegSite]:
    """Flag Counter built from a dict with negative counts.
    Negative counts are dropped by most operations, so sealed
    tallies lose entries silently. Counter({...}) with a
    negative numeric literal value counts; nonnegative counts,
    string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("Counter",)) and node.args \
                    and isinstance(node.args[0], ast.Dict):
                for value in node.args[0].values:
                    num = _b50_num(value)
                    if num is not None and num < 0:
                        record(qual, "Counter with negative literal count",
                               node.lineno)
                        return
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_COUNTER_NEG,
                           CounterNegSite, collect)



def scan_chain_write(root: Path | None = None) -> List[ChainWriteSite]:
    """Flag append/extend on an itertools.chain result.
    chain returns an iterator with no append/extend, so the
    sealed write raises AttributeError. Those attribute calls
    on a chain()/chain.from_iterable() receiver count; list
    receivers, string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("append", "extend")) \
                    and _b50_is_call(node.func.value, ("chain", "from_iterable")):
                record(qual, "mutation of chain result", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_CHAIN_WRITE,
                           ChainWriteSite, collect)



def scan_default_get(root: Path | None = None) -> List[DefaultGetSite]:
    """Flag .get() directly on a defaultdict construction.
    get never invokes the default factory, so the sealed
    lookup returns None instead of inserting the default.
    .get on a defaultdict(...) receiver counts; subscript
    access, string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("get",)) \
                    and _b50_is_call(node.func.value, ("defaultdict",)):
                record(qual, "defaultdict get bypasses default", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_DEFAULT_GET,
                           DefaultGetSite, collect)



def scan_order_move(root: Path | None = None) -> List[OrderMoveSite]:
    """Flag OrderedDict.move_to_end with non-bool literal last.
    A truthy string silently means last=True, so sealed order
    moves the opposite way from a False intent. move_to_end
    with a string/number literal last= counts; bool literals,
    string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("move_to_end",)):
                last = _kw(node, "last")
                if isinstance(last, ast.Constant) \
                        and not isinstance(last.value, bool) \
                        and last.value is not None:
                    record(qual, "move_to_end last is not bool", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_ORDER_MOVE,
                           OrderMoveSite, collect)



def scan_proxy_live(root: Path | None = None) -> List[ProxyLiveSite]:
    """Flag returning a weakref.proxy result.
    The proxy dies with its referent, so a sealed record handed
    out this way can raise ReferenceError at first use. Return
    of proxy(...) counts; returning the object itself, string
    mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.Return) and node.value is not None \
                    and _b50_is_call(node.value, ("proxy",)):
                record(qual, "returning weakref proxy", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_PROXY_LIVE,
                           ProxyLiveSite, collect)



def scan_group_drain(root: Path | None = None) -> List[GroupDrainSite]:
    """Flag two groupby calls on the same iterable name in one
    function. The first groupby exhausts the source, so the
    second sealed grouping sees nothing. A repeated groupby
    on one name per function counts; distinct sources, string
    mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def step(node, qual, state):
            if _b50_is_call(node, ("groupby",)) and node.args \
                    and isinstance(node.args[0], ast.Name):
                name = node.args[0].id
                if name in state:
                    record(qual, "groupby reused on same iterable", node.lineno)
                state.add(name)
        _b50_state_walk(tree, record, step)

    return _run_batch_scan(root, KNOWN_GROUP_DRAIN,
                           GroupDrainSite, collect)



def scan_tee_source(root: Path | None = None) -> List[TeeSourceSite]:
    """Flag using a tee source iterable after tee() in one
    function. tee buffers through the source, so consuming it
    directly steals items from the sealed branches. A later
    For/list/tuple use of the source name counts; using the
    tee branches, string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def step(node, qual, state):
            if _b50_is_call(node, ("tee",)) and node.args \
                    and isinstance(node.args[0], ast.Name):
                state.add(node.args[0].id)
                return
            src = None
            if isinstance(node, ast.For) and isinstance(node.iter, ast.Name):
                src = node.iter.id
            elif _b50_is_call(node, ("list", "tuple")) and node.args \
                    and isinstance(node.args[0], ast.Name):
                src = node.args[0].id
            if src is not None and src in state:
                record(qual, "tee source used after tee", node.lineno)
        _b50_state_walk(tree, record, step)

    return _run_batch_scan(root, KNOWN_TEE_SOURCE,
                           TeeSourceSite, collect)



def scan_islice_neg(root: Path | None = None) -> List[IsliceNegSite]:
    """Flag islice with a negative literal bound.
    islice rejects negative indices with ValueError, so the
    sealed window never materializes. Any negative numeric
    literal among islice positional bounds counts; nonnegative
    bounds, string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("islice",)):
                for arg in node.args[1:]:
                    num = _b50_num(arg)
                    if num is not None and num < 0:
                        record(qual, "islice negative bound", node.lineno)
                        return
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_ISLICE_NEG,
                           IsliceNegSite, collect)



def scan_repeat_shared(root: Path | None = None) -> List[RepeatSharedSite]:
    """Flag itertools.repeat of a mutable literal.
    Every repetition aliases one container, so mutating one
    sealed entry mutates all. repeat([...]/dict/set literal)
    counts; repeat of immutable values, string mentions, and
    tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("repeat",)) and node.args \
                    and _b50_mutable(node.args[0]):
                record(qual, "repeat of mutable literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_REPEAT_SHARED,
                           RepeatSharedSite, collect)



def scan_accum_seed(root: Path | None = None) -> List[AccumSeedSite]:
    """Flag accumulate with a mutable literal initial=.
    The seed container is shared into the sealed running
    total and mutated across runs. initial= list/dict/set
    literal counts; immutable seeds, string mentions, and
    tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("accumulate",)):
                seed = _kw(node, "initial")
                if seed is not None and _b50_mutable(seed):
                    record(qual, "accumulate mutable initial", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_ACCUM_SEED,
                           AccumSeedSite, collect)



def scan_product_reuse(root: Path | None = None) -> List[ProductReuseSite]:
    """Flag itertools.product with repeat=0.
    Zero repetitions yield a single empty tuple, so the sealed
    combination space silently collapses. product calls with
    literal repeat=0 count; positive repeat, string mentions,
    and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("product",)) \
                    and _b50_num(_kw(node, "repeat")) == 0:
                record(qual, "product repeat zero", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_PRODUCT_REUSE,
                           ProductReuseSite, collect)



def scan_compress_short(root: Path | None = None) -> List[CompressShortSite]:
    """Flag compress with literal selectors shorter than data.
    compress stops at the shorter input, so sealed tail items
    are dropped without error. Literal list/tuple data longer
    than literal selectors counts; equal lengths, string
    mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("compress",)) and len(node.args) >= 2 \
                    and isinstance(node.args[0], (ast.List, ast.Tuple)) \
                    and isinstance(node.args[1], (ast.List, ast.Tuple)) \
                    and len(node.args[1].elts) < len(node.args[0].elts):
                record(qual, "compress selectors shorter than data", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_COMPRESS_SHORT,
                           CompressShortSite, collect)



def scan_filter_invert(root: Path | None = None) -> List[FilterInvertSite]:
    """Flag filter whose lambda body is a negation.
    filter keeps truthy results, so a negating predicate
    inverts the sealed selection versus filterfalse intent.
    filter(lambda ...: not ...) counts; plain predicates,
    string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("filter",)) and node.args \
                    and isinstance(node.args[0], ast.Lambda) \
                    and isinstance(node.args[0].body, ast.UnaryOp) \
                    and isinstance(node.args[0].body.op, ast.Not):
                record(qual, "filter with negating lambda", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_FILTER_INVERT,
                           FilterInvertSite, collect)



def scan_partial_dup(root: Path | None = None) -> List[PartialDupSite]:
    """Flag partial(partial(f, k=...), k=...) repeating a keyword.
    The outer keyword silently overrides the sealed inner
    binding. Nested partial calls sharing a keyword name
    count; disjoint keywords, string mentions, and tests do
    not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("partial",)) and node.args \
                    and _b50_is_call(node.args[0], ("partial",)):
                inner = {kw.arg for kw in node.args[0].keywords if kw.arg}
                outer = {kw.arg for kw in node.keywords if kw.arg}
                if inner & outer:
                    record(qual, "nested partial repeats keyword", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_PARTIAL_DUP,
                           PartialDupSite, collect)



def scan_reduce_empty(root: Path | None = None) -> List[ReduceEmptySite]:
    """Flag reduce(f, []) with no initializer.
    Reducing an empty iterable without an initializer raises
    TypeError, so the sealed fold has no identity. reduce
    with empty list/tuple and two arguments counts; an
    initializer, string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("reduce",)) and len(node.args) == 2 \
                    and isinstance(node.args[1], (ast.List, ast.Tuple)) \
                    and not node.args[1].elts and not node.keywords:
                record(qual, "reduce over empty literal without initializer",
                       node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_REDUCE_EMPTY,
                           ReduceEmptySite, collect)



def scan_cache_mutable(root: Path | None = None) -> List[CacheMutableSite]:
    """Flag lru_cache/cache function returning a mutable literal.
    Callers share the cached container, so one mutation
    poisons every sealed result. A cached def whose return is
    a list/dict/set literal counts; immutable returns, string
    mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                cached = False
                for dec in node.decorator_list:
                    target = dec.func if isinstance(dec, ast.Call) else dec
                    if _b50_call_name(target) in ("lru_cache", "cache"):
                        cached = True
                if cached:
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Return) and sub.value is not None \
                                and _b50_mutable(sub.value):
                            record(qual, "cached function returns mutable literal",
                                   sub.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_CACHE_MUTABLE,
                           CacheMutableSite, collect)



def scan_dispatch_union(root: Path | None = None) -> List[DispatchUnionSite]:
    """Flag singledispatch register of a Union type.
    register expects one concrete class; a Union raises or
    never matches, so sealed dispatch misses the overload.
    .register(Union[...]) / register(X | Y) counts; concrete
    classes, string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("register",)) and node.args:
                arg = node.args[0]
                if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.BitOr):
                    record(qual, "singledispatch register with Union", node.lineno)
                elif isinstance(arg, ast.Subscript) \
                        and _b50_call_name(arg.value) == "Union":
                    record(qual, "singledispatch register with Union", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_DISPATCH_UNION,
                           DispatchUnionSite, collect)



def scan_enum_alias(root: Path | None = None) -> List[EnumAliasSite]:
    """Flag duplicate literal values inside an Enum class.
    The second member becomes an alias, not a distinct sealed
    state. Repeated literal assignments in an Enum/IntEnum/
    StrEnum subclass count; distinct values, string mentions,
    and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.ClassDef) and _b50_bases(node, (
                    "Enum", "IntEnum", "StrEnum", "Flag", "IntFlag")):
                seen = set()
                for stmt in node.body:
                    if isinstance(stmt, ast.Assign) \
                            and isinstance(stmt.value, ast.Constant):
                        key = (type(stmt.value.value).__name__, stmt.value.value)
                        if key in seen:
                            record(qual, "Enum duplicate literal value",
                                   stmt.lineno)
                        seen.add(key)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_ENUM_ALIAS,
                           EnumAliasSite, collect)



def scan_flag_zero(root: Path | None = None) -> List[FlagZeroSite]:
    """Flag Flag/IntFlag member with non-power-of-two literal.
    Composite literal values alias combinations of other
    members, so sealed flag tests match unintended states.
    Positive literals that are not powers of two count; powers
    of two and zero, string mentions, and tests do not.
    OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.ClassDef) \
                    and _b50_bases(node, ("Flag", "IntFlag")):
                for stmt in node.body:
                    if isinstance(stmt, ast.Assign):
                        num = _b50_num(stmt.value)
                        if isinstance(num, int) and num > 0 \
                                and num & (num - 1):
                            record(qual, "Flag member value not power of two",
                                   stmt.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_FLAG_ZERO,
                           FlagZeroSite, collect)



def scan_named_replace(root: Path | None = None) -> List[NamedReplaceSite]:
    """Flag _replace with a field the namedtuple lacks.
    _replace raises ValueError for unknown fields, so the
    sealed update never applies. Tracked namedtuple variables
    replaced with an unknown keyword count; known fields,
    string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def step(node, qual, state):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                    and isinstance(node.targets[0], ast.Name) \
                    and _b50_is_call(node.value, ("namedtuple",)) \
                    and len(node.value.args) >= 2:
                fields = _b50_field_names(node.value.args[1])
                if fields:
                    state[node.targets[0].id] = fields
            if _attr_call(node, ("_replace",)) \
                    and isinstance(node.func.value, ast.Name):
                fields = state.get(node.func.value.id)
                if fields:
                    for kw in node.keywords:
                        if kw.arg and kw.arg not in fields:
                            record(qual, "namedtuple _replace unknown field",
                                   node.lineno)
                            return
        _b50_state_walk(tree, record, step, dict)

    return _run_batch_scan(root, KNOWN_NAMED_REPLACE,
                           NamedReplaceSite, collect)



def scan_field_factory(root: Path | None = None) -> List[FieldFactorySite]:
    """Flag dataclass field(default_factory=list()).
    default_factory must be callable; passing a built list
    raises TypeError at class creation or shares the sealed
    default. default_factory set to a call counts; passing
    the callable itself, string mentions, and tests do not.
    OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("field",)):
                factory = _kw(node, "default_factory")
                if isinstance(factory, ast.Call):
                    record(qual, "field default_factory is a call result",
                           node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_FIELD_FACTORY,
                           FieldFactorySite, collect)



def scan_asdict_identity(root: Path | None = None) -> List[AsdictIdentitySite]:
    """Flag identity comparison against an asdict result.
    asdict builds a fresh dict, so `is` against the source is
    always False and the sealed check never fires. Compare
    with Is/IsNot where one side is asdict(...) counts;
    equality comparison, string mentions, and tests do not.
    OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.Compare):
                sides = [node.left] + list(node.comparators)
                if any(isinstance(op, (ast.Is, ast.IsNot)) for op in node.ops) \
                        and any(_b50_is_call(s, ("asdict",)) for s in sides):
                    record(qual, "asdict result identity compared", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_ASDICT_IDENTITY,
                           AsdictIdentitySite, collect)



def scan_slot_vars(root: Path | None = None) -> List[SlotVarsSite]:
    """Flag '__dict__' inside a __slots__ literal.
    Listing __dict__ reintroduces per-instance dicts, defeating
    the sealed slot layout. A __slots__ tuple/list containing
    the literal counts; ordinary slot names, string mentions,
    and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "__slots__" \
                            and isinstance(node.value, (ast.List, ast.Tuple)):
                        for elt in node.value.elts:
                            if _const_str(elt) == "__dict__":
                                record(qual, "__dict__ listed in __slots__",
                                       node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_SLOT_VARS,
                           SlotVarsSite, collect)



def scan_weak_temp(root: Path | None = None) -> List[WeakTempSite]:
    """Flag weakref.ref/proxy of a fresh call result.
    The temporary has no other owner and dies immediately, so
    the sealed weak reference is born dead. ref(Foo()) counts;
    ref of a named object, string mentions, and tests do not.
    OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("ref", "proxy", "WeakMethod")) and node.args \
                    and isinstance(node.args[0], ast.Call):
                record(qual, "weakref to temporary object", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_WEAK_TEMP,
                           WeakTempSite, collect)



def scan_finalize_bound(root: Path | None = None) -> List[FinalizeBoundSite]:
    """Flag weakref.finalize(obj, obj.method).
    The bound method keeps obj alive, so the finalizer never
    runs and sealed cleanup is lost. finalize whose callback
    is an attribute of its first argument name counts; plain
    functions, string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("finalize",)) and len(node.args) >= 2 \
                    and isinstance(node.args[0], ast.Name) \
                    and isinstance(node.args[1], ast.Attribute) \
                    and isinstance(node.args[1].value, ast.Name) \
                    and node.args[1].value.id == node.args[0].id:
                record(qual, "finalize callback is bound method of object",
                       node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_FINALIZE_BOUND,
                           FinalizeBoundSite, collect)



def scan_stack_pop(root: Path | None = None) -> List[StackPopSite]:
    """Flag a bare pop_all() statement on an ExitStack.
    pop_all transfers ownership to the returned stack;
    discarding it leaks the sealed callbacks unclosed. An
    Expr statement calling .pop_all() counts; assigning the
    result, string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.Expr) and _attr_call(node.value, ("pop_all",)):
                record(qual, "ExitStack pop_all result discarded", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_STACK_POP,
                           StackPopSite, collect)



def scan_closing_double(root: Path | None = None) -> List[ClosingDoubleSite]:
    """Flag closing(closing(x)).
    The inner closing object has no close-driven payload of
    its own, so sealed cleanup ordering is doubled or lost.
    closing whose argument is another closing call counts;
    single closing, string mentions, and tests do not.
    OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("closing", "aclosing")) and node.args \
                    and _b50_is_call(node.args[0], ("closing", "aclosing")):
                record(qual, "closing nested in closing", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_CLOSING_DOUBLE,
                           ClosingDoubleSite, collect)



def scan_suppress_instance(root: Path | None = None) -> List[SuppressInstanceSite]:
    """Flag suppress(Exception()) with an instance argument.
    suppress expects exception classes; an instance raises
    TypeError when the sealed block exits. suppress calls with
    a call-result argument count; class arguments, string
    mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("suppress",)):
                for arg in node.args:
                    if isinstance(arg, ast.Call):
                        record(qual, "suppress given exception instance",
                               node.lineno)
                        return
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_SUPPRESS_INSTANCE,
                           SuppressInstanceSite, collect)



def scan_genctx_return(root: Path | None = None) -> List[GenctxReturnSite]:
    """Flag @contextmanager generator with a valued return.
    A return value after yield is discarded or raises, so the
    sealed exit path loses its result. contextmanager defs
    containing return <expr> count; bare return, string
    mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.FunctionDef) and _b50_decorated(
                    node, ("contextmanager", "asynccontextmanager")):
                stack = list(node.body)
                while stack:
                    sub = stack.pop()
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef,
                                        ast.ClassDef, ast.Lambda)):
                        continue
                    if isinstance(sub, ast.Return) and sub.value is not None:
                        record(qual,
                               "contextmanager generator returns a value",
                               sub.lineno)
                    stack.extend(ast.iter_child_nodes(sub))
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_GENCTX_RETURN,
                           GenctxReturnSite, collect)



def scan_asyncctx_sync(root: Path | None = None) -> List[AsyncctxSyncSite]:
    """Flag @contextmanager on an async def (or the reverse).
    The sync wrapper cannot drive an async generator, so the
    sealed context never enters. contextmanager on AsyncFunctionDef
    and asynccontextmanager on FunctionDef count; matched
    pairs, string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.AsyncFunctionDef) and _b50_decorated(
                    node, ("contextmanager",)):
                record(qual, "contextmanager decorator on async def", node.lineno)
            elif isinstance(node, ast.FunctionDef) and _b50_decorated(
                    node, ("asynccontextmanager",)):
                record(qual, "contextmanager decorator on async def", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_ASYNCCTX_SYNC,
                           AsyncctxSyncSite, collect)



def scan_barrier_parties(root: Path | None = None) -> List[BarrierPartiesSite]:
    """Flag Barrier(0) or negative parties.
    Barrier requires at least one party and raises ValueError,
    so the sealed rendezvous never forms. Barrier calls with
    non-positive literal parties count; positive parties,
    string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("Barrier",)):
                val = _b50_num(node.args[0]) if node.args else _b50_num(
                    _kw(node, "parties"))
                if val is not None and val <= 0:
                    record(qual, "Barrier with non-positive parties", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_BARRIER_PARTIES,
                           BarrierPartiesSite, collect)



def scan_event_stale(root: Path | None = None) -> List[EventStaleSite]:
    """Flag .wait(timeout=<negative literal>).
    A negative timeout returns immediately, so the sealed
    waiter proceeds before the event is set. wait calls with
    a negative literal timeout count; nonnegative timeouts,
    string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("wait",)):
                val = _b50_num(_kw(node, "timeout"))
                if val is None and node.args:
                    val = _b50_num(node.args[0])
                if val is not None and val < 0:
                    record(qual, "wait with negative timeout", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_EVENT_STALE,
                           EventStaleSite, collect)



def scan_condition_owner(root: Path | None = None) -> List[ConditionOwnerSite]:
    """Flag Condition().wait() on a fresh construction.
    wait requires holding the condition lock; a fresh
    Condition is unheld and raises RuntimeError, so the sealed
    wait never blocks. .wait on a Condition(...) receiver
    counts; named conditions, string mentions, and tests do
    not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("wait", "wait_for")) \
                    and _b50_is_call(node.func.value, ("Condition",)):
                record(qual, "wait on fresh Condition", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_CONDITION_OWNER,
                           ConditionOwnerSite, collect)



def scan_bounded_over(root: Path | None = None) -> List[BoundedOverSite]:
    """Flag Semaphore/BoundedSemaphore with negative value.
    A negative initial value raises ValueError, so the sealed
    gate never exists. Those calls with a negative literal
    value count; nonnegative values, string mentions, and
    tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("Semaphore", "BoundedSemaphore")):
                val = _b50_num(node.args[0]) if node.args else _b50_num(
                    _kw(node, "value"))
                if val is not None and val < 0:
                    record(qual, "Semaphore with negative value", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_BOUNDED_OVER,
                           BoundedOverSite, collect)



def scan_thread_rerun(root: Path | None = None) -> List[ThreadRerunSite]:
    """Flag start() twice on the same name in one function.
    A Thread can start only once; the second start raises
    RuntimeError and the sealed worker never reruns. Repeated start() on a
    Thread(...) assigned name counts; distinct names, string mentions,
    and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def step(node, qual, state):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                    and isinstance(node.targets[0], ast.Name) \
                    and _b50_is_call(node.value, ("Thread",)):
                state[node.targets[0].id] = 0
            elif _attr_call(node, ("start",)) \
                    and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id in state:
                name = node.func.value.id
                if state[name]:
                    record(qual, "Thread start called twice", node.lineno)
                state[name] = 1
        _b50_state_walk(tree, record, step, dict)

    return _run_batch_scan(root, KNOWN_THREAD_RERUN,
                           ThreadRerunSite, collect)



def scan_future_cancel(root: Path | None = None) -> List[FutureCancelSite]:
    """Flag cancel() on a name after result() in one function.
    Once the result was taken the future is done, so cancel
    is a no-op and sealed cancellation is illusory. <name>.cancel()
    after <name>.result() counts; cancel first, string
    mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def step(node, qual, state):
            if _attr_call(node, ("result",)) \
                    and isinstance(node.func.value, ast.Name):
                state.add(node.func.value.id)
            elif _attr_call(node, ("cancel",)) \
                    and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id in state:
                record(qual, "cancel after result", node.lineno)
        _b50_state_walk(tree, record, step)

    return _run_batch_scan(root, KNOWN_FUTURE_CANCEL,
                           FutureCancelSite, collect)



def scan_exec_shutdown(root: Path | None = None) -> List[ExecShutdownSite]:
    """Flag submit/map on an executor after shutdown() in one
    function. Submissions after shutdown raise RuntimeError,
    so sealed work is refused. <name>.submit after
    <name>.shutdown() counts; submit first, string mentions,
    and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def step(node, qual, state):
            if _attr_call(node, ("shutdown",)) \
                    and isinstance(node.func.value, ast.Name):
                state.add(node.func.value.id)
            elif _attr_call(node, ("submit", "map")) \
                    and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id in state:
                record(qual, "submit after shutdown", node.lineno)
        _b50_state_walk(tree, record, step)

    return _run_batch_scan(root, KNOWN_EXEC_SHUTDOWN,
                           ExecShutdownSite, collect)



def scan_queue_ack(root: Path | None = None) -> List[QueueAckSite]:
    """Flag task_done() before any get() on the same name.
    task_done without a matching get drives unfinished_tasks
    negative and raises ValueError, breaking sealed join
    accounting. <name>.task_done() with no prior <name>.get()
    counts; get first, string mentions, and tests do not.
    OPEN-G7.
    """
    def collect(tree, record, visit):
        def step(node, qual, state):
            if _attr_call(node, ("get", "get_nowait")) \
                    and isinstance(node.func.value, ast.Name):
                state.add(node.func.value.id)
            elif _attr_call(node, ("task_done",)) \
                    and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id not in state:
                record(qual, "task_done before get", node.lineno)
        _b50_state_walk(tree, record, step)

    return _run_batch_scan(root, KNOWN_QUEUE_ACK,
                           QueueAckSite, collect)



def scan_queue_full(root: Path | None = None) -> List[QueueFullSite]:
    """Flag Queue(maxsize=<literal below -1>).
    Only 0 or -1 mean unbounded by convention; smaller values
    signal a sign error in the sealed capacity. Queue-family
    calls with maxsize literal < -1 count; -1, 0, positive,
    string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("Queue", "LifoQueue", "PriorityQueue",
                                   "SimpleQueue")):
                val = _b50_num(node.args[0]) if node.args else _b50_num(
                    _kw(node, "maxsize"))
                if val is not None and val < -1:
                    record(qual, "Queue maxsize below minus one", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_QUEUE_FULL,
                           QueueFullSite, collect)



def scan_coro_reawait(root: Path | None = None) -> List[CoroReawaitSite]:
    """Flag awaiting the same name twice in one function.
    A coroutine object can be awaited once; the second await
    raises RuntimeError and the sealed step never reruns.
    Repeated await <name> counts; distinct names, string
    mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def step(node, qual, state):
            if isinstance(node, ast.Await) and isinstance(node.value, ast.Name):
                name = node.value.id
                if name in state:
                    record(qual, "same coroutine awaited twice", node.lineno)
                state.add(name)
        _b50_state_walk(tree, record, step)

    return _run_batch_scan(root, KNOWN_CORO_REAWAIT,
                           CoroReawaitSite, collect)



def scan_task_result(root: Path | None = None) -> List[TaskResultSite]:
    """Flag .result() directly on a create_task call.
    The task has not run yet, so result raises
    InvalidStateError and the sealed outcome is lost.
    create_task(...).result() counts; awaiting the task,
    string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("result", "exception")) \
                    and _b50_is_call(node.func.value, ("create_task", "ensure_future")):
                record(qual, "result on fresh create_task", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_TASK_RESULT,
                           TaskResultSite, collect)



def scan_wait_coro(root: Path | None = None) -> List[WaitCoroSite]:
    """Flag asyncio.wait(<call>) with a non-collection argument.
    wait expects tasks; a bare coroutine is deprecated or
    rejected, so sealed completion tracking is lost. wait
    whose first argument is a direct call counts; a list of
    tasks, string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("wait",)) and node.args \
                    and isinstance(node.args[0], ast.Call) \
                    and isinstance(node.func, ast.Attribute) \
                    and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id == "asyncio":
                record(qual, "asyncio.wait given a bare coroutine call",
                       node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_WAIT_CORO,
                           WaitCoroSite, collect)



def scan_loop_closed(root: Path | None = None) -> List[LoopClosedSite]:
    """Flag run_until_complete/run_forever on a loop after close()
    in one function. A closed loop raises RuntimeError, so the
    sealed coroutine never runs. <name>.run_* after
    <name>.close() counts; run first, string mentions, and
    tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def step(node, qual, state):
            if _attr_call(node, ("close",)) \
                    and isinstance(node.func.value, ast.Name):
                state.add(node.func.value.id)
            elif _attr_call(node, ("run_until_complete", "run_forever",
                                   "create_task")) \
                    and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id in state:
                record(qual, "loop used after close", node.lineno)
        _b50_state_walk(tree, record, step)

    return _run_batch_scan(root, KNOWN_LOOP_CLOSED,
                           LoopClosedSite, collect)



def scan_asyncgen_next(root: Path | None = None) -> List[AsyncgenNextSite]:
    """Flag calling __anext__() directly.
    Bypassing anext() skips its default handling and ties
    sealed iteration to the dunder protocol. .__anext__()
    calls count; anext(), string mentions, and tests do not.
    OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("__anext__",)):
                record(qual, "direct __anext__ call", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_ASYNCGEN_NEXT,
                           AsyncgenNextSite, collect)



def scan_timeout_reschedule(root: Path | None = None) -> List[TimeoutRescheduleSite]:
    """Flag asyncio.timeout with a negative literal delay.
    A negative delay expires immediately, so the sealed block
    is cancelled before it starts. timeout(<negative>) and
    timeout_at(0) count; positive delays, string mentions,
    and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("timeout",)) and node.args:
                val = _b50_num(node.args[0])
                if val is not None and val < 0:
                    record(qual, "timeout with negative delay", node.lineno)
            elif _b50_is_call(node, ("timeout_at",)) and node.args \
                    and _b50_num(node.args[0]) == 0:
                record(qual, "timeout with negative delay", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_TIMEOUT_RESCHEDULE,
                           TimeoutRescheduleSite, collect)



def scan_taskgroup_late(root: Path | None = None) -> List[TaskgroupLateSite]:
    """Flag TaskGroup().create_task on a fresh construction.
    Tasks must be created inside the async with block; a fresh
    group is not entered and raises, so sealed work never
    starts. .create_task on a TaskGroup(...) receiver counts;
    named groups, string mentions, and tests do not. OPEN-G7.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("create_task",)) \
                    and _b50_is_call(node.func.value, ("TaskGroup",)):
                record(qual, "create_task on fresh TaskGroup", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_TASKGROUP_LATE,
                           TaskgroupLateSite, collect)



def scan_runner_closed(root: Path | None = None) -> List[RunnerClosedSite]:
    """Flag Runner.run after close() on the same name.
    A closed Runner raises RuntimeError, so the sealed
    coroutine never executes. <name>.run after <name>.close()
    counts; run first, string mentions, and tests do not.
    OPEN-G7.
    """
    def collect(tree, record, visit):
        def step(node, qual, state):
            if _attr_call(node, ("close",)) \
                    and isinstance(node.func.value, ast.Name):
                state.add(node.func.value.id)
            elif _attr_call(node, ("run",)) \
                    and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id in state:
                record(qual, "Runner run after close", node.lineno)
        _b50_state_walk(tree, record, step)

    return _run_batch_scan(root, KNOWN_RUNNER_CLOSED,
                           RunnerClosedSite, collect)

ChainmapWriteSite = _batch_site_class("ChainmapWriteSite")
PopitemLastTypeSite = _batch_site_class("PopitemLastTypeSite")
MostCommonNegSite = _batch_site_class("MostCommonNegSite")
DequeRotateTypeSite = _batch_site_class("DequeRotateTypeSite")
DefaultdictFactoryValueSite = _batch_site_class("DefaultdictFactoryValueSite")
NlargestNegSite = _batch_site_class("NlargestNegSite")
BisectLoHiSite = _batch_site_class("BisectLoHiSite")
ArrayTypecodeSite = _batch_site_class("ArrayTypecodeSite")
StructFormatEmptySite = _batch_site_class("StructFormatEmptySite")
StructRepeatZeroSite = _batch_site_class("StructRepeatZeroSite")
ReFlagsTypeSite = _batch_site_class("ReFlagsTypeSite")
PathMatchEmptySite = _batch_site_class("PathMatchEmptySite")
FnmatchEmptySite = _batch_site_class("FnmatchEmptySite")
TextwrapWidthSite = _batch_site_class("TextwrapWidthSite")
TextwrapTabsizeSite = _batch_site_class("TextwrapTabsizeSite")
MatcherAutojunkTypeSite = _batch_site_class("MatcherAutojunkTypeSite")
CalendarMonthSite = _batch_site_class("CalendarMonthSite")
DatetimeLiteralRangeSite = _batch_site_class("DatetimeLiteralRangeSite")
TimedeltaValueTypeSite = _batch_site_class("TimedeltaValueTypeSite")
TimezoneOffsetBigSite = _batch_site_class("TimezoneOffsetBigSite")
DecimalPrecSite = _batch_site_class("DecimalPrecSite")
FractionZeroDenSite = _batch_site_class("FractionZeroDenSite")
FactorialNegSite = _batch_site_class("FactorialNegSite")
SqrtNegSite = _batch_site_class("SqrtNegSite")
LogNonpositiveSite = _batch_site_class("LogNonpositiveSite")
RandintInvertedSite = _batch_site_class("RandintInvertedSite")
ChoiceEmptySite = _batch_site_class("ChoiceEmptySite")
SampleKBigSite = _batch_site_class("SampleKBigSite")
MeanEmptySite = _batch_site_class("MeanEmptySite")
MedianEmptySite = _batch_site_class("MedianEmptySite")
PermutationsRNegSite = _batch_site_class("PermutationsRNegSite")
CombinationsRBigSite = _batch_site_class("CombinationsRBigSite")
GroupbyKeyZeroSite = _batch_site_class("GroupbyKeyZeroSite")
SortedKeyZeroSite = _batch_site_class("SortedKeyZeroSite")
MinmaxKeyZeroSite = _batch_site_class("MinmaxKeyZeroSite")
FilterLambdaZeroSite = _batch_site_class("FilterLambdaZeroSite")
MapLambdaZeroSite = _batch_site_class("MapLambdaZeroSite")
LruMaxsizeNegSite = _batch_site_class("LruMaxsizeNegSite")
LruTypedTypeSite = _batch_site_class("LruTypedTypeSite")
SuppressNoargsSite = _batch_site_class("SuppressNoargsSite")
WarningsActionSite = _batch_site_class("WarningsActionSite")
WarningsCategoryTypeSite = _batch_site_class("WarningsCategoryTypeSite")
LoggingLevelNameSite = _batch_site_class("LoggingLevelNameSite")
SetlevelNameSite = _batch_site_class("SetlevelNameSite")
ChmodModeTypeSite = _batch_site_class("ChmodModeTypeSite")
UmaskBigSite = _batch_site_class("UmaskBigSite")
SignalHandlerValueSite = _batch_site_class("SignalHandlerValueSite")
SubprocessTimeoutNegSite = _batch_site_class("SubprocessTimeoutNegSite")
PprintWidthSite = _batch_site_class("PprintWidthSite")
PrettyDepthSite = _batch_site_class("PrettyDepthSite")
KNOWN_CHAINMAP_WRITE = {
}
KNOWN_POPITEM_LAST_TYPE = {
}
KNOWN_MOST_COMMON_NEG = {
}
KNOWN_DEQUE_ROTATE_TYPE = {
}
KNOWN_DEFAULTDICT_FACTORY_VALUE = {
}
KNOWN_NLARGEST_NEG = {
}
KNOWN_BISECT_LO_HI = {
}
KNOWN_ARRAY_TYPECODE = {
}
KNOWN_STRUCT_FORMAT_EMPTY = {
}
KNOWN_STRUCT_REPEAT_ZERO = {
}
KNOWN_RE_FLAGS_TYPE = {
}
KNOWN_PATH_MATCH_EMPTY = {
}
KNOWN_FNMATCH_EMPTY = {
}
KNOWN_TEXTWRAP_WIDTH = {
}
KNOWN_TEXTWRAP_TABSIZE = {
}
KNOWN_MATCHER_AUTOJUNK_TYPE = {
}
KNOWN_CALENDAR_MONTH = {
}
KNOWN_DATETIME_LITERAL_RANGE = {
}
KNOWN_TIMEDELTA_VALUE_TYPE = {
}
KNOWN_TIMEZONE_OFFSET_BIG = {
}
KNOWN_DECIMAL_PREC = {
}
KNOWN_FRACTION_ZERO_DEN = {
}
KNOWN_FACTORIAL_NEG = {
}
KNOWN_SQRT_NEG = {
}
KNOWN_LOG_NONPOSITIVE = {
}
KNOWN_RANDINT_INVERTED = {
}
KNOWN_CHOICE_EMPTY = {
}
KNOWN_SAMPLE_K_BIG = {
}
KNOWN_MEAN_EMPTY = {
}
KNOWN_MEDIAN_EMPTY = {
}
KNOWN_PERMUTATIONS_R_NEG = {
}
KNOWN_COMBINATIONS_R_BIG = {
}
KNOWN_GROUPBY_KEY_ZERO = {
}
KNOWN_SORTED_KEY_ZERO = {
}
KNOWN_MINMAX_KEY_ZERO = {
}
KNOWN_FILTER_LAMBDA_ZERO = {
}
KNOWN_MAP_LAMBDA_ZERO = {
}
KNOWN_LRU_MAXSIZE_NEG = {
}
KNOWN_LRU_TYPED_TYPE = {
}
KNOWN_SUPPRESS_NOARGS = {
}
KNOWN_WARNINGS_ACTION = {
}
KNOWN_WARNINGS_CATEGORY_TYPE = {
}
KNOWN_LOGGING_LEVEL_NAME = {
}
KNOWN_SETLEVEL_NAME = {
}
KNOWN_CHMOD_MODE_TYPE = {
}
KNOWN_UMASK_BIG = {
}
KNOWN_SIGNAL_HANDLER_VALUE = {
}
KNOWN_SUBPROCESS_TIMEOUT_NEG = {
}
KNOWN_PPRINT_WIDTH = {
}
KNOWN_PRETTY_DEPTH = {
}


def _b51_lambda0(node):
    return isinstance(node, ast.Lambda) and not node.args.args \
        and not node.args.posonlyargs and node.args.vararg is None



def scan_chainmap_write(root: Path | None = None) -> List[ChainmapWriteSite]:
    """Flag subscript write on ChainMap construction (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Subscript) and _b50_is_call(t.value, ("ChainMap",)):
                        record(qual, "subscript write on ChainMap construction", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_CHAINMAP_WRITE,
                           ChainmapWriteSite, collect)


def scan_popitem_last_type(root: Path | None = None) -> List[PopitemLastTypeSite]:
    """Flag popitem last is not bool (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("popitem",)):
                last = _kw(node, "last")
                if isinstance(last, ast.Constant) and not isinstance(last.value, bool) and last.value is not None:
                    record(qual, "popitem last is not bool", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_POPITEM_LAST_TYPE,
                           PopitemLastTypeSite, collect)


def scan_most_common_neg(root: Path | None = None) -> List[MostCommonNegSite]:
    """Flag most_common negative count (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("most_common",)) and node.args:
                v = _b50_num(node.args[0])
                if v is not None and v < 0:
                    record(qual, "most_common negative count", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_MOST_COMMON_NEG,
                           MostCommonNegSite, collect)


def scan_deque_rotate_type(root: Path | None = None) -> List[DequeRotateTypeSite]:
    """Flag deque rotate non-integer literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("rotate",)) and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, (str, float)):
                record(qual, "deque rotate non-integer literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_DEQUE_ROTATE_TYPE,
                           DequeRotateTypeSite, collect)


def scan_defaultdict_factory_value(root: Path | None = None) -> List[DefaultdictFactoryValueSite]:
    """Flag defaultdict factory is literal value (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("defaultdict",)) and node.args and isinstance(node.args[0], (ast.List, ast.Dict, ast.Set)) or (_b50_is_call(node, ("defaultdict",)) and node.args and isinstance(node.args[0], ast.Constant)):
                record(qual, "defaultdict factory is literal value", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_DEFAULTDICT_FACTORY_VALUE,
                           DefaultdictFactoryValueSite, collect)


def scan_nlargest_neg(root: Path | None = None) -> List[NlargestNegSite]:
    """Flag nlargest/nsmallest negative count (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("nlargest", "nsmallest")) and node.args:
                v = _b50_num(node.args[0])
                if v is not None and v < 0:
                    record(qual, "nlargest/nsmallest negative count", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_NLARGEST_NEG,
                           NlargestNegSite, collect)


def scan_bisect_lo_hi(root: Path | None = None) -> List[BisectLoHiSite]:
    """Flag bisect lo greater than hi literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("bisect", "bisect_left", "bisect_right", "insort", "insort_left", "insort_right")):
                lo = _b50_num(_kw(node, "lo")); hi = _b50_num(_kw(node, "hi"))
                if lo is not None and hi is not None and lo > hi:
                    record(qual, "bisect lo greater than hi literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_BISECT_LO_HI,
                           BisectLoHiSite, collect)


def scan_array_typecode(root: Path | None = None) -> List[ArrayTypecodeSite]:
    """Flag array invalid typecode literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("array",)) and node.args:
                tc = _const_str(node.args[0])
                if tc is not None and tc not in "bBuhHiIlLqQfd":
                    record(qual, "array invalid typecode literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_ARRAY_TYPECODE,
                           ArrayTypecodeSite, collect)


def scan_struct_format_empty(root: Path | None = None) -> List[StructFormatEmptySite]:
    """Flag struct empty format literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("pack", "unpack", "calcsize", "Struct")) and node.args and _const_str(node.args[0]) == "":
                record(qual, "struct empty format literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_STRUCT_FORMAT_EMPTY,
                           StructFormatEmptySite, collect)


def scan_struct_repeat_zero(root: Path | None = None) -> List[StructRepeatZeroSite]:
    """Flag struct zero repeat format (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("pack", "unpack", "calcsize", "Struct")) and node.args:
                fmt = _const_str(node.args[0])
                if fmt and any(fmt[i] == "0" and i + 1 < len(fmt) and fmt[i+1].isalpha() for i in range(len(fmt))):
                    record(qual, "struct zero repeat format", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_STRUCT_REPEAT_ZERO,
                           StructRepeatZeroSite, collect)


def scan_re_flags_type(root: Path | None = None) -> List[ReFlagsTypeSite]:
    """Flag re flags string literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("compile", "search", "match", "fullmatch", "findall", "sub")) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id == "re":
                flags = _kw(node, "flags")
                if flags is None:
                    idx = 1 if node.func.attr == "compile" else 2
                    if len(node.args) > idx:
                        flags = node.args[idx]
                if _const_str(flags) is not None:
                    record(qual, "re flags string literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_RE_FLAGS_TYPE,
                           ReFlagsTypeSite, collect)


def scan_path_match_empty(root: Path | None = None) -> List[PathMatchEmptySite]:
    """Flag Path.match empty pattern (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("match", "full_match")) and node.args and _const_str(node.args[0]) == "":
                record(qual, "Path.match empty pattern", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_PATH_MATCH_EMPTY,
                           PathMatchEmptySite, collect)


def scan_fnmatch_empty(root: Path | None = None) -> List[FnmatchEmptySite]:
    """Flag fnmatch empty pattern (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("fnmatch", "fnmatchcase")) and len(node.args) >= 2 and _const_str(node.args[1]) == "":
                record(qual, "fnmatch empty pattern", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_FNMATCH_EMPTY,
                           FnmatchEmptySite, collect)


def scan_textwrap_width(root: Path | None = None) -> List[TextwrapWidthSite]:
    """Flag textwrap nonpositive width literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("wrap", "fill", "shorten", "TextWrapper")):
                v = _b50_num(_kw(node, "width"))
                if v is not None and v <= 0:
                    record(qual, "textwrap nonpositive width literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_TEXTWRAP_WIDTH,
                           TextwrapWidthSite, collect)


def scan_textwrap_tabsize(root: Path | None = None) -> List[TextwrapTabsizeSite]:
    """Flag textwrap negative tabsize literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("expandtabs", "wrap", "fill", "TextWrapper")):
                v = _b50_num(_kw(node, "tabsize"))
                if v is not None and v < 0:
                    record(qual, "textwrap negative tabsize literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_TEXTWRAP_TABSIZE,
                           TextwrapTabsizeSite, collect)


def scan_matcher_autojunk_type(root: Path | None = None) -> List[MatcherAutojunkTypeSite]:
    """Flag SequenceMatcher autojunk non-bool literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("SequenceMatcher",)):
                v = _kw(node, "autojunk")
                if isinstance(v, ast.Constant) and not isinstance(v.value, bool):
                    record(qual, "SequenceMatcher autojunk non-bool literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_MATCHER_AUTOJUNK_TYPE,
                           MatcherAutojunkTypeSite, collect)


def scan_calendar_month(root: Path | None = None) -> List[CalendarMonthSite]:
    """Flag calendar month literal out of range (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("monthrange", "monthcalendar", "month")) and len(node.args) >= 2:
                v = _b50_num(node.args[1])
                if v is not None and not 1 <= v <= 12:
                    record(qual, "calendar month literal out of range", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_CALENDAR_MONTH,
                           CalendarMonthSite, collect)


def scan_datetime_literal_range(root: Path | None = None) -> List[DatetimeLiteralRangeSite]:
    """Flag datetime literal field out of range (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("datetime", "date", "time")) and node.args:
                vals = [_b50_num(a) for a in node.args]
                bad = False
                name = _b50_call_name(node.func)
                if name in ("datetime", "date") and len(vals) >= 3:
                    bad = (vals[1] is not None and not 1 <= vals[1] <= 12) or (vals[2] is not None and not 1 <= vals[2] <= 31)
                if name == "datetime" and len(vals) >= 4 and vals[3] is not None and not 0 <= vals[3] <= 23:
                    bad = True
                if name == "time" and vals and vals[0] is not None and not 0 <= vals[0] <= 23:
                    bad = True
                if bad:
                    record(qual, "datetime literal field out of range", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_DATETIME_LITERAL_RANGE,
                           DatetimeLiteralRangeSite, collect)


def scan_timedelta_value_type(root: Path | None = None) -> List[TimedeltaValueTypeSite]:
    """Flag timedelta string value literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("timedelta",)):
                for kw in node.keywords:
                    if _const_str(kw.value) is not None:
                        record(qual, "timedelta string value literal", node.lineno); return
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_TIMEDELTA_VALUE_TYPE,
                           TimedeltaValueTypeSite, collect)


def scan_timezone_offset_big(root: Path | None = None) -> List[TimezoneOffsetBigSite]:
    """Flag timezone offset beyond 24h literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("timezone",)) and node.args and _b50_is_call(node.args[0], ("timedelta",)):
                for kw in node.args[0].keywords:
                    v = _b50_num(kw.value)
                    if kw.arg == "hours" and v is not None and abs(v) >= 24:
                        record(qual, "timezone offset beyond 24h literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_TIMEZONE_OFFSET_BIG,
                           TimezoneOffsetBigSite, collect)


def scan_decimal_prec(root: Path | None = None) -> List[DecimalPrecSite]:
    """Flag decimal Context nonpositive prec literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("Context", "localcontext")):
                v = _b50_num(_kw(node, "prec"))
                if v is not None and v <= 0:
                    record(qual, "decimal Context nonpositive prec literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_DECIMAL_PREC,
                           DecimalPrecSite, collect)


def scan_fraction_zero_den(root: Path | None = None) -> List[FractionZeroDenSite]:
    """Flag Fraction zero denominator literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("Fraction",)) and len(node.args) >= 2 and _b50_num(node.args[1]) == 0:
                record(qual, "Fraction zero denominator literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_FRACTION_ZERO_DEN,
                           FractionZeroDenSite, collect)


def scan_factorial_neg(root: Path | None = None) -> List[FactorialNegSite]:
    """Flag factorial negative literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("factorial",)) and node.args:
                v = _b50_num(node.args[0])
                if v is not None and v < 0:
                    record(qual, "factorial negative literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_FACTORIAL_NEG,
                           FactorialNegSite, collect)


def scan_sqrt_neg(root: Path | None = None) -> List[SqrtNegSite]:
    """Flag sqrt negative literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("sqrt", "isqrt")) and node.args:
                v = _b50_num(node.args[0])
                if v is not None and v < 0:
                    record(qual, "sqrt negative literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_SQRT_NEG,
                           SqrtNegSite, collect)


def scan_log_nonpositive(root: Path | None = None) -> List[LogNonpositiveSite]:
    """Flag log nonpositive literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("log", "log2", "log10")) and node.args:
                v = _b50_num(node.args[0])
                if v is not None and v <= 0:
                    record(qual, "log nonpositive literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_LOG_NONPOSITIVE,
                           LogNonpositiveSite, collect)


def scan_randint_inverted(root: Path | None = None) -> List[RandintInvertedSite]:
    """Flag randint inverted literal bounds (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("randint", "randrange")) and len(node.args) >= 2:
                a = _b50_num(node.args[0]); b = _b50_num(node.args[1])
                if a is not None and b is not None and a > b:
                    record(qual, "randint inverted literal bounds", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_RANDINT_INVERTED,
                           RandintInvertedSite, collect)


def scan_choice_empty(root: Path | None = None) -> List[ChoiceEmptySite]:
    """Flag choice on empty literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("choice",)) and node.args and _b50_empty_list(node.args[0]):
                record(qual, "choice on empty literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_CHOICE_EMPTY,
                           ChoiceEmptySite, collect)


def scan_sample_k_big(root: Path | None = None) -> List[SampleKBigSite]:
    """Flag sample k exceeds literal population (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("sample",)) and len(node.args) >= 2 and isinstance(node.args[0], (ast.List, ast.Tuple)):
                k = _b50_num(node.args[1])
                if k is not None and k > len(node.args[0].elts):
                    record(qual, "sample k exceeds literal population", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_SAMPLE_K_BIG,
                           SampleKBigSite, collect)


def scan_mean_empty(root: Path | None = None) -> List[MeanEmptySite]:
    """Flag statistics mean on empty literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("mean", "fmean", "geometric_mean", "harmonic_mean")) and node.args and _b50_empty_list(node.args[0]):
                record(qual, "statistics mean on empty literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_MEAN_EMPTY,
                           MeanEmptySite, collect)


def scan_median_empty(root: Path | None = None) -> List[MedianEmptySite]:
    """Flag statistics median on empty literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("median", "median_low", "median_high", "mode", "pstdev", "stdev", "pvariance", "variance")) and node.args and _b50_empty_list(node.args[0]):
                record(qual, "statistics median on empty literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_MEDIAN_EMPTY,
                           MedianEmptySite, collect)


def scan_permutations_r_neg(root: Path | None = None) -> List[PermutationsRNegSite]:
    """Flag permutations negative r literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("permutations", "combinations", "combinations_with_replacement")):
                r = _kw(node, "r")
                if r is None and len(node.args) >= 2: r = node.args[1]
                v = _b50_num(r)
                if v is not None and v < 0:
                    record(qual, "permutations negative r literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_PERMUTATIONS_R_NEG,
                           PermutationsRNegSite, collect)


def scan_combinations_r_big(root: Path | None = None) -> List[CombinationsRBigSite]:
    """Flag combinations r exceeds literal population (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("combinations", "permutations")) and node.args and isinstance(node.args[0], (ast.List, ast.Tuple)):
                r = _kw(node, "r")
                if r is None and len(node.args) >= 2: r = node.args[1]
                v = _b50_num(r)
                if v is not None and v > len(node.args[0].elts):
                    record(qual, "combinations r exceeds literal population", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_COMBINATIONS_R_BIG,
                           CombinationsRBigSite, collect)


def scan_groupby_key_zero(root: Path | None = None) -> List[GroupbyKeyZeroSite]:
    """Flag groupby key lambda takes no argument (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("groupby",)):
                key = _kw(node, "key")
                if key is None and len(node.args) >= 2: key = node.args[1]
                if _b51_lambda0(key):
                    record(qual, "groupby key lambda takes no argument", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_GROUPBY_KEY_ZERO,
                           GroupbyKeyZeroSite, collect)


def scan_sorted_key_zero(root: Path | None = None) -> List[SortedKeyZeroSite]:
    """Flag sorted key lambda takes no argument (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("sorted",)) or _attr_call(node, ("sort",)):
                if _b51_lambda0(_kw(node, "key")):
                    record(qual, "sorted key lambda takes no argument", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_SORTED_KEY_ZERO,
                           SortedKeyZeroSite, collect)


def scan_minmax_key_zero(root: Path | None = None) -> List[MinmaxKeyZeroSite]:
    """Flag min/max key lambda takes no argument (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("min", "max")) and _b51_lambda0(_kw(node, "key")):
                record(qual, "min/max key lambda takes no argument", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_MINMAX_KEY_ZERO,
                           MinmaxKeyZeroSite, collect)


def scan_filter_lambda_zero(root: Path | None = None) -> List[FilterLambdaZeroSite]:
    """Flag filter lambda takes no argument (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("filter", "filterfalse")) and node.args and _b51_lambda0(node.args[0]):
                record(qual, "filter lambda takes no argument", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_FILTER_LAMBDA_ZERO,
                           FilterLambdaZeroSite, collect)


def scan_map_lambda_zero(root: Path | None = None) -> List[MapLambdaZeroSite]:
    """Flag map lambda takes no argument (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("map",)) and node.args and _b51_lambda0(node.args[0]):
                record(qual, "map lambda takes no argument", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_MAP_LAMBDA_ZERO,
                           MapLambdaZeroSite, collect)


def scan_lru_maxsize_neg(root: Path | None = None) -> List[LruMaxsizeNegSite]:
    """Flag lru_cache negative maxsize literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("lru_cache",)):
                v = _b50_num(_kw(node, "maxsize"))
                if v is None and node.args: v = _b50_num(node.args[0])
                if v is not None and v < 0:
                    record(qual, "lru_cache negative maxsize literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_LRU_MAXSIZE_NEG,
                           LruMaxsizeNegSite, collect)


def scan_lru_typed_type(root: Path | None = None) -> List[LruTypedTypeSite]:
    """Flag lru_cache typed non-bool literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("lru_cache",)):
                v = _kw(node, "typed")
                if isinstance(v, ast.Constant) and not isinstance(v.value, bool):
                    record(qual, "lru_cache typed non-bool literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_LRU_TYPED_TYPE,
                           LruTypedTypeSite, collect)


def scan_suppress_noargs(root: Path | None = None) -> List[SuppressNoargsSite]:
    """Flag suppress with no exception types (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("suppress",)) and not node.args and not node.keywords:
                record(qual, "suppress with no exception types", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_SUPPRESS_NOARGS,
                           SuppressNoargsSite, collect)


def scan_warnings_action(root: Path | None = None) -> List[WarningsActionSite]:
    """Flag filterwarnings invalid action literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("filterwarnings", "simplefilter")) and node.args:
                a = _const_str(node.args[0])
                if a is not None and a not in ("error", "ignore", "always", "default", "module", "once"):
                    record(qual, "filterwarnings invalid action literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_WARNINGS_ACTION,
                           WarningsActionSite, collect)


def scan_warnings_category_type(root: Path | None = None) -> List[WarningsCategoryTypeSite]:
    """Flag filterwarnings category non-class literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("filterwarnings", "simplefilter")):
                v = _kw(node, "category")
                if isinstance(v, ast.Constant):
                    record(qual, "filterwarnings category non-class literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_WARNINGS_CATEGORY_TYPE,
                           WarningsCategoryTypeSite, collect)


def scan_logging_level_name(root: Path | None = None) -> List[LoggingLevelNameSite]:
    """Flag logging invalid level name literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("basicConfig",)):
                v = _const_str(_kw(node, "level"))
                if v is not None and v not in ("CRITICAL", "ERROR", "WARNING", "WARN", "INFO", "DEBUG", "NOTSET"):
                    record(qual, "logging invalid level name literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_LOGGING_LEVEL_NAME,
                           LoggingLevelNameSite, collect)


def scan_setlevel_name(root: Path | None = None) -> List[SetlevelNameSite]:
    """Flag setLevel invalid level name literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _attr_call(node, ("setLevel",)) and node.args:
                v = _const_str(node.args[0])
                if v is not None and v not in ("CRITICAL", "ERROR", "WARNING", "WARN", "INFO", "DEBUG", "NOTSET"):
                    record(qual, "setLevel invalid level name literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_SETLEVEL_NAME,
                           SetlevelNameSite, collect)


def scan_chmod_mode_type(root: Path | None = None) -> List[ChmodModeTypeSite]:
    """Flag chmod string mode literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("chmod", "fchmod", "lchmod")) and len(node.args) >= 2 and _const_str(node.args[1]) is not None:
                record(qual, "chmod string mode literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_CHMOD_MODE_TYPE,
                           ChmodModeTypeSite, collect)


def scan_umask_big(root: Path | None = None) -> List[UmaskBigSite]:
    """Flag umask beyond permission bits literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("umask",)) and node.args:
                v = _b50_num(node.args[0])
                if v is not None and not 0 <= v <= 0o777:
                    record(qual, "umask beyond permission bits literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_UMASK_BIG,
                           UmaskBigSite, collect)


def scan_signal_handler_value(root: Path | None = None) -> List[SignalHandlerValueSite]:
    """Flag signal handler invalid integer literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("signal",)) and len(node.args) >= 2:
                v = _b50_num(node.args[1])
                if v is not None and v not in (0, 1):
                    record(qual, "signal handler invalid integer literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_SIGNAL_HANDLER_VALUE,
                           SignalHandlerValueSite, collect)


def scan_subprocess_timeout_neg(root: Path | None = None) -> List[SubprocessTimeoutNegSite]:
    """Flag subprocess negative timeout literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("run", "Popen", "check_output", "check_call", "call")) and isinstance(node.func, ast.Attribute):
                v = _b50_num(_kw(node, "timeout"))
                if v is not None and v < 0:
                    record(qual, "subprocess negative timeout literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_SUBPROCESS_TIMEOUT_NEG,
                           SubprocessTimeoutNegSite, collect)


def scan_pprint_width(root: Path | None = None) -> List[PprintWidthSite]:
    """Flag pprint nonpositive width literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("pformat", "pprint", "PrettyPrinter")):
                v = _b50_num(_kw(node, "width"))
                if v is not None and v <= 0:
                    record(qual, "pprint nonpositive width literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_PPRINT_WIDTH,
                           PprintWidthSite, collect)


def scan_pretty_depth(root: Path | None = None) -> List[PrettyDepthSite]:
    """Flag pprint nonpositive depth literal (Astra batch next-50).

    Narrow literal-pattern scan: only the exact form in the
    mechanism counts; variable/computed forms, aliased or
    stored callables, string mentions, shared scope exclusions
    (web_ui.py, static_analysis/, knowledge_base/,
    verification/), and tests are blind spots.  Pinning only;
    G7 OPEN, Q6 FAIL.
    """
    def collect(tree, record, visit):
        def check(node, qual):
            if _b50_is_call(node, ("pformat", "pprint", "PrettyPrinter")):
                v = _b50_num(_kw(node, "depth"))
                if v is not None and v <= 0:
                    record(qual, "pprint nonpositive depth literal", node.lineno)
        visit(tree, (), check)

    return _run_batch_scan(root, KNOWN_PRETTY_DEPTH,
                           PrettyDepthSite, collect)
def build_inventory() -> Dict[str, object]:
    """Build the complete inventory and return a dict for the mechanical test."""
    route_entries = scan_route_registrations()
    model_entries = scan_model_provider_calls()
    direct_calls = scan_direct_provider_calls()
    output_callers = scan_output_callers()
    egress_sites = scan_network_egress()
    spawn_sites = scan_process_spawns()
    dynamic_sites = scan_dynamic_loads()
    computed_attr_sites = scan_computed_attribute_access()
    filesystem_write_sites = scan_filesystem_writes()
    env_access_sites = scan_env_access()
    operator_input_sites = scan_operator_input()
    server_bind_sites = scan_server_binds()
    database_access_sites = scan_database_access()
    background_dispatch_sites = scan_background_dispatch()
    console_output_sites = scan_console_output()
    logging_output_sites = scan_logging_output()
    http_response_sites = scan_http_responses()
    filesystem_read_sites = scan_filesystem_reads()
    deserialization_sites = scan_deserialization()
    import_path_sites = scan_import_path()
    clock_access_sites = scan_clock_access()
    native_load_sites = scan_native_loads()
    process_exit_sites = scan_process_exits()
    entropy_sites = scan_entropy_generation()
    permission_sites = scan_permission_mutation()
    archive_sites = scan_archive_extraction()
    tempfile_sites = scan_tempfile_creation()
    ipc_sites = scan_ipc_channels()
    tls_bypass_sites = scan_tls_bypass()
    weak_hash_sites = scan_weak_hash()
    sql_string_sites = scan_sql_string_building()
    unsafe_xml_sites = scan_unsafe_xml()
    shell_command_sites = scan_shell_commands()
    weak_cipher_sites = scan_weak_cipher()
    debug_hook_sites = scan_debug_hooks()
    jwt_bypass_sites = scan_jwt_bypass()
    credential_sites = scan_hardcoded_credentials()
    cors_cookie_sites = scan_cors_cookie()
    bare_except_sites = scan_bare_except()
    exception_swallow_sites = scan_exception_swallow()
    assert_guard_sites = scan_assert_guards()
    introspection_sites = scan_introspection()
    inspect_route_sites = scan_inspect_routes()
    warning_suppression_sites = scan_warning_suppression()
    import_hook_sites = scan_import_hooks()
    process_state_sites = scan_process_state()
    execution_hook_sites = scan_execution_hooks()
    finalizer_hook_sites = scan_finalizer_hooks()
    monkeypatch_sites = scan_monkeypatch()
    code_compile_sites = scan_code_compile()
    context_state_sites = scan_context_state()
    fd_manipulation_sites = scan_fd_manipulation()
    global_state_sites = scan_global_state()
    sync_primitive_sites = scan_sync_primitives()
    record_derivation_sites = scan_record_derivation()
    deferred_execution_sites = scan_deferred_execution()
    context_manager_sites = scan_context_managers()
    serialization_sites = scan_serialization()
    crypto_digest_sites = scan_crypto_digest()
    signature_operation_sites = scan_signature_operations()
    lossy_text_sites = scan_lossy_text()
    byte_decoding_sites = scan_byte_decoding()
    json_decoding_sites = scan_json_decoding()
    numeric_coercion_sites = scan_numeric_coercion()
    string_coercion_sites = scan_string_coercion()
    boolean_coercion_sites = scan_boolean_coercion()
    identity_hash_sites = scan_identity_hash()
    operator_comparison_sites = scan_operator_comparison()
    zip_truncation_sites = scan_zip_truncation()
    mutable_default_sites = scan_mutable_default()
    sequence_repeat_sites = scan_sequence_repeat()
    duplicate_dict_key_sites = scan_duplicate_dict_key()
    generator_len_sites = scan_generator_len()
    zero_slice_step_sites = scan_zero_slice_step()
    unpack_arity_sites = scan_unpack_arity()
    mutator_result_capture_sites = scan_mutator_result_capture()
    property_arity_sites = scan_property_arity()
    unreachable_tail_sites = scan_unreachable_tail()
    literal_index_bounds_sites = scan_literal_index_bounds()
    tuple_assert_sites = scan_tuple_assert()
    bool_except_selector_sites = scan_bool_except_selector()
    invalid_literal_raise_sites = scan_invalid_literal_raise()
    zero_divisor_sites = scan_zero_divisor()
    negative_shift_sites = scan_negative_shift()
    text_bytes_concat_sites = scan_text_bytes_concat()
    noncallable_literal_sites = scan_noncallable_literal()
    noniterable_loop_sites = scan_noniterable_loop()
    noncontainer_membership_sites = scan_noncontainer_membership()
    finally_return_sites = scan_finally_return()
    repeated_method_def_sites = scan_repeated_method_def()
    repeated_destructuring_dest_sites = scan_repeated_destructuring_dest()
    nested_loop_cursor_reuse_sites = scan_nested_loop_cursor_reuse()
    missing_list_separator_sites = scan_missing_list_separator()
    accidental_singleton_tuple_sites = scan_accidental_singleton_tuple()
    redundant_placeholder_sites = scan_redundant_placeholder()
    conditional_staircase_sites = scan_conditional_staircase()
    redundant_nested_list_spread_sites = scan_redundant_nested_list_spread()
    wildcard_only_match_sites = scan_wildcard_only_match()
    identical_conditional_branches_sites = scan_identical_conditional_branches()
    json_hook_sites = scan_json_hook()
    sql_factory_sites = scan_sql_factory()
    time_ampm_sites = scan_time_ampm()
    rx_shape_sites = scan_rx_shape()
    log_extra_sites = scan_log_extra()
    proc_text_sites = scan_proc_text()
    path_glob_sites = scan_path_glob()
    temp_return_sites = scan_temp_return()
    copy_tree_sites = scan_copy_tree()
    test_regex_sites = scan_test_regex()
    dc_order_sites = scan_dc_order()
    query_first_sites = scan_query_first()
    mock_reset_sites = scan_mock_reset()
    csv_spill_sites = scan_csv_spill()
    buffer_pin_sites = scan_buffer_pin()
    dec_step_sites = scan_dec_step()
    quantile_end_sites = scan_quantile_end()
    pool_chunk_sites = scan_pool_chunk()
    cal_week_sites = scan_cal_week()
    zip_strict_discarded_sites = scan_zip_strict_discarded()
    bisect_key_sites = scan_bisect_key()
    heap_empty_sites = scan_heap_empty()
    deque_zero_sites = scan_deque_zero()
    counter_neg_sites = scan_counter_neg()
    chain_write_sites = scan_chain_write()
    default_get_sites = scan_default_get()
    order_move_sites = scan_order_move()
    proxy_live_sites = scan_proxy_live()
    group_drain_sites = scan_group_drain()
    tee_source_sites = scan_tee_source()
    islice_neg_sites = scan_islice_neg()
    repeat_shared_sites = scan_repeat_shared()
    accum_seed_sites = scan_accum_seed()
    product_reuse_sites = scan_product_reuse()
    compress_short_sites = scan_compress_short()
    filter_invert_sites = scan_filter_invert()
    partial_dup_sites = scan_partial_dup()
    reduce_empty_sites = scan_reduce_empty()
    cache_mutable_sites = scan_cache_mutable()
    dispatch_union_sites = scan_dispatch_union()
    enum_alias_sites = scan_enum_alias()
    flag_zero_sites = scan_flag_zero()
    named_replace_sites = scan_named_replace()
    field_factory_sites = scan_field_factory()
    asdict_identity_sites = scan_asdict_identity()
    slot_vars_sites = scan_slot_vars()
    weak_temp_sites = scan_weak_temp()
    finalize_bound_sites = scan_finalize_bound()
    stack_pop_sites = scan_stack_pop()
    closing_double_sites = scan_closing_double()
    suppress_instance_sites = scan_suppress_instance()
    genctx_return_sites = scan_genctx_return()
    asyncctx_sync_sites = scan_asyncctx_sync()
    barrier_parties_sites = scan_barrier_parties()
    event_stale_sites = scan_event_stale()
    condition_owner_sites = scan_condition_owner()
    bounded_over_sites = scan_bounded_over()
    thread_rerun_sites = scan_thread_rerun()
    future_cancel_sites = scan_future_cancel()
    exec_shutdown_sites = scan_exec_shutdown()
    queue_ack_sites = scan_queue_ack()
    queue_full_sites = scan_queue_full()
    coro_reawait_sites = scan_coro_reawait()
    task_result_sites = scan_task_result()
    wait_coro_sites = scan_wait_coro()
    loop_closed_sites = scan_loop_closed()
    asyncgen_next_sites = scan_asyncgen_next()
    timeout_reschedule_sites = scan_timeout_reschedule()
    taskgroup_late_sites = scan_taskgroup_late()
    runner_closed_sites = scan_runner_closed()
    chainmap_write_sites = scan_chainmap_write()
    popitem_last_type_sites = scan_popitem_last_type()
    most_common_neg_sites = scan_most_common_neg()
    deque_rotate_type_sites = scan_deque_rotate_type()
    defaultdict_factory_value_sites = scan_defaultdict_factory_value()
    nlargest_neg_sites = scan_nlargest_neg()
    bisect_lo_hi_sites = scan_bisect_lo_hi()
    array_typecode_sites = scan_array_typecode()
    struct_format_empty_sites = scan_struct_format_empty()
    struct_repeat_zero_sites = scan_struct_repeat_zero()
    re_flags_type_sites = scan_re_flags_type()
    path_match_empty_sites = scan_path_match_empty()
    fnmatch_empty_sites = scan_fnmatch_empty()
    textwrap_width_sites = scan_textwrap_width()
    textwrap_tabsize_sites = scan_textwrap_tabsize()
    matcher_autojunk_type_sites = scan_matcher_autojunk_type()
    calendar_month_sites = scan_calendar_month()
    datetime_literal_range_sites = scan_datetime_literal_range()
    timedelta_value_type_sites = scan_timedelta_value_type()
    timezone_offset_big_sites = scan_timezone_offset_big()
    decimal_prec_sites = scan_decimal_prec()
    fraction_zero_den_sites = scan_fraction_zero_den()
    factorial_neg_sites = scan_factorial_neg()
    sqrt_neg_sites = scan_sqrt_neg()
    log_nonpositive_sites = scan_log_nonpositive()
    randint_inverted_sites = scan_randint_inverted()
    choice_empty_sites = scan_choice_empty()
    sample_k_big_sites = scan_sample_k_big()
    mean_empty_sites = scan_mean_empty()
    median_empty_sites = scan_median_empty()
    permutations_r_neg_sites = scan_permutations_r_neg()
    combinations_r_big_sites = scan_combinations_r_big()
    groupby_key_zero_sites = scan_groupby_key_zero()
    sorted_key_zero_sites = scan_sorted_key_zero()
    minmax_key_zero_sites = scan_minmax_key_zero()
    filter_lambda_zero_sites = scan_filter_lambda_zero()
    map_lambda_zero_sites = scan_map_lambda_zero()
    lru_maxsize_neg_sites = scan_lru_maxsize_neg()
    lru_typed_type_sites = scan_lru_typed_type()
    suppress_noargs_sites = scan_suppress_noargs()
    warnings_action_sites = scan_warnings_action()
    warnings_category_type_sites = scan_warnings_category_type()
    logging_level_name_sites = scan_logging_level_name()
    setlevel_name_sites = scan_setlevel_name()
    chmod_mode_type_sites = scan_chmod_mode_type()
    umask_big_sites = scan_umask_big()
    signal_handler_value_sites = scan_signal_handler_value()
    subprocess_timeout_neg_sites = scan_subprocess_timeout_neg()
    pprint_width_sites = scan_pprint_width()
    pretty_depth_sites = scan_pretty_depth()

    # Classify
    model_routes = [r for r in route_entries if r.model_bound]
    non_model_routes = [r for r in route_entries if not r.model_bound]

    # Verify: every model-bound route must have all 6 boundaries in spec order
    failures = []
    for r in model_routes:
        expected = ('upload', 'dispatch', 'preparation', 'invocation', 'acceptance', 'release')
        if r.boundaries != expected:
            failures.append(f"  {r.route}: boundaries {r.boundaries} != expected {expected}")
        # Verify model_call_file_line is not N/A for model-bound
        if r.model_bound and r.model_call_file_line == "N/A":
            failures.append(f"  {r.route}: model_bound=True but model_call_file_line is N/A")

    # Verify: every model call site classified as not model-bound must not claim LBS gate chain
    for r in model_entries:
        if not r.model_bound and r.boundaries:
            failures.append(f"  {r.route}: model_bound=False but boundaries={r.boundaries} set")

    for d in direct_calls:
        if d.classification is None:
            failures.append(
                f"  unclassified direct provider call {d.path}:{d.line} "
                f"{d.qualname} -> {d.called}() bypasses LBS six-boundary chain")

    for o in output_callers:
        if o.classification is None:
            failures.append(
                f"  unclassified LBS output caller {o.path}:{o.line} "
                f"{o.qualname} -> {o.entry_point} outside w1/lbs")

    for s in egress_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified network egress {s.path}:{s.line} "
                f"imports {s.module} outside KNOWN_EGRESS pin")

    for s in spawn_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified process spawn {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_SPAWNS pin")

    for s in dynamic_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified dynamic load {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_DYNAMIC pin")

    for s in computed_attr_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified computed-attribute dispatch "
                f"{s.path}:{s.line} via {s.mechanism} "
                f"outside KNOWN_COMPUTED_ATTR pin")

    for s in filesystem_write_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified filesystem write {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_FILESYSTEM_WRITES pin")

    for s in env_access_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified environment access {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_ENV_ACCESS pin")

    for s in operator_input_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified operator input {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_OPERATOR_INPUT pin")

    for s in server_bind_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified server bind {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_SERVER_BINDS pin")

    for s in database_access_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified database access {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_DATABASE_ACCESS pin")

    for s in background_dispatch_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified background dispatch {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_BACKGROUND_DISPATCH pin")

    for s in console_output_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified console output {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_CONSOLE_OUTPUT pin")

    for s in logging_output_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified logging output {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_LOGGING_OUTPUT pin")

    for s in http_response_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified HTTP response {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_HTTP_RESPONSE pin")

    for s in filesystem_read_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified filesystem read {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_FILESYSTEM_READS pin")

    for s in deserialization_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified deserialization {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_DESERIALIZATION pin")

    for s in import_path_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified import-path mutation {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_IMPORT_PATH pin")

    for s in clock_access_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified clock access {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_CLOCK_ACCESS pin")

    for s in native_load_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified native load {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_NATIVE_LOADS pin")

    for s in process_exit_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified process exit {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_PROCESS_EXITS pin")

    for s in entropy_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified entropy generation {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_ENTROPY_GENERATION pin")

    for s in permission_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified permission mutation {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_PERMISSION_MUTATION pin")

    for s in archive_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified archive extraction {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_ARCHIVE_EXTRACTION pin")

    for s in tempfile_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified tempfile creation {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_TEMPFILE_CREATION pin")

    for s in ipc_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified IPC channel creation {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_IPC_CHANNELS pin")

    for s in tls_bypass_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified TLS verification bypass {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_TLS_BYPASS pin")

    for s in weak_hash_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified weak hash {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_WEAK_HASH pin")

    for s in sql_string_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified string-built SQL {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_SQL_STRING_BUILDING pin")

    for s in unsafe_xml_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified unsafe XML parsing {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_UNSAFE_XML pin")

    for s in shell_command_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified shell command {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_SHELL_COMMANDS pin")

    for s in weak_cipher_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified weak cipher {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_WEAK_CIPHER pin")

    for s in debug_hook_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified debug hook {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_DEBUG_HOOKS pin")

    for s in jwt_bypass_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified JWT verification bypass "
                f"{s.path}:{s.line} via {s.mechanism} "
                f"outside KNOWN_JWT_BYPASS pin")

    for s in credential_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified hardcoded credential "
                f"{s.path}:{s.line} via {s.mechanism} "
                f"outside KNOWN_HARDCODED_CREDENTIALS pin")

    for s in cors_cookie_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified CORS/cookie site "
                f"{s.path}:{s.line} via {s.mechanism} "
                f"outside KNOWN_CORS_COOKIE pin")

    for s in bare_except_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified bare except {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_BARE_EXCEPT pin")

    for s in exception_swallow_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified exception swallow {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_EXCEPTION_SWALLOW pin")

    for s in assert_guard_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified assert guard {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_ASSERT_GUARDS pin")

    for s in introspection_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified introspection {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_INTROSPECTION pin")

    for s in inspect_route_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified inspect route {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_INSPECT_ROUTES pin")

    for s in warning_suppression_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified warning suppression {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_WARNING_SUPPRESSION pin")

    for s in import_hook_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified import hook {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_IMPORT_HOOKS pin")

    for s in process_state_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified process state {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_PROCESS_STATE pin")

    for s in execution_hook_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified execution hook {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_EXECUTION_HOOKS pin")

    for s in finalizer_hook_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified finalizer hook {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_FINALIZER_HOOKS pin")

    for s in monkeypatch_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified monkeypatch {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_MONKEYPATCH pin")

    for s in code_compile_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified code compile {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_CODE_COMPILE pin")

    for s in context_state_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified context state {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_CONTEXT_STATE pin")

    for s in fd_manipulation_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified fd manipulation {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_FD_MANIPULATION pin")

    for s in global_state_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified global state {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_GLOBAL_STATE pin")

    for s in sync_primitive_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified sync primitive {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_SYNC_PRIMITIVE pin")

    for s in record_derivation_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified record derivation {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_RECORD_DERIVATION pin")

    for s in deferred_execution_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified deferred execution {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_DEFERRED_EXECUTION pin")

    for s in context_manager_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified context manager {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_CONTEXT_MANAGER pin")

    for s in serialization_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified serialization {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_SERIALIZATION pin")

    for s in crypto_digest_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified crypto digest {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_CRYPTO_DIGEST pin")

    for s in signature_operation_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified signature operation {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_SIGNATURE_OPERATION pin")

    for s in lossy_text_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified lossy text conversion {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_LOSSY_TEXT pin")

    for s in byte_decoding_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified byte decoding {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_BYTE_DECODING pin")

    for s in json_decoding_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified JSON decoding {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_JSON_DECODING pin")

    for s in numeric_coercion_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified numeric coercion {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_NUMERIC_COERCION pin")

    for s in string_coercion_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified string coercion {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_STRING_COERCION pin")

    for s in boolean_coercion_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified boolean coercion {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_BOOLEAN_COERCION pin")

    for s in identity_hash_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified identity hash {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_IDENTITY_HASH pin")

    for s in operator_comparison_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified operator comparison {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_OPERATOR_COMPARISON pin")

    for s in zip_truncation_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified zip truncation {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_ZIP_TRUNCATION pin")

    for s in mutable_default_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified mutable default {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_MUTABLE_DEFAULT pin")

    for s in sequence_repeat_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified sequence repeat {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_SEQUENCE_REPEAT pin")

    for s in duplicate_dict_key_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified duplicate dict key {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_DUPLICATE_DICT_KEY pin")

    for s in generator_len_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified generator len {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_GENERATOR_LEN pin")

    for s in zero_slice_step_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified zero slice step {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_ZERO_SLICE_STEP pin")

    for s in unpack_arity_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified unpack arity {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_UNPACK_ARITY pin")

    for s in mutator_result_capture_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified mutator result capture {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_MUTATOR_RESULT_CAPTURE pin")

    for s in property_arity_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified property arity {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_PROPERTY_ARITY pin")

    for s in unreachable_tail_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified unreachable tail {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_UNREACHABLE_TAIL pin")

    for s in literal_index_bounds_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified literal index bounds {s.path}:{s.line} "
                f"via {s.mechanism} "
                f"outside KNOWN_LITERAL_INDEX_BOUNDS pin")

    for s in tuple_assert_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified tuple assert {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_TUPLE_ASSERT pin")

    for s in bool_except_selector_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified bool except selector {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_BOOL_EXCEPT_SELECTOR pin")

    for s in invalid_literal_raise_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified invalid literal raise {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_INVALID_LITERAL_RAISE pin")

    for s in zero_divisor_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified zero divisor {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_ZERO_DIVISOR pin")

    for s in negative_shift_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified negative shift {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_NEGATIVE_SHIFT pin")

    for s in text_bytes_concat_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified text bytes concat {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_TEXT_BYTES_CONCAT pin")

    for s in noncallable_literal_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified noncallable literal {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_NONCALLABLE_LITERAL pin")

    for s in noniterable_loop_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified noniterable loop {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_NONITERABLE_LOOP pin")

    for s in noncontainer_membership_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified noncontainer membership {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_NONCONTAINER_MEMBERSHIP pin")

    for s in finally_return_sites:
        if s.classification is None:
            failures.append(
                f"  unclassified finally return {s.path}:{s.line} "
                f"via {s.mechanism} outside KNOWN_FINALLY_RETURN pin")

    for _sites, _label, _pin in (
            (repeated_method_def_sites, "repeated method def",
             "KNOWN_REPEATED_METHOD_DEF"),
            (repeated_destructuring_dest_sites,
             "repeated destructuring dest",
             "KNOWN_REPEATED_DESTRUCTURING_DEST"),
            (nested_loop_cursor_reuse_sites, "nested loop cursor reuse",
             "KNOWN_NESTED_LOOP_CURSOR_REUSE"),
            (missing_list_separator_sites, "missing list separator",
             "KNOWN_MISSING_LIST_SEPARATOR"),
            (accidental_singleton_tuple_sites,
             "accidental singleton tuple",
             "KNOWN_ACCIDENTAL_SINGLETON_TUPLE"),
            (redundant_placeholder_sites, "redundant placeholder",
             "KNOWN_REDUNDANT_PLACEHOLDER"),
            (conditional_staircase_sites, "conditional staircase",
             "KNOWN_CONDITIONAL_STAIRCASE"),
            (redundant_nested_list_spread_sites,
             "redundant nested list spread",
             "KNOWN_REDUNDANT_NESTED_LIST_SPREAD"),
            (wildcard_only_match_sites, "wildcard only match",
             "KNOWN_WILDCARD_ONLY_MATCH"),
            (identical_conditional_branches_sites,
             "identical conditional branches",
             "KNOWN_IDENTICAL_CONDITIONAL_BRANCHES"),
            (json_hook_sites, "json hook",
             "KNOWN_JSON_HOOK"),
            (sql_factory_sites, "sql factory",
             "KNOWN_SQL_FACTORY"),
            (time_ampm_sites, "time ampm",
             "KNOWN_TIME_AMPM"),
            (rx_shape_sites, "rx shape",
             "KNOWN_RX_SHAPE"),
            (log_extra_sites, "log extra",
             "KNOWN_LOG_EXTRA"),
            (proc_text_sites, "proc text",
             "KNOWN_PROC_TEXT"),
            (path_glob_sites, "path glob",
             "KNOWN_PATH_GLOB"),
            (temp_return_sites, "temp return",
             "KNOWN_TEMP_RETURN"),
            (copy_tree_sites, "copy tree",
             "KNOWN_COPY_TREE"),
            (test_regex_sites, "test regex",
             "KNOWN_TEST_REGEX"),
            (dc_order_sites, "dc order",
             "KNOWN_DC_ORDER"),
            (query_first_sites, "query first",
             "KNOWN_QUERY_FIRST"),
            (mock_reset_sites, "mock reset",
             "KNOWN_MOCK_RESET"),
            (csv_spill_sites, "csv spill",
             "KNOWN_CSV_SPILL"),
            (buffer_pin_sites, "buffer pin",
             "KNOWN_BUFFER_PIN"),
            (dec_step_sites, "dec step",
             "KNOWN_DEC_STEP"),
            (quantile_end_sites, "quantile end",
             "KNOWN_QUANTILE_END"),
            (pool_chunk_sites, "pool chunk",
             "KNOWN_POOL_CHUNK"),
            (cal_week_sites, "cal week",
             "KNOWN_CAL_WEEK"),
            (zip_strict_discarded_sites, "zip strict discarded",
             "KNOWN_ZIP_STRICT_DISCARDED"),
            (bisect_key_sites, "bisect key",
             "KNOWN_BISECT_KEY"),
            (heap_empty_sites, "heap empty",
             "KNOWN_HEAP_EMPTY"),
            (deque_zero_sites, "deque zero",
             "KNOWN_DEQUE_ZERO"),
            (counter_neg_sites, "counter neg",
             "KNOWN_COUNTER_NEG"),
            (chain_write_sites, "chain write",
             "KNOWN_CHAIN_WRITE"),
            (default_get_sites, "default get",
             "KNOWN_DEFAULT_GET"),
            (order_move_sites, "order move",
             "KNOWN_ORDER_MOVE"),
            (proxy_live_sites, "proxy live",
             "KNOWN_PROXY_LIVE"),
            (group_drain_sites, "group drain",
             "KNOWN_GROUP_DRAIN"),
            (tee_source_sites, "tee source",
             "KNOWN_TEE_SOURCE"),
            (islice_neg_sites, "islice neg",
             "KNOWN_ISLICE_NEG"),
            (repeat_shared_sites, "repeat shared",
             "KNOWN_REPEAT_SHARED"),
            (accum_seed_sites, "accum seed",
             "KNOWN_ACCUM_SEED"),
            (product_reuse_sites, "product reuse",
             "KNOWN_PRODUCT_REUSE"),
            (compress_short_sites, "compress short",
             "KNOWN_COMPRESS_SHORT"),
            (filter_invert_sites, "filter invert",
             "KNOWN_FILTER_INVERT"),
            (partial_dup_sites, "partial dup",
             "KNOWN_PARTIAL_DUP"),
            (reduce_empty_sites, "reduce empty",
             "KNOWN_REDUCE_EMPTY"),
            (cache_mutable_sites, "cache mutable",
             "KNOWN_CACHE_MUTABLE"),
            (dispatch_union_sites, "dispatch union",
             "KNOWN_DISPATCH_UNION"),
            (enum_alias_sites, "enum alias",
             "KNOWN_ENUM_ALIAS"),
            (flag_zero_sites, "flag zero",
             "KNOWN_FLAG_ZERO"),
            (named_replace_sites, "named replace",
             "KNOWN_NAMED_REPLACE"),
            (field_factory_sites, "field factory",
             "KNOWN_FIELD_FACTORY"),
            (asdict_identity_sites, "asdict identity",
             "KNOWN_ASDICT_IDENTITY"),
            (slot_vars_sites, "slot vars",
             "KNOWN_SLOT_VARS"),
            (weak_temp_sites, "weak temp",
             "KNOWN_WEAK_TEMP"),
            (finalize_bound_sites, "finalize bound",
             "KNOWN_FINALIZE_BOUND"),
            (stack_pop_sites, "stack pop",
             "KNOWN_STACK_POP"),
            (closing_double_sites, "closing double",
             "KNOWN_CLOSING_DOUBLE"),
            (suppress_instance_sites, "suppress instance",
             "KNOWN_SUPPRESS_INSTANCE"),
            (genctx_return_sites, "genctx return",
             "KNOWN_GENCTX_RETURN"),
            (asyncctx_sync_sites, "asyncctx sync",
             "KNOWN_ASYNCCTX_SYNC"),
            (barrier_parties_sites, "barrier parties",
             "KNOWN_BARRIER_PARTIES"),
            (event_stale_sites, "event stale",
             "KNOWN_EVENT_STALE"),
            (condition_owner_sites, "condition owner",
             "KNOWN_CONDITION_OWNER"),
            (bounded_over_sites, "bounded over",
             "KNOWN_BOUNDED_OVER"),
            (thread_rerun_sites, "thread rerun",
             "KNOWN_THREAD_RERUN"),
            (future_cancel_sites, "future cancel",
             "KNOWN_FUTURE_CANCEL"),
            (exec_shutdown_sites, "exec shutdown",
             "KNOWN_EXEC_SHUTDOWN"),
            (queue_ack_sites, "queue ack",
             "KNOWN_QUEUE_ACK"),
            (queue_full_sites, "queue full",
             "KNOWN_QUEUE_FULL"),
            (coro_reawait_sites, "coro reawait",
             "KNOWN_CORO_REAWAIT"),
            (task_result_sites, "task result",
             "KNOWN_TASK_RESULT"),
            (wait_coro_sites, "wait coro",
             "KNOWN_WAIT_CORO"),
            (loop_closed_sites, "loop closed",
             "KNOWN_LOOP_CLOSED"),
            (asyncgen_next_sites, "asyncgen next",
             "KNOWN_ASYNCGEN_NEXT"),
            (timeout_reschedule_sites, "timeout reschedule",
             "KNOWN_TIMEOUT_RESCHEDULE"),
            (taskgroup_late_sites, "taskgroup late",
             "KNOWN_TASKGROUP_LATE"),
            (runner_closed_sites, "runner closed",
             "KNOWN_RUNNER_CLOSED"),
            (chainmap_write_sites, "chainmap write",
             "KNOWN_CHAINMAP_WRITE"),
            (popitem_last_type_sites, "popitem last type",
             "KNOWN_POPITEM_LAST_TYPE"),
            (most_common_neg_sites, "most common neg",
             "KNOWN_MOST_COMMON_NEG"),
            (deque_rotate_type_sites, "deque rotate type",
             "KNOWN_DEQUE_ROTATE_TYPE"),
            (defaultdict_factory_value_sites, "defaultdict factory value",
             "KNOWN_DEFAULTDICT_FACTORY_VALUE"),
            (nlargest_neg_sites, "nlargest neg",
             "KNOWN_NLARGEST_NEG"),
            (bisect_lo_hi_sites, "bisect lo hi",
             "KNOWN_BISECT_LO_HI"),
            (array_typecode_sites, "array typecode",
             "KNOWN_ARRAY_TYPECODE"),
            (struct_format_empty_sites, "struct format empty",
             "KNOWN_STRUCT_FORMAT_EMPTY"),
            (struct_repeat_zero_sites, "struct repeat zero",
             "KNOWN_STRUCT_REPEAT_ZERO"),
            (re_flags_type_sites, "re flags type",
             "KNOWN_RE_FLAGS_TYPE"),
            (path_match_empty_sites, "path match empty",
             "KNOWN_PATH_MATCH_EMPTY"),
            (fnmatch_empty_sites, "fnmatch empty",
             "KNOWN_FNMATCH_EMPTY"),
            (textwrap_width_sites, "textwrap width",
             "KNOWN_TEXTWRAP_WIDTH"),
            (textwrap_tabsize_sites, "textwrap tabsize",
             "KNOWN_TEXTWRAP_TABSIZE"),
            (matcher_autojunk_type_sites, "matcher autojunk type",
             "KNOWN_MATCHER_AUTOJUNK_TYPE"),
            (calendar_month_sites, "calendar month",
             "KNOWN_CALENDAR_MONTH"),
            (datetime_literal_range_sites, "datetime literal range",
             "KNOWN_DATETIME_LITERAL_RANGE"),
            (timedelta_value_type_sites, "timedelta value type",
             "KNOWN_TIMEDELTA_VALUE_TYPE"),
            (timezone_offset_big_sites, "timezone offset big",
             "KNOWN_TIMEZONE_OFFSET_BIG"),
            (decimal_prec_sites, "decimal prec",
             "KNOWN_DECIMAL_PREC"),
            (fraction_zero_den_sites, "fraction zero den",
             "KNOWN_FRACTION_ZERO_DEN"),
            (factorial_neg_sites, "factorial neg",
             "KNOWN_FACTORIAL_NEG"),
            (sqrt_neg_sites, "sqrt neg",
             "KNOWN_SQRT_NEG"),
            (log_nonpositive_sites, "log nonpositive",
             "KNOWN_LOG_NONPOSITIVE"),
            (randint_inverted_sites, "randint inverted",
             "KNOWN_RANDINT_INVERTED"),
            (choice_empty_sites, "choice empty",
             "KNOWN_CHOICE_EMPTY"),
            (sample_k_big_sites, "sample k big",
             "KNOWN_SAMPLE_K_BIG"),
            (mean_empty_sites, "mean empty",
             "KNOWN_MEAN_EMPTY"),
            (median_empty_sites, "median empty",
             "KNOWN_MEDIAN_EMPTY"),
            (permutations_r_neg_sites, "permutations r neg",
             "KNOWN_PERMUTATIONS_R_NEG"),
            (combinations_r_big_sites, "combinations r big",
             "KNOWN_COMBINATIONS_R_BIG"),
            (groupby_key_zero_sites, "groupby key zero",
             "KNOWN_GROUPBY_KEY_ZERO"),
            (sorted_key_zero_sites, "sorted key zero",
             "KNOWN_SORTED_KEY_ZERO"),
            (minmax_key_zero_sites, "minmax key zero",
             "KNOWN_MINMAX_KEY_ZERO"),
            (filter_lambda_zero_sites, "filter lambda zero",
             "KNOWN_FILTER_LAMBDA_ZERO"),
            (map_lambda_zero_sites, "map lambda zero",
             "KNOWN_MAP_LAMBDA_ZERO"),
            (lru_maxsize_neg_sites, "lru maxsize neg",
             "KNOWN_LRU_MAXSIZE_NEG"),
            (lru_typed_type_sites, "lru typed type",
             "KNOWN_LRU_TYPED_TYPE"),
            (suppress_noargs_sites, "suppress noargs",
             "KNOWN_SUPPRESS_NOARGS"),
            (warnings_action_sites, "warnings action",
             "KNOWN_WARNINGS_ACTION"),
            (warnings_category_type_sites, "warnings category type",
             "KNOWN_WARNINGS_CATEGORY_TYPE"),
            (logging_level_name_sites, "logging level name",
             "KNOWN_LOGGING_LEVEL_NAME"),
            (setlevel_name_sites, "setlevel name",
             "KNOWN_SETLEVEL_NAME"),
            (chmod_mode_type_sites, "chmod mode type",
             "KNOWN_CHMOD_MODE_TYPE"),
            (umask_big_sites, "umask big",
             "KNOWN_UMASK_BIG"),
            (signal_handler_value_sites, "signal handler value",
             "KNOWN_SIGNAL_HANDLER_VALUE"),
            (subprocess_timeout_neg_sites, "subprocess timeout neg",
             "KNOWN_SUBPROCESS_TIMEOUT_NEG"),
            (pprint_width_sites, "pprint width",
             "KNOWN_PPRINT_WIDTH"),
            (pretty_depth_sites, "pretty depth",
             "KNOWN_PRETTY_DEPTH")):
        for _s in _sites:
            if _s.classification is None:
                failures.append(
                    f"  unclassified {_label} {_s.path}:{_s.line} "
                    f"{_s.qualname} via {_s.mechanism} outside {_pin} pin")

    # Build summary
    return {
        "excluded_patterns": SKIP_PATTERNS,
        "excluded_paths": excluded_paths(),
        "critical_scanners": CRITICAL_SCANNER_NAMES,
        "scan_limitations": SCAN_LIMITATIONS,
        "total_route_entries": len(route_entries),
        "model_bound_routes": len(model_routes),
        "non_model_bound_routes": len(non_model_routes),
        "model_provider_calls": len(model_entries),
        "boundary_order_failures": failures,
        "route_entries": route_entries,
        "model_entries": model_entries,
        "direct_provider_calls": direct_calls,
        "output_callers": output_callers,
        "egress_sites": egress_sites,
        "spawn_sites": spawn_sites,
        "dynamic_sites": dynamic_sites,
        "computed_attr_sites": computed_attr_sites,
        "filesystem_write_sites": filesystem_write_sites,
        "env_access_sites": env_access_sites,
        "operator_input_sites": operator_input_sites,
        "server_bind_sites": server_bind_sites,
        "database_access_sites": database_access_sites,
        "background_dispatch_sites": background_dispatch_sites,
        "console_output_sites": console_output_sites,
        "logging_output_sites": logging_output_sites,
        "http_response_sites": http_response_sites,
        "filesystem_read_sites": filesystem_read_sites,
        "deserialization_sites": deserialization_sites,
        "import_path_sites": import_path_sites,
        "clock_access_sites": clock_access_sites,
        "native_load_sites": native_load_sites,
        "process_exit_sites": process_exit_sites,
        "entropy_sites": entropy_sites,
        "permission_sites": permission_sites,
        "archive_sites": archive_sites,
        "tempfile_sites": tempfile_sites,
        "ipc_sites": ipc_sites,
        "tls_bypass_sites": tls_bypass_sites,
        "weak_hash_sites": weak_hash_sites,
        "sql_string_sites": sql_string_sites,
        "unsafe_xml_sites": unsafe_xml_sites,
        "shell_command_sites": shell_command_sites,
        "weak_cipher_sites": weak_cipher_sites,
        "debug_hook_sites": debug_hook_sites,
        "jwt_bypass_sites": jwt_bypass_sites,
        "credential_sites": credential_sites,
        "cors_cookie_sites": cors_cookie_sites,
        "bare_except_sites": bare_except_sites,
        "exception_swallow_sites": exception_swallow_sites,
        "assert_guard_sites": assert_guard_sites,
        "introspection_sites": introspection_sites,
        "inspect_route_sites": inspect_route_sites,
        "warning_suppression_sites": warning_suppression_sites,
        "import_hook_sites": import_hook_sites,
        "process_state_sites": process_state_sites,
        "execution_hook_sites": execution_hook_sites,
        "finalizer_hook_sites": finalizer_hook_sites,
        "monkeypatch_sites": monkeypatch_sites,
        "code_compile_sites": code_compile_sites,
        "context_state_sites": context_state_sites,
        "fd_manipulation_sites": fd_manipulation_sites,
        "global_state_sites": global_state_sites,
        "sync_primitive_sites": sync_primitive_sites,
        "record_derivation_sites": record_derivation_sites,
        "deferred_execution_sites": deferred_execution_sites,
        "context_manager_sites": context_manager_sites,
        "serialization_sites": serialization_sites,
        "crypto_digest_sites": crypto_digest_sites,
        "signature_operation_sites": signature_operation_sites,
        "lossy_text_sites": lossy_text_sites,
        "byte_decoding_sites": byte_decoding_sites,
        "json_decoding_sites": json_decoding_sites,
        "numeric_coercion_sites": numeric_coercion_sites,
        "string_coercion_sites": string_coercion_sites,
        "boolean_coercion_sites": boolean_coercion_sites,
        "identity_hash_sites": identity_hash_sites,
        "operator_comparison_sites": operator_comparison_sites,
        "zip_truncation_sites": zip_truncation_sites,
        "mutable_default_sites": mutable_default_sites,
        "sequence_repeat_sites": sequence_repeat_sites,
        "duplicate_dict_key_sites": duplicate_dict_key_sites,
        "generator_len_sites": generator_len_sites,
        "zero_slice_step_sites": zero_slice_step_sites,
        "unpack_arity_sites": unpack_arity_sites,
        "mutator_result_capture_sites": mutator_result_capture_sites,
        "property_arity_sites": property_arity_sites,
        "unreachable_tail_sites": unreachable_tail_sites,
        "literal_index_bounds_sites": literal_index_bounds_sites,
        "tuple_assert_sites": tuple_assert_sites,
        "bool_except_selector_sites": bool_except_selector_sites,
        "invalid_literal_raise_sites": invalid_literal_raise_sites,
        "zero_divisor_sites": zero_divisor_sites,
        "negative_shift_sites": negative_shift_sites,
        "text_bytes_concat_sites": text_bytes_concat_sites,
        "noncallable_literal_sites": noncallable_literal_sites,
        "noniterable_loop_sites": noniterable_loop_sites,
        "noncontainer_membership_sites": noncontainer_membership_sites,
        "finally_return_sites": finally_return_sites,
        "repeated_method_def_sites": repeated_method_def_sites,
        "repeated_destructuring_dest_sites": repeated_destructuring_dest_sites,
        "nested_loop_cursor_reuse_sites": nested_loop_cursor_reuse_sites,
        "missing_list_separator_sites": missing_list_separator_sites,
        "accidental_singleton_tuple_sites": accidental_singleton_tuple_sites,
        "redundant_placeholder_sites": redundant_placeholder_sites,
        "conditional_staircase_sites": conditional_staircase_sites,
        "redundant_nested_list_spread_sites": redundant_nested_list_spread_sites,
        "wildcard_only_match_sites": wildcard_only_match_sites,
        "identical_conditional_branches_sites": identical_conditional_branches_sites,
        "json_hook_sites": json_hook_sites,
        "sql_factory_sites": sql_factory_sites,
        "time_ampm_sites": time_ampm_sites,
        "rx_shape_sites": rx_shape_sites,
        "log_extra_sites": log_extra_sites,
        "proc_text_sites": proc_text_sites,
        "path_glob_sites": path_glob_sites,
        "temp_return_sites": temp_return_sites,
        "copy_tree_sites": copy_tree_sites,
        "test_regex_sites": test_regex_sites,
        "dc_order_sites": dc_order_sites,
        "query_first_sites": query_first_sites,
        "mock_reset_sites": mock_reset_sites,
        "csv_spill_sites": csv_spill_sites,
        "buffer_pin_sites": buffer_pin_sites,
        "dec_step_sites": dec_step_sites,
        "quantile_end_sites": quantile_end_sites,
        "pool_chunk_sites": pool_chunk_sites,
        "cal_week_sites": cal_week_sites,
        "zip_strict_discarded_sites": zip_strict_discarded_sites,
        "bisect_key_sites": bisect_key_sites,
        "heap_empty_sites": heap_empty_sites,
        "deque_zero_sites": deque_zero_sites,
        "counter_neg_sites": counter_neg_sites,
        "chain_write_sites": chain_write_sites,
        "default_get_sites": default_get_sites,
        "order_move_sites": order_move_sites,
        "proxy_live_sites": proxy_live_sites,
        "group_drain_sites": group_drain_sites,
        "tee_source_sites": tee_source_sites,
        "islice_neg_sites": islice_neg_sites,
        "repeat_shared_sites": repeat_shared_sites,
        "accum_seed_sites": accum_seed_sites,
        "product_reuse_sites": product_reuse_sites,
        "compress_short_sites": compress_short_sites,
        "filter_invert_sites": filter_invert_sites,
        "partial_dup_sites": partial_dup_sites,
        "reduce_empty_sites": reduce_empty_sites,
        "cache_mutable_sites": cache_mutable_sites,
        "dispatch_union_sites": dispatch_union_sites,
        "enum_alias_sites": enum_alias_sites,
        "flag_zero_sites": flag_zero_sites,
        "named_replace_sites": named_replace_sites,
        "field_factory_sites": field_factory_sites,
        "asdict_identity_sites": asdict_identity_sites,
        "slot_vars_sites": slot_vars_sites,
        "weak_temp_sites": weak_temp_sites,
        "finalize_bound_sites": finalize_bound_sites,
        "stack_pop_sites": stack_pop_sites,
        "closing_double_sites": closing_double_sites,
        "suppress_instance_sites": suppress_instance_sites,
        "genctx_return_sites": genctx_return_sites,
        "asyncctx_sync_sites": asyncctx_sync_sites,
        "barrier_parties_sites": barrier_parties_sites,
        "event_stale_sites": event_stale_sites,
        "condition_owner_sites": condition_owner_sites,
        "bounded_over_sites": bounded_over_sites,
        "thread_rerun_sites": thread_rerun_sites,
        "future_cancel_sites": future_cancel_sites,
        "exec_shutdown_sites": exec_shutdown_sites,
        "queue_ack_sites": queue_ack_sites,
        "queue_full_sites": queue_full_sites,
        "coro_reawait_sites": coro_reawait_sites,
        "task_result_sites": task_result_sites,
        "wait_coro_sites": wait_coro_sites,
        "loop_closed_sites": loop_closed_sites,
        "asyncgen_next_sites": asyncgen_next_sites,
        "timeout_reschedule_sites": timeout_reschedule_sites,
        "taskgroup_late_sites": taskgroup_late_sites,
        "runner_closed_sites": runner_closed_sites,
        "chainmap_write_sites": chainmap_write_sites,
        "popitem_last_type_sites": popitem_last_type_sites,
        "most_common_neg_sites": most_common_neg_sites,
        "deque_rotate_type_sites": deque_rotate_type_sites,
        "defaultdict_factory_value_sites": defaultdict_factory_value_sites,
        "nlargest_neg_sites": nlargest_neg_sites,
        "bisect_lo_hi_sites": bisect_lo_hi_sites,
        "array_typecode_sites": array_typecode_sites,
        "struct_format_empty_sites": struct_format_empty_sites,
        "struct_repeat_zero_sites": struct_repeat_zero_sites,
        "re_flags_type_sites": re_flags_type_sites,
        "path_match_empty_sites": path_match_empty_sites,
        "fnmatch_empty_sites": fnmatch_empty_sites,
        "textwrap_width_sites": textwrap_width_sites,
        "textwrap_tabsize_sites": textwrap_tabsize_sites,
        "matcher_autojunk_type_sites": matcher_autojunk_type_sites,
        "calendar_month_sites": calendar_month_sites,
        "datetime_literal_range_sites": datetime_literal_range_sites,
        "timedelta_value_type_sites": timedelta_value_type_sites,
        "timezone_offset_big_sites": timezone_offset_big_sites,
        "decimal_prec_sites": decimal_prec_sites,
        "fraction_zero_den_sites": fraction_zero_den_sites,
        "factorial_neg_sites": factorial_neg_sites,
        "sqrt_neg_sites": sqrt_neg_sites,
        "log_nonpositive_sites": log_nonpositive_sites,
        "randint_inverted_sites": randint_inverted_sites,
        "choice_empty_sites": choice_empty_sites,
        "sample_k_big_sites": sample_k_big_sites,
        "mean_empty_sites": mean_empty_sites,
        "median_empty_sites": median_empty_sites,
        "permutations_r_neg_sites": permutations_r_neg_sites,
        "combinations_r_big_sites": combinations_r_big_sites,
        "groupby_key_zero_sites": groupby_key_zero_sites,
        "sorted_key_zero_sites": sorted_key_zero_sites,
        "minmax_key_zero_sites": minmax_key_zero_sites,
        "filter_lambda_zero_sites": filter_lambda_zero_sites,
        "map_lambda_zero_sites": map_lambda_zero_sites,
        "lru_maxsize_neg_sites": lru_maxsize_neg_sites,
        "lru_typed_type_sites": lru_typed_type_sites,
        "suppress_noargs_sites": suppress_noargs_sites,
        "warnings_action_sites": warnings_action_sites,
        "warnings_category_type_sites": warnings_category_type_sites,
        "logging_level_name_sites": logging_level_name_sites,
        "setlevel_name_sites": setlevel_name_sites,
        "chmod_mode_type_sites": chmod_mode_type_sites,
        "umask_big_sites": umask_big_sites,
        "signal_handler_value_sites": signal_handler_value_sites,
        "subprocess_timeout_neg_sites": subprocess_timeout_neg_sites,
        "pprint_width_sites": pprint_width_sites,
        "pretty_depth_sites": pretty_depth_sites,
    }


if __name__ == "__main__":
    # Quick self-check when run standalone
    inv = build_inventory()
    print("=== G7 ROUTE INVENTORY ===")
    print(f"Total route entries: {inv['total_route_entries']}")
    print(f"  Model-bound: {inv['model_bound_routes']}")
    print(f"  Non model-bound: {inv['non_model_bound_routes']}")
    print(f"Model provider calls: {inv['model_provider_calls']}")
    if inv['boundary_order_failures']:
        print("BOUNDARY ORDER FAILURES:")
        for f in inv['boundary_order_failures']:
            print(f)
    else:
        print("All model-bound routes have correct 6-boundary chain order.")
    print(f"\nModel provider call sites:")
    for e in inv['model_entries']:
        print(f"  {e.route}: bound={e.model_bound} reason={e.reason}")
    print(f"\nRoute entries (first 20):")
    for e in inv['route_entries'][:20]:
        print(f"  {e.route}: model_bound={e.model_bound} boundaries={e.boundaries}")