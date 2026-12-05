"""Opt-in mapped-row orchestration; collection observations precede execution.

Selection requires w1_selection (paths) and w1_confirmation_ref. Form callers
encode the list and optional w1_exclusions (path -> reason) as JSON. No discovery
rule constitutes confirmation. Adapter records are versioned JSON artifacts,
leaving the closed schema-2 record codec unchanged. W1Service owns G1/G2,
transport, consent, protected persistence and immutable continuation records.
"""
from dataclasses import dataclass
import io
import json
import os
from pathlib import Path
import stat
from uuid import uuid4
from types import SimpleNamespace
import zipfile

from ..api import VERSION, _losses, public
from ..delivery import NON_CLAIMS
from ..store import Purpose
from ..execution import GateOutcome
from ..models import Immutable, Kind, Obligation, SubmissionEvent
from ..snapshot import digest, source_bytes
from .archive import ZipEntryState, ZipInventory
from .collection import (CollectionExclusion, CollectionInventory, CollectionItem,
                         CollectionShortfall, SelectedItem, select)
from .explorer import ExplorerPackage, ProxyBoundary
from .folder import BatchParent, FolderInventory, FolderSelection
from .standard import StandardRefusal, build_standard


def withheld(reason, **fields):
    return dict(disposition="WITHHELD", envelope=None, blockers=[reason], non_claims=NON_CLAIMS, **fields)


def enabled(value):
    if value is True or value == "true":
        return True
    if value is False or value == "false":
        return False
    raise ValueError("Field 'w1_enabled' must be true or false")


def save(service, run, value):
    return service.put(run, json.dumps(dict(adapter_schema=1, type=type(value).__name__,
                                           record=public(value)), sort_keys=True))


def option(options, key, default):
    value = options.get(key, default)
    return json.loads(value) if isinstance(value, str) and key in ("w1_selection", "w1_exclusions") else value


def selection_for(inventory, options):
    paths = option(options, "w1_selection", [])
    excluded = option(options, "w1_exclusions", {})
    confirmation = options.get("w1_confirmation_ref")
    if not isinstance(paths, list) or any(not isinstance(p, str) for p in paths) or len(set(paths)) != len(paths):
        raise ValueError("w1_selection must contain distinct paths")
    if not isinstance(excluded, dict) or any(not isinstance(v, str) or not v.strip() for v in excluded.values()):
        raise ValueError("w1_exclusions requires explicit reasons")
    known = {i.path for i in inventory.items}
    if not set(paths) <= known or not set(excluded) <= known or set(paths) & set(excluded):
        raise ValueError("selection/exclusion paths must partition observed inventory")
    selected, exclusions = [], []
    failures = {s.entry_id for s in inventory.shortfalls}
    for item in inventory.items:
        if item.entry_id in failures:
            continue
        if item.path in paths:
            selected.append(SelectedItem(item.entry_id, "explicit caller selection"))
        else:
            exclusions.append(CollectionExclusion(item.entry_id, excluded.get(item.path, "not selected by caller")))
    return select(inventory, tuple(selected), exclusions=tuple(exclusions),
                  confirmation_ref=confirmation if isinstance(confirmation, str) and confirmation.strip() else None)


@dataclass(frozen=True)
class BatchExecutionContext(Immutable):
    # Service is invocation-local, not evidence; request options are immutable JSON.
    service: object
    row_id: str
    options_json: str

    def execute(self, root):
        return folder(self.service, root, self.row_id, json.loads(self.options_json))


def folder(service, root, row, options):
    root = os.path.realpath(root)
    items, contents, failures = [], {}, []
    def onerror(error):
        failures.append(CollectionShortfall(str(error.filename), "unreadable entry", "folder enumeration failed"))
    for directory, dirs, files in os.walk(root, followlinks=False, onerror=onerror):
        # Symlinked directories are inventory entries, never traversed or hidden.
        links = [d for d in dirs if os.path.islink(os.path.join(directory, d))]
        dirs[:] = sorted(d for d in dirs if d not in links)
        for name in sorted(files + links):
            path = os.path.join(directory, name)
            rel = os.path.relpath(path, root)
            entry = "folder:" + str(len(items))
            content = None
            try:
                # Refuse links and special files without following/opening them.
                if not stat.S_ISREG(os.lstat(path).st_mode):
                    raise ValueError("not a regular file")
                content = Path(path).read_bytes()
                contents[entry] = content
            except (OSError, ValueError):
                failures.append(CollectionShortfall(entry, "unreadable entry", "regular file bytes unavailable"))
            items.append(CollectionItem(entry, rel, entry, digest(content) if content is not None else None))
    if not os.path.isdir(root):
        failures.append(CollectionShortfall("enumeration", "missing file", "folder unavailable"))
    inv = CollectionInventory(row, tuple(items), "folder", root,
                              "partial" if any(s.entry_id not in contents for s in failures) else "complete",
                              "folder discovery shortfall" if failures else None, tuple(failures))
    observed = FolderInventory(root, inv)
    selected = selection_for(inv, options)
    return run_collection(service, selected, contents, options, FolderSelection(observed, selected))


def archive(service, original, options):
    from security_utils import validate_zip_infos, MAX_ZIP_MEMBERS, MAX_ZIP_UNCOMPRESSED_BYTES
    entries, contents = [], {}
    state, reason = "opened", None
    try:
        with zipfile.ZipFile(io.BytesIO(original)) as zf:
            infos = zf.infolist()
            # Reuse existing safety constraints, never publish them as capacity
            # promises. Unsafe entries remain visible without extraction.
            if len(infos) > MAX_ZIP_MEMBERS or sum(i.file_size for i in infos) > MAX_ZIP_UNCOMPRESSED_BYTES:
                state, reason = "rejected container", "archive exceeds existing ZIP safety constraints"
            for index, info in enumerate(infos):
                entry = "zip:" + str(index)
                content, entry_state, why = None, "extracted", None
                mode = info.external_attr >> 16
                try:
                    validate_zip_infos(SimpleNamespace(infolist=lambda: [info]))
                except ValueError as exc:
                    entry_state, why = "unsupported entry", str(exc)
                if state != "opened":
                    entry_state, why = "rejected container", reason
                elif info.is_dir() or (stat.S_IFMT(mode) not in (0, stat.S_IFREG)):
                    entry_state, why = "unsupported entry", "directory or non-regular ZIP entry"
                if entry_state == "extracted":
                    try:
                        content = zf.read(info)
                        contents[entry] = content
                    except Exception:
                        entry_state, why = "unreadable", "ZIP entry bytes unavailable"
                entries.append(ZipEntryState(entry, info.filename, entry,
                    digest(content) if content is not None else None, entry_state, why))
    except (zipfile.BadZipFile, OSError):
        state, reason = "rejected container", "Invalid zip file"
    observed = ZipInventory("K11", digest(original), tuple(entries), "complete" if state == "opened" else "partial",
                            reason, state, reason)
    return run_collection(service, selection_for(observed.inventory, options), contents, options, observed, original)


def prepare(service, row, item, content, selection, parent, options):
    """Create mapped declaration, then reuse existing W1Service execution/G2."""
    from agents.pipeline import _strip_untrusted_fences, truncate_code
    run = uuid4().hex
    service.put(run, content, "intake")
    unit = source_bytes(item.artifact_id, item.path, 0, content)
    if not unit.decoded.text:
        raise ValueError("empty source cannot be analyzed")
    if not item.path.lower().endswith(".sol"):
        raise ValueError("source type has no configured Standard preparation")
    variant = options.get("w1_support_variant") or None
    if variant is not None and variant not in service.qualified_variants:
        raise ValueError("support variant has no explicitly configured qualification")
    # The child promise is one file, independent of failed siblings. Its parent
    # retains ALL collection shortfalls and the original confirmed selection.
    inv = CollectionInventory(row, (item,), selection.inventory.enumeration_source,
                              selection.inventory.source_identity, "complete", None)
    child_selection = select(inv, (SelectedItem(item.entry_id, "confirmed independent per-file scope"),),
                             confirmation_ref=selection.confirmation_ref)
    context = (Obligation(run + ":context", Kind.CONTEXT, None, True, None, None, None,
                          "required import/build context not established"),) if "import" in unit.decoded.text else ()
    built = build_standard(row, selection=child_selection, entry_id=item.entry_id, run_id=run,
        event=SubmissionEvent(uuid4().hex, item.path, parent), unit=unit, participants=service.models,
        attempt_ids=(run + ":audit", run + ":validation"), context_obligations=(context, context),
        declaration_ref=run + ":fixed-contract", version=VERSION, support_variant=variant)
    if isinstance(built, StandardRefusal):
        raise ValueError(built.reason)
    prepared = truncate_code(unit.decoded.text)
    losses = _losses(unit, _strip_untrusted_fences(prepared), run + ":assembly:0") + _losses(unit, prepared[:3000], run + ":assembly:1")
    # Refuse intentional omissions before work. No new consent flow is invented.
    if context:
        service.put(run, built.snapshot, "intake")
        raise ValueError("required import/build context unresolved; revise submission")
    if losses:
        service.put(run, built.snapshot, "intake")
        raise ValueError("controlled preparation would omit source; revise submission")
    snap = service.put(run, built.snapshot, "intake")
    adm = service.put(run, built.declaration.admission)
    dec = service.put(run, built.declaration)
    save(service, run, built)
    # The parent record is a dependency of every child, including continuations.
    service.put(run, json.dumps(dict(parent=parent, selection=public(selection)), sort_keys=True))
    service.event("w1-created", run, snapshot=snap, admission=adm, declaration=dec, filename=item.path, parent=parent)
    service.put(run, GateOutcome(built.declaration.identity, "G0", "passed", (snap, dec), ()))
    return built


def run_collection(service, selection, contents, options, observed, original=None, *, blockers=()):
    parent_id = uuid4().hex
    results, children, failures = [], [], list(selection.shortfalls)
    built_runs = []
    try:
        if original is not None:
            service.put(parent_id, original, "intake")
        save(service, parent_id, observed)
        save(service, parent_id, selection)
        for entry, content in contents.items():
            service.put(parent_id, content, "intake")
        for chosen in selection.selected:
            item = next(i for i in selection.inventory.items if i.entry_id == chosen.entry_id)
            try:
                if not selection.confirmation_ref:
                    raise ValueError("selection not explicitly confirmed")
                if blockers:
                    raise ValueError("; ".join(blockers))
                built = prepare(service, selection.inventory.row_id, item, contents[item.entry_id], selection, parent_id, options)
                children.append(built.child_reference)
                built_runs.append(built)
            except Exception as exc:
                why = "per-file preservation/admission failed: " + str(exc)
                failures.append(CollectionShortfall(item.entry_id, "unknown", why))
                results.append(dict(entry_id=item.entry_id, file=item.path, **withheld(why)))
        final_selection = select(selection.inventory, selection.selected,
            exclusions=tuple(e for e in selection.exclusions if e.shortfall is None),
            confirmation_ref=selection.confirmation_ref, shortfalls=tuple(failures))
        parent = (BatchParent(parent_id, final_selection, tuple(children))
                  if selection.inventory.row_id != "K14" else observed)
        parent_ref = save(service, parent_id, parent)
        refs = service.refs(parent_id)
        if not service.check(refs).valid:
            raise OSError("parent inventory preservation failed")
        for built in built_runs:
            run = built.child_reference.run_id
            try:
                # Copies are governed/frozen under the child's run too, so
                # continuation delivery rechecks the complete parent closure.
                for ref in refs:
                    captured = service.store.read_artifact(ref, identity=service.actor, purpose=Purpose.REVIEW)
                    if not captured.valid:
                        raise OSError("parent evidence unavailable")
                    service.put(run, captured.content)
                service.put(run, json.dumps(dict(parent_id=parent_id, parent_ref=parent_ref, dependencies=refs), sort_keys=True))
                if not service.check(refs).valid:
                    raise OSError("parent evidence unavailable")
                result = service.release(run)
            except Exception:
                try:
                    service.event("w1-evidence-failed", run, blocker="parent dependency preservation failed")
                except Exception:
                    pass
                result = withheld("per-file dependency preservation failed", run_id=run)
            results.append(dict(entry_id=built.entry_id, file=built.snapshot.units[0].path, **result))
        for item in selection.inventory.items:
            if any(r['entry_id'] == item.entry_id for r in results):
                continue
            reasons = [e.reason for e in final_selection.exclusions if e.entry_id == item.entry_id]
            results.append(dict(entry_id=item.entry_id, file=item.path, disposition="WITHHELD" if
                any(s.entry_id == item.entry_id for s in failures) else "EXCLUDED", reasons=reasons, envelope=None))
        if not service.check(refs).valid:
            raise OSError("parent evidence unavailable at delivery")
        response = dict(parent_id=parent_id, parent=public(parent), inventory=public(final_selection.inventory),
                        selection=public(final_selection), results=results, non_claims=NON_CLAIMS)
        save(service, parent_id, response)
        return response
    except Exception:
        return dict(parent_id=parent_id, parent=None, inventory=public(selection.inventory), selection=public(selection),
                    results=[dict(entry_id=i.entry_id, file=i.path, **withheld("parent preservation failed"))
                             for i in selection.inventory.items], **withheld("parent preservation failed"))


def explorer(service, chain, address, data, options):
    """Consume loader observations only. Never fetch or recover units from markers.

    A capable loader supplies units=[{path, original: bytes}], package_identity,
    retrieval_completeness/reason and proxy_boundary. Legacy assembled code is
    preserved as received text, but cannot establish original package fidelity.
    """
    contents, items = {}, []
    for index, unit in enumerate(data.get("units", ())):
        entry = "explorer:" + str(index)
        content = unit.get("original")
        if isinstance(content, bytes):
            contents[entry] = content
        items.append(CollectionItem(entry, unit.get("path"), entry, digest(content) if isinstance(content, bytes) else None))
    completeness = data.get("retrieval_completeness", "unknown")
    reason = data.get("retrieval_reason") or (None if completeness == "complete" else "loader does not establish original per-file retrieval")
    inv = CollectionInventory("K14", tuple(items), "Explorer", data.get("package_identity"), completeness, reason)
    selected = selection_for(inv, options)
    proxy = data.get("proxy_boundary", {})
    boundary = ProxyBoundary(proxy.get("proxy_address"), proxy.get("implementation_address"),
        proxy.get("observation_ref"), tuple(proxy.get("not_verified", ("proxy/implementation boundary not established",))))
    package = ExplorerPackage(chain, address, data.get("explorer"), data.get("package_identity"),
        data.get("compiler"), data.get("compiler_version"), selected, tuple(contents), completeness, reason, boundary,
        ("retrieval identity only", "deployed-bytecode correspondence not verified"))
    received = {k: v for k, v in data.items() if k != "units"}
    contents["loader-response"] = json.dumps(received, sort_keys=True).encode("utf-8")
    result = run_collection(service, package.unit_selection, contents, options, package,
                            blockers=package.complete_blockers + tuple(
                                "retrieved " + key + " differs from caller identity"
                                for key, expected in (("chain", chain), ("address", address))
                                if data.get(key) is not None and data[key] != expected))
    result["package"] = public(package)
    if not items:
        result.update(withheld("original Explorer units unavailable; assembled source is not a faithful package capture"))
    return result
