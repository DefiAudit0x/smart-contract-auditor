"""Validator for closure_schema_registry.json (design-only, not adopted).

Checks the registry enumerates every closure dataclass with exact field
names, lists domain prefixes, and keeps the 13 leaf schemas at
DEFINED_DRAFT (fields/codecs defined in closure_leaf_schemas for
review; not adopted, not in effect). Q6 remains GATE FAIL / DO NOT
QUALIFY; 0/35 steps closed.
"""
import dataclasses
import importlib
import json
import pathlib

_REGISTRY = pathlib.Path(__file__).with_name("closure_schema_registry.json")
_MODULES = (
    "closure", "closure_batch1", "closure_batch2", "closure_batch3",
    "closure_batch4", "closure_batch5", "closure_batch6",
    "closure_batch7", "closure_g1_local", "closure_g2_local",
    "closure_g3_local", "closure_g4_local", "closure_g5_local",
    "closure_g6_local", "closure_g7_local", "closure_g8_local",
    "closure_g9_local", "closure_k13_local", "closure_leaf_schemas",
    "closure_local_all",
)


def load_registry(path=None):
    return json.loads(pathlib.Path(path or _REGISTRY).read_text())


def registry_problems(registry=None):
    reg = load_registry() if registry is None else registry
    problems = []
    if reg.get("status") != "DESIGN_ONLY_NOT_ADOPTED":
        problems.append("registry must stay DESIGN_ONLY_NOT_ADOPTED")
    if reg.get("steps_closed") != 0:
        problems.append("registry closes no step")
    if reg.get("q6") != "GATE FAIL / DO NOT QUALIFY":
        problems.append("q6 must stay GATE FAIL / DO NOT QUALIFY")
    if reg.get("digest", {}).get("algorithm") != "SHA-256":
        problems.append("digest algorithm must be SHA-256")
    if reg.get("signature", {}).get("algorithm") != "Ed25519":
        problems.append("signature algorithm must be Ed25519")
    digest = reg.get("digest", {})
    if digest.get("framing") != ("LBS-CLOSURE/v3/<domain>\\0 + 1-byte "
                                  "type tag + 8-byte length-prefixed parts"):
        problems.append("digest framing must be v3 type-tagged framing")
    expected_domains = {"anchor-entry", "anchor-log-state",
                        "consent-api-state", "consent-fence-state",
                        "consent-ledger-state", "package",
                        "producer-payload", "release", "review-migration",
                        "root-key-fingerprint"}
    if set(digest.get("domains", [])) != expected_domains:
        problems.append("digest domains must enumerate all closure domains")
    listed = {(t["module"], t["name"]): [f["name"] for f in t["fields"]]
              for t in reg.get("types", [])}
    if len(listed) != len(reg.get("types", [])):
        problems.append("duplicate type entries")
    for name in _MODULES:
        mod = importlib.import_module("w1.lbs." + name)
        for attr in dir(mod):
            if attr.startswith("_"):
                continue
            obj = getattr(mod, attr)
            if dataclasses.is_dataclass(obj) \
                    and obj.__module__ == mod.__name__:
                key = (mod.__name__, attr)
                fields = [f.name for f in dataclasses.fields(obj)]
                if listed.get(key) != fields:
                    problems.append(f"type mismatch: {key}")
    leaf_mod = importlib.import_module("w1.lbs.closure_leaf_schemas")
    leaves = reg.get("open_leaf_schemas", [])
    if [leaf.get("name") for leaf in leaves] != \
            list(leaf_mod.LEAF_SCHEMA_NAMES):
        problems.append("leaf schemas must enumerate the 13 defined types")
    for leaf in leaves:
        if leaf.get("status") != "DEFINED_DRAFT":
            problems.append(
                f"leaf schema not DEFINED_DRAFT: {leaf.get('name')}")
    if leaf_mod.STATUS != "DEFINED_DRAFT" or leaf_mod.ADOPTED:
        problems.append("leaf schemas must stay DEFINED_DRAFT, not adopted")
    if not reg.get("prefixes"):
        problems.append("prefixes required")
    return problems
