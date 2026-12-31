"""Validator for closure_schema_registry.json (design-only, not adopted).

Checks the registry enumerates every closure dataclass with exact field
names, lists domain prefixes, and keeps open leaf schemas OPEN.
Q6 remains GATE FAIL / DO NOT QUALIFY; 0/35 steps closed.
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
    "closure_g9_local", "closure_k13_local", "closure_local_all",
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
    if reg.get("digest", {}).get("algorithm") != "SHA-256":
        problems.append("digest algorithm must be SHA-256")
    if reg.get("signature", {}).get("algorithm") != "Ed25519":
        problems.append("signature algorithm must be Ed25519")
    listed = {(t["module"], t["name"]): [f["name"] for f in t["fields"]]
              for t in reg.get("types", [])}
    if len(listed) != len(reg.get("types", [])):
        problems.append("duplicate type entries")
    for name in _MODULES:
        mod = importlib.import_module("w1.lbs." + name)
        for attr in dir(mod):
            obj = getattr(mod, attr)
            if dataclasses.is_dataclass(obj) \
                    and obj.__module__ == mod.__name__:
                key = (mod.__name__, attr)
                fields = [f.name for f in dataclasses.fields(obj)]
                if listed.get(key) != fields:
                    problems.append(f"type mismatch: {key}")
    for leaf in reg.get("open_leaf_schemas", []):
        if leaf.get("status") != "OPEN":
            problems.append(f"leaf schema not OPEN: {leaf.get('name')}")
    if not reg.get("prefixes"):
        problems.append("prefixes required")
    return problems
