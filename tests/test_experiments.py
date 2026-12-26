from __future__ import annotations

import importlib.util
import sys
import json
from pathlib import Path


SCRIPT = Path(__file__).parents[1] / "experiments" / "generate_scaling.py"
SPEC = importlib.util.spec_from_file_location("generate_scaling", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


def test_generator_distinguishes_independent_and_canonical_redundancy():
    dataset = MODULE.generate(100, 0.05)
    assert dataset.manifest["planted_duplicate_count"] == 5
    assert len(dataset.manifest["canonical_removal_indices"]) == 5
    assert len(dataset.manifest["independent_redundant_indices"]) > 5


def test_generator_is_deterministic_and_unique_prefix_is_valid():
    first = MODULE.generate(100, 0.25)
    second = MODULE.generate(100, 0.25)
    assert first.xml == second.xml
    assert first.manifest == second.manifest
    assert len(set(MODULE.signature(index) for index in range(100))) == 100


def test_continue_manifest_traces_evaluated_units():
    root = Path(__file__).parents[1]
    manifest_path = root / "data" / "continue" / "continue_permit_derivative.manifest.json"
    if not manifest_path.exists():
        return
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    records = manifest["source_rules"]
    assert len(records) == manifest["emitted_units"]
    assert len({record["evaluated_unit_id"] for record in records}) == manifest["emitted_units"]
    assert all(record["output_rule_id"].startswith("unit-") for record in records)


def test_continue_manifest_contains_audit_summary():
    root = Path(__file__).parents[1]
    manifest_path = root / "data" / "continue" / "continue_permit_derivative.manifest.json"
    if not manifest_path.exists():
        return
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    audit = manifest["audit_summary"]
    assert audit["source_permit_rules"] == 238
    assert audit["source_deny_rules"] == 60
    assert audit["distinct_source_permit_rules"] == 238
    assert audit["emitted_units"] == manifest["emitted_units"] == 338
    assert audit["evaluated_units"] == len(manifest["source_rules"])
    assert audit["permission_units"] == {"create": 49, "delete": 45, "read": 179, "write": 65}
    assert audit["schema_attributes_by_side"] == {"action": 1, "object": 1, "user": 12}
    assert audit["non_action_attributes_with_other"] == 13
