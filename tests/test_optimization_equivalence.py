"""Optimized screening/safety must match the pre-optimization implementations exactly.

Generates the 100-rule pilot corpus with the bundled xacBench paper-profile JAR and
compares candidate lists (content and order) and safety results (status, reachable
states and witness) before and after repair. Larger corpora are checked by
scripts/check_optimization_equivalence.py.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "experiments"), str(ROOT / "scripts")]

from check_optimization_equivalence import check  # noqa: E402

JAR = ROOT / "tools" / "xacbench" / "build" / "paper-profile.jar"
CONFIG = ROOT / "tools" / "xacbench" / "configs" / "pilot.properties"


@pytest.fixture(scope="module")
def pilot_corpus(tmp_path_factory):
    if shutil.which("java") is None or not JAR.exists():
        pytest.skip("java or generator JAR unavailable")
    output = tmp_path_factory.mktemp("opt") / "corpus"
    subprocess.run(["java", "-jar", str(JAR), "--config", str(CONFIG), "--output", str(output)],
                   check=True, capture_output=True)
    datasets = sorted(path.parent for path in output.rglob("policy.xml"))
    assert len(datasets) == 4
    return datasets


def test_optimized_screening_and_safety_match_reference(pilot_corpus):
    rows = [check(dataset) for dataset in pilot_corpus]
    assert all(row["equal"] for row in rows), json.dumps(rows, indent=2)
    scenarios = [row for row in rows if "final_safety_status" in row]
    assert len(scenarios) == 3
    assert {row["pre_repair_safety_status"] for row in scenarios} == {"UNSAFE"}
    assert {row["final_safety_status"] for row in scenarios} == {"CERTIFIED_SAFE"}
