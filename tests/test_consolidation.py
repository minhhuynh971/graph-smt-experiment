from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import run_experiments as workflows


def test_cli_routes_from_an_unrelated_working_directory() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        result = subprocess.run(
            [sys.executable, str(ROOT / "run_experiments.py"), "list"],
            cwd=temporary,
            capture_output=True,
            text=True,
            check=False,
        )
    assert result.returncode == 0, result.stderr
    assert "composition" in result.stdout
    assert "scale-sessions" in result.stdout


def test_output_guard_rejects_retained_evidence_locations() -> None:
    with pytest.raises(workflows.WorkflowError, match="new child"):
        workflows.safe_run_directory("xacbench", ROOT / "results" / "overwrite")
    with pytest.raises(workflows.WorkflowError, match="new child"):
        workflows.safe_run_directory("paper-studies", ROOT / "output" / "paper-studies" / ".." / ".." / "journal-paper" / "fresh")


def test_completion_count_comes_from_configured_safety_instances() -> None:
    pilot = workflows.parse_properties(ROOT / "tools" / "xacbench" / "configs" / "pilot.properties")
    assert workflows.expected_variant_count(pilot) == 4
    custom = dict(pilot, safety_instances_per_family="2")
    assert workflows.expected_variant_count(custom) == 7
    baseline_only = dict(pilot, safety_instances_per_family="0")
    assert workflows.expected_variant_count(baseline_only) == 1


def test_failure_and_incomplete_statuses_are_not_reported_as_pass() -> None:
    assert workflows.classify_status(0, {"status": "PASS"}) == "PASS"
    assert workflows.classify_status(0, {"status": "FAIL"}) == "FAIL"
    assert workflows.classify_status(0, None) == "INCOMPLETE"
    assert workflows.classify_status(None, None, timed_out=True) == "INCOMPLETE"
    assert workflows.classify_status(1, {"status": "PASS"}) == "FAIL"


def test_frozen_confirmatory_protocol_hash_is_enforced() -> None:
    original = ROOT / "docs" / "protocols" / "journal-confirmatory-b1740dc722324edcfcc0e80e23ed372536011867dfe9c7dbec2e5e1b50c4eff7.md"
    expected = hashlib.sha256(original.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory() as temporary:
        altered = Path(temporary) / "altered-protocol.md"
        altered.write_bytes(original.read_bytes() + b"\nchanged\n")
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT / "src")
        result = subprocess.run(
            [sys.executable, "-m", "experiments.run_journal_confirmatory",
             "--protocol", str(altered), "--expected-protocol-sha256", expected, "--sizes", "10"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
    assert result.returncode != 0
    assert "protocol digest mismatch" in (result.stdout + result.stderr)


def test_scale_session_copy_uses_frozen_files_without_old_execution_marker() -> None:
    source = ROOT.parent / "journal-paper" / "artifacts" / "scale-sessions-local-run"
    freeze = json.loads((source / "freeze.json").read_text())
    with tempfile.TemporaryDirectory() as temporary:
        target = Path(temporary) / "isolated-artifact"
        workflows.copy_frozen_artifact(source, target, scale=True)
        assert not (target / "execution-start.json").exists()
        assert workflows.digest(target / "driver.py") == freeze["executing_driver_sha256"]
        for entry in freeze["files"]:
            assert workflows.digest(target / entry["path"]) == entry["sha256"]
