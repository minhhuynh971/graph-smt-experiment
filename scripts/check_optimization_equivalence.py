"""Differential check: optimized vs. pre-optimization screening and safety search.

For every dataset directory containing policy.xml, schema.json and scenario.json
(baseline directories without a scenario only exercise screening), this compares:

* ``candidate_pairs`` (new) with the pre-optimization all-pairs scan, on the source
  policy and on the policy after initial normalization;
* ``check_safety`` (new) with the pre-optimization full-domain search, on the
  source policy (expected UNSAFE, witness compared) and on the repaired final
  policy (expected CERTIFIED_SAFE, reachable states compared).

Usage: python scripts/check_optimization_equivalence.py DATASET_DIR [...] [--json OUT]
Exit status is nonzero on any mismatch.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT), str(ROOT / "experiments")]

from abac_filter_verify.containment import candidate_pairs  # noqa: E402
from abac_filter_verify.normalize import normalize_file  # noqa: E402
from abac_filter_verify.pipeline import run_repair_pipeline  # noqa: E402
from abac_filter_verify.safety import check_safety  # noqa: E402
from abac_filter_verify.schema import AttributeSchema  # noqa: E402
from run_corpus_scaling import compile_scenario  # noqa: E402
from tests.reference_impl.containment_before_opt import candidate_pairs as old_candidate_pairs  # noqa: E402
from tests.reference_impl.safety_before_opt import check_safety as old_check_safety  # noqa: E402


def screen_key(candidates):
    # The reference module defines its own Candidate class; compare by content and order.
    return [(c.narrow_id, c.broad_id, str(c.kind.value)) for c in candidates]


def safety_key(result):
    return (result.status.value, tuple(s.value for s in result.reachable_states), result.witness)


def timed(callback):
    start = time.perf_counter()
    value = callback()
    return value, time.perf_counter() - start


def compare_screen(policy, schema, label, row):
    new, t_new = timed(lambda: candidate_pairs(policy, schema))
    old, t_old = timed(lambda: old_candidate_pairs(policy, schema))
    equal = screen_key(new) == screen_key(old)
    row[f"{label}_screen_equal"] = equal
    row[f"{label}_screen_candidates"] = len(new)
    row[f"{label}_screen_seconds_old"] = t_old
    row[f"{label}_screen_seconds_new"] = t_new
    return equal


def compare_safety(policy, schema, monitor, label, row):
    new, t_new = timed(lambda: check_safety(policy, schema, monitor))
    old, t_old = timed(lambda: old_check_safety(policy, schema, monitor))
    equal = safety_key(new) == safety_key(old)
    row[f"{label}_safety_equal"] = equal
    row[f"{label}_safety_status"] = new.status.value
    row[f"{label}_safety_seconds_old"] = t_old
    row[f"{label}_safety_seconds_new"] = t_new
    return equal


def check(dataset: Path) -> dict:
    schema = AttributeSchema.from_json(dataset / "schema.json")
    policy = normalize_file(dataset / "policy.xml", schema)
    row = {"dataset": str(dataset), "rules": len(policy.rules)}
    ok = compare_screen(policy, schema, "source", row)
    scenario_path = dataset / "scenario.json"
    if scenario_path.exists():
        monitor = compile_scenario(json.loads(scenario_path.read_text()), schema)
        result = run_repair_pipeline(policy, schema, monitor, initial_cleanup=True)
        row["pipeline_status"] = result.certificate.status.value
        ok &= compare_screen(result.normalized_policy, schema, "normalized", row)
        ok &= compare_safety(result.normalized_policy, schema, monitor, "pre_repair", row)
        ok &= compare_safety(result.final_policy, schema, monitor, "final", row)
    row["equal"] = bool(ok)
    return row


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("datasets", nargs="+", type=Path)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    rows = []
    for dataset in args.datasets:
        row = check(dataset)
        rows.append(row)
        print(json.dumps(row), flush=True)
    if args.json:
        args.json.write_text(json.dumps(rows, indent=2))
    mismatches = [r["dataset"] for r in rows if not r["equal"]]
    print(f"{len(rows) - len(mismatches)}/{len(rows)} datasets equal", flush=True)
    return 1 if mismatches else 0


if __name__ == "__main__":
    raise SystemExit(main())
