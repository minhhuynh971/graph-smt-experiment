#!/usr/bin/env python3
"""Repeated paired benchmark of verify-all and typed-filter strategies."""

from __future__ import annotations

import argparse
import csv
import datetime
import json
import platform
import os
import statistics
import sys
import time
from pathlib import Path

import z3

from abac_filter_verify.containment import candidate_ids
from abac_filter_verify.graph import build_graph
from abac_filter_verify.normalize import normalize_file
from abac_filter_verify.schema import AttributeSchema
from abac_filter_verify.smt import compile_graph
from abac_filter_verify.verify import verify_sequential


RAW_FIELDS = (
    "dataset_id", "N", "rho", "repeat", "strategy", "strategy_position",
    "candidate_count", "query_count", "removed_count", "remaining_count",
    "parse_normalize_ms", "graph_compile_ms", "filter_ms", "query_build_ms",
    "solver_ms", "verify_wall_ms", "total_wall_ms", "final_equivalent",
    "validation_queries", "validation_solver_ms",
)


def run_strategy(xml: Path, schema_path: Path, strategy: str, *, known_candidate_count: int | None = None) -> dict:
    total_started = time.perf_counter()
    schema = AttributeSchema.from_json(schema_path)
    normalize_started = time.perf_counter()
    normalized = normalize_file(xml, schema)
    normalize_ms = (time.perf_counter() - normalize_started) * 1000
    compile_started = time.perf_counter()
    graph = build_graph(normalized)
    compiled = compile_graph(graph, schema)
    compile_ms = (time.perf_counter() - compile_started) * 1000
    filter_ms = 0.0
    if strategy == "filter-verify":
        filter_started = time.perf_counter()
        selected = candidate_ids(graph, schema)
        filter_ms = (time.perf_counter() - filter_started) * 1000
        candidate_count = len(selected)
    else:
        selected = tuple(rule.id for rule in normalized.rules)
        candidate_count = known_candidate_count if known_candidate_count is not None else -1
    verify_started = time.perf_counter()
    result = verify_sequential(compiled, selected)
    verify_ms = (time.perf_counter() - verify_started) * 1000
    return {
        "N": len(normalized.rules),
        "candidate_count": candidate_count,
        "query_count": len(result.results),
        "removed_count": len(result.removed_ids),
        "remaining_count": len(result.retained_ids),
        "parse_normalize_ms": normalize_ms,
        "graph_compile_ms": compile_ms,
        "filter_ms": filter_ms,
        "query_build_ms": sum(item.query_build_ms for item in result.results),
        "solver_ms": sum(item.solver_ms for item in result.results),
        "verify_wall_ms": verify_ms,
        "total_wall_ms": (time.perf_counter() - total_started) * 1000,
        "final_equivalent": result.final_equivalent,
        "validation_queries": 1,
        "validation_solver_ms": result.validation_solver_ms,
    }


def quartiles(values: list[float]) -> tuple[float, float, float]:
    ordered = sorted(values)
    median = statistics.median(ordered)
    if len(ordered) == 1:
        return ordered[0], median, ordered[0]
    cut = len(ordered) // 2
    return statistics.median(ordered[:cut]), median, statistics.median(ordered[-cut:])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", default="data/generated")
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--raw", default="results/scaling_raw.csv")
    parser.add_argument("--summary", default="results/scaling_summary.csv")
    parser.add_argument("--metadata", default="results/run_metadata.json")
    args = parser.parse_args()
    data = Path(args.data)
    rows = []
    for manifest_path in sorted(data.glob("*.manifest.json")):
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        dataset_id = manifest["dataset_id"]
        xml = data / f"{dataset_id}.xml"
        schema = data / f"{dataset_id}.schema.json"
        setup_schema = AttributeSchema.from_json(schema)
        setup_normalized = normalize_file(xml, setup_schema)
        setup_candidate_count = len(candidate_ids(build_graph(setup_normalized), setup_schema))
        for _ in range(args.warmups):
            run_strategy(xml, schema, "verify-all", known_candidate_count=setup_candidate_count)
            run_strategy(xml, schema, "filter-verify", known_candidate_count=setup_candidate_count)
        for repeat in range(args.repeats):
            strategies = ("verify-all", "filter-verify") if repeat % 2 == 0 else ("filter-verify", "verify-all")
            for position, strategy in enumerate(strategies):
                row = run_strategy(xml, schema, strategy, known_candidate_count=setup_candidate_count)
                row.update({
                    "dataset_id": dataset_id,
                    "rho": manifest["rho_requested"],
                    "repeat": repeat,
                    "strategy": strategy,
                    "strategy_position": position,
                })
                rows.append(row)

    raw_path = Path(args.raw)
    raw_path.parent.mkdir(parents=True, exist_ok=True)
    with raw_path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=RAW_FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    summary_fields = (
        "dataset_id", "N", "rho", "strategy", "repeats", "candidate_count",
        "query_count", "removed_count", "remaining_count", "total_ms_q1",
        "total_ms_median", "total_ms_q3", "filter_ms_median",
        "query_build_ms_median", "solver_ms_median", "paired_speedup_q1",
        "paired_speedup_median", "paired_speedup_q3", "final_equivalent",
    )
    summary_rows = []
    keys = sorted({(row["dataset_id"], row["strategy"]) for row in rows})
    for dataset_id, strategy in keys:
        selected = [row for row in rows if row["dataset_id"] == dataset_id and row["strategy"] == strategy]
        q1, median, q3 = quartiles([float(row["total_wall_ms"]) for row in selected])
        all_by_repeat = {
            row["repeat"]: float(row["total_wall_ms"])
            for row in rows if row["dataset_id"] == dataset_id and row["strategy"] == "verify-all"
        }
        filter_by_repeat = {
            row["repeat"]: float(row["total_wall_ms"])
            for row in rows if row["dataset_id"] == dataset_id and row["strategy"] == "filter-verify"
        }
        speedups = [all_by_repeat[repeat] / filter_by_repeat[repeat] for repeat in sorted(all_by_repeat)]
        speed_q1, speed_median, speed_q3 = quartiles(speedups)
        first = selected[0]
        summary_rows.append({
            "dataset_id": dataset_id,
            "N": first["N"],
            "rho": first["rho"],
            "strategy": strategy,
            "repeats": len(selected),
            "candidate_count": first["candidate_count"],
            "query_count": first["query_count"],
            "removed_count": first["removed_count"],
            "remaining_count": first["remaining_count"],
            "total_ms_q1": round(q1, 3),
            "total_ms_median": round(median, 3),
            "total_ms_q3": round(q3, 3),
            "filter_ms_median": round(statistics.median(float(row["filter_ms"]) for row in selected), 3),
            "query_build_ms_median": round(statistics.median(float(row["query_build_ms"]) for row in selected), 3),
            "solver_ms_median": round(statistics.median(float(row["solver_ms"]) for row in selected), 3),
            "paired_speedup_q1": round(speed_q1, 3),
            "paired_speedup_median": round(speed_median, 3),
            "paired_speedup_q3": round(speed_q3, 3),
            "final_equivalent": all(row["final_equivalent"] for row in selected),
        })
    summary_path = Path(args.summary)
    with summary_path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=summary_fields)
        writer.writeheader()
        writer.writerows(summary_rows)

    metadata = {
        "generated_utc": datetime.datetime.now(datetime.UTC).isoformat(),
        "command": " ".join(sys.argv),
        "python": platform.python_version(),
        "z3": z3.get_version_string(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "logical_cpu_count": os.cpu_count(),
        "repeats": args.repeats,
        "warmups": args.warmups,
        "datasets": len({row["dataset_id"] for row in rows}),
    }
    Path(args.metadata).write_text(json.dumps(metadata, indent=2, sort_keys=True), encoding="utf-8")
    print(f"wrote {len(rows)} raw runs and {len(summary_rows)} summaries")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
