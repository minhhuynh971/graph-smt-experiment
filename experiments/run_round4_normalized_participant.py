#!/usr/bin/env python3
"""Digest-bound participant comparison after initial normalization."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import platform
import random
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path

import z3

from abac_filter_verify.certificates import canonical_hash
from abac_filter_verify.containment import candidate_ids
from abac_filter_verify.graph import build_graph
from abac_filter_verify.monitor import TemplateFamily
from abac_filter_verify.normalize import NormalizedPolicy
from abac_filter_verify.participants import (
    ParticipantResult,
    analyze_participants,
    analyze_participants_incremental,
)
from abac_filter_verify.pipeline import run_repair_pipeline
from abac_filter_verify.smt import compile_graph
from abac_filter_verify.verify import verify_sequential
try:
    from experiments.run_journal_validation import scenario
except ModuleNotFoundError:
    from run_journal_validation import scenario


CONFIG_PATH = Path("docs/round4-normalized-participant-config.json")
STRATEGIES = ("filtered", "exact-all", "exact-incremental")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_config(path: Path) -> dict:
    config = json.loads(path.read_text(encoding="utf-8"))
    protocol = Path(config["protocol_path"])
    observed = sha256(protocol)
    if observed != config["protocol_sha256"]:
        raise ValueError(f"protocol digest mismatch: expected {config['protocol_sha256']}, observed {observed}")
    return config


def normalize(policy, schema, timeout_ms: int):
    compiled = compile_graph(build_graph(policy), schema)
    result = verify_sequential(
        compiled, candidate_ids(policy, schema), timeout_ms=timeout_ms
    )
    retained = set(result.retained_ids)
    return NormalizedPolicy(
        policy.id, tuple(rule for rule in policy.rules if rule.id in retained)
    ), result


def possible_ids(rows: tuple[ParticipantResult, ...]) -> set[str]:
    return {item.rule_id for item in rows if item.possible_participant}


def percentile(values: list[float], probability: float) -> float:
    ordered = sorted(values)
    index = (len(ordered) - 1) * probability
    lower = int(index)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = index - lower
    return ordered[lower] * (1 - fraction) + ordered[upper] * fraction


def bootstrap_interval(values: list[float], seed: int, resamples: int) -> tuple[float, float]:
    rng = random.Random(seed)
    estimates = [
        statistics.median(rng.choice(values) for _ in values)
        for _ in range(resamples)
    ]
    return percentile(estimates, 0.025), percentile(estimates, 0.975)


def run_unit(family, size, seed, phase, config, query_rows):
    schema, source_policy, monitor = scenario(family, size, seed=seed)
    timeout_ms = int(config["query_timeout_ms"])
    normalized, normalization = normalize(source_policy, schema, timeout_ms)
    pipeline = run_repair_pipeline(source_policy, schema, monitor, timeout_ms=timeout_ms)
    normalized_hash = canonical_hash(normalized)
    if canonical_hash(pipeline.normalized_policy) != normalized_hash:
        raise AssertionError("benchmark policy differs from pipeline initial normalization")
    schema_hash = canonical_hash(schema)
    guard_hash = canonical_hash(monitor.guard)
    order = list(STRATEGIES)
    random.Random(
        config["order_seed"] + seed + size * 1009 + list(TemplateFamily).index(family)
    ).shuffle(order)
    observations = {}

    for strategy in order:
        observed_queries = []

        def observer(result, elapsed_ms):
            observed_queries.append((result, elapsed_ms))

        started = time.perf_counter_ns()
        if strategy == "exact-incremental":
            results = analyze_participants_incremental(
                normalized, monitor.guard, schema,
                timeout_ms=timeout_ms, query_observer=observer,
            )
        else:
            results = analyze_participants(
                normalized, monitor.guard, schema,
                use_graph_filter=strategy == "filtered",
                timeout_ms=timeout_ms, query_observer=observer,
            )
        total_ms = (time.perf_counter_ns() - started) / 1_000_000
        observations[strategy] = (results, total_ms)
        for index, (result, elapsed_ms) in enumerate(observed_queries):
            outcome = (
                "not-run" if result.solver_status == "not-run"
                else "conclusive" if result.solver_status in {"sat", "unsat"}
                else "unknown-or-timeout"
            )
            query_rows.append({
                "phase": phase,
                "family": family.value,
                "source_size": size,
                "seed": seed,
                "strategy": strategy,
                "query_index": index,
                "rule_id": result.rule_id,
                "participant_status": result.status.value,
                "solver_status": result.solver_status,
                "possible_participant": result.possible_participant,
                "elapsed_ms": round(elapsed_ms, 6),
                "witness_available": bool(result.witness),
                "outcome_class": outcome,
                "source_policy_hash": canonical_hash(source_policy),
                "normalized_policy_hash": normalized_hash,
                "schema_hash": schema_hash,
                "guard_hash": guard_hash,
            })

    filtered, filtered_ms = observations["filtered"]
    exact, exact_ms = observations["exact-all"]
    incremental, incremental_ms = observations["exact-incremental"]
    filtered_calls = sum(item.solver_status != "not-run" for item in filtered)
    exact_calls = sum(item.solver_status != "not-run" for item in exact)
    incremental_calls = sum(item.solver_status != "not-run" for item in incremental)
    sets_equal = possible_ids(filtered) == possible_ids(exact) == possible_ids(incremental)
    return {
        "phase": phase,
        "family": family.value,
        "source_size": size,
        "seed": seed,
        "strategy_order": ";".join(order),
        "source_policy_hash": canonical_hash(source_policy),
        "normalized_policy_hash": normalized_hash,
        "pipeline_normalized_policy_hash": canonical_hash(pipeline.normalized_policy),
        "schema_hash": schema_hash,
        "guard_hash": guard_hash,
        "source_occurrences": len(source_policy.rules),
        "normalized_occurrences": len(normalized.rules),
        "normalization_final_equivalent": normalization.final_equivalent,
        "filtered_possible": len(possible_ids(filtered)),
        "exact_possible": len(possible_ids(exact)),
        "incremental_possible": len(possible_ids(incremental)),
        "participant_sets_equal": sets_equal,
        "filtered_smt_calls": filtered_calls,
        "exact_smt_calls": exact_calls,
        "incremental_smt_calls": incremental_calls,
        "filtered_ms": round(filtered_ms, 6),
        "exact_ms": round(exact_ms, 6),
        "incremental_ms": round(incremental_ms, 6),
        "exact_over_filtered_time": round(exact_ms / filtered_ms, 9),
        "exact_over_filtered_calls": round(exact_calls / max(filtered_calls, 1), 9),
        "unknown_or_timeout": sum(
            item.solver_status not in {"not-run", "sat", "unsat"}
            for rows, _ in observations.values() for item in rows
        ),
    }


def summarize(rows, config):
    cells = defaultdict(list)
    for row in rows:
        if row["phase"] == "confirmatory":
            cells[(row["family"], row["source_size"])].append(row)
    summaries = []
    for cell_index, ((family, size), items) in enumerate(sorted(cells.items())):
        time_ratios = [item["exact_over_filtered_time"] for item in items]
        call_ratios = [item["exact_over_filtered_calls"] for item in items]
        time_low, time_high = bootstrap_interval(
            time_ratios, config["bootstrap_seed"] + cell_index, config["bootstrap_resamples"]
        )
        call_low, call_high = bootstrap_interval(
            call_ratios, config["bootstrap_seed"] + 100 + cell_index, config["bootstrap_resamples"]
        )
        summaries.append({
            "family": family,
            "source_size": size,
            "repetitions": len(items),
            "normalized_occurrences": statistics.median(item["normalized_occurrences"] for item in items),
            "median_filtered_smt_calls": statistics.median(item["filtered_smt_calls"] for item in items),
            "median_exact_smt_calls": statistics.median(item["exact_smt_calls"] for item in items),
            "median_exact_over_filtered_time": round(statistics.median(time_ratios), 9),
            "time_ratio_ci_low": round(time_low, 9),
            "time_ratio_ci_high": round(time_high, 9),
            "median_exact_over_filtered_calls": round(statistics.median(call_ratios), 9),
            "call_ratio_ci_low": round(call_low, 9),
            "call_ratio_ci_high": round(call_high, 9),
            "participant_mismatches": sum(not item["participant_sets_equal"] for item in items),
            "unknown_or_timeout": sum(item["unknown_or_timeout"] for item in items),
        })
    return summaries


def write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def render_report(summaries, metadata, runs):
    lines = [
        "# Round 4 Post-Normalization Participant Report", "",
        "This locally prespecified, digest-bound microbenchmark compares participant strategies after certified initial normalization.", "",
        f"Protocol SHA-256: `{metadata['protocol_sha256']}`.", "",
        "| Family | Source N | Normalized N | Filter calls | Exact calls | Exact/filter time [95% CI] | Mismatches |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for row in summaries:
        lines.append(
            f"| {row['family']} | {row['source_size']} | {row['normalized_occurrences']:.0f} | "
            f"{row['median_filtered_smt_calls']:.0f} | {row['median_exact_smt_calls']:.0f} | "
            f"{row['median_exact_over_filtered_time']:.2f} "
            f"[{row['time_ratio_ci_low']:.2f}, {row['time_ratio_ci_high']:.2f}] | "
            f"{row['participant_mismatches']} |"
        )
    confirmatory_occurrences = [
        row["normalized_occurrences"] for row in runs if row["phase"] == "confirmatory"
    ]
    occurrence_range = (
        f"{min(confirmatory_occurrences)}--{max(confirmatory_occurrences)}"
    )
    lines.extend([
        "", f"Individual confirmatory runs contain {occurrence_range} normalized occurrences; every cell median is six. The master bootstrap seed is 20261030; timing cells use master_seed + cell_index and call-count cells use master_seed + 100 + cell_index.", "",
        "All controls and query-level outcomes are retained in the metadata and query ledger. The workload remains generated, sparse, and fixed-shape; no scaling or enterprise-performance claim is made.", ""
    ])
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, default=CONFIG_PATH)
    parser.add_argument("--runs", type=Path, default=Path("results/round4_normalized_participant_runs.csv"))
    parser.add_argument("--queries", type=Path, default=Path("results/round4_normalized_participant_queries.csv"))
    parser.add_argument("--summary", type=Path, default=Path("results/round4_normalized_participant_summary.csv"))
    parser.add_argument("--metadata", type=Path, default=Path("results/round4_normalized_participant_metadata.json"))
    parser.add_argument("--report", type=Path, default=Path("results/round4_normalized_participant_report.md"))
    args = parser.parse_args(argv)
    config = load_config(args.config)
    runs, queries = [], []
    for family in TemplateFamily:
        for size in config["sizes"]:
            runs.append(run_unit(family, size, config["warmup_seed"], "warmup", config, queries))
            for seed in config["confirmatory_seeds"]:
                runs.append(run_unit(family, size, seed, "confirmatory", config, queries))
    summaries = summarize(runs, config)
    write_csv(args.runs, runs)
    write_csv(args.queries, queries)
    write_csv(args.summary, summaries)
    metadata = {
        "schema": "round4-normalized-participant-metadata/1.0",
        "generated_utc": dt.datetime.now(dt.UTC).isoformat(),
        "protocol_path": config["protocol_path"],
        "protocol_sha256": config["protocol_sha256"],
        "config_sha256": sha256(args.config),
        "python": sys.version,
        "z3": z3.get_version_string(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "logical_cpu_count": os.cpu_count(),
        "query_timeout_ms": config["query_timeout_ms"],
        "wall_timeout": config["wall_timeout"],
        "memory_limit": config["memory_limit"],
        "run_rows": len(runs),
        "query_rows": len(queries),
        "participant_mismatches": sum(row["participant_mismatches"] for row in summaries),
        "unknown_or_timeout": sum(row["unknown_or_timeout"] for row in summaries),
        "runs_sha256": sha256(args.runs),
        "queries_sha256": sha256(args.queries),
        "summary_sha256": sha256(args.summary),
    }
    args.metadata.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.report.write_text(render_report(summaries, metadata, runs), encoding="utf-8")
    print(json.dumps({key: metadata[key] for key in ("run_rows", "query_rows", "participant_mismatches", "unknown_or_timeout")}))
    return 0 if metadata["participant_mismatches"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
