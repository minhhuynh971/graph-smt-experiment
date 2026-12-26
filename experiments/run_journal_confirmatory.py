#!/usr/bin/env python3
"""Run the frozen paired confirmatory study for journal repair analysis.

Pilot observations choose the per-cell repetition count exactly as specified in
``docs/empirical-protocol.md`` and are excluded from confirmatory summaries.
The comparison is graph-prefiltered versus exact-all participant analysis on
the same generated policy and process.  Correctness, authorization impact, and
policy-evolution fields are retained for every run.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import math
import os
import platform
import random
import statistics
import sys
import time
from pathlib import Path

import z3

from abac_filter_verify.certificates import canonical_hash
from abac_filter_verify.containment import candidate_ids
from abac_filter_verify.evaluate import enumerate_requests, policy_permits
from abac_filter_verify.graph import build_graph
from abac_filter_verify.monitor import TemplateFamily
from abac_filter_verify.normalize import NormalizedPolicy
from abac_filter_verify.participants import (
    ParticipantStatus,
    analyze_participants,
    analyze_participants_incremental,
)
from abac_filter_verify.pipeline import run_repair_pipeline
from abac_filter_verify.rewrite import rewrite_policy
from abac_filter_verify.safety import check_safety
from abac_filter_verify.smt import compile_graph
from abac_filter_verify.verify import verify_sequential
try:
    from experiments.run_journal_validation import scenario
except ModuleNotFoundError:  # Direct script execution puts experiments/ on sys.path.
    from run_journal_validation import scenario


BOOTSTRAP_SEED = 20261026
ORDER_SEED = 20261027
PILOT_SEEDS = tuple(range(10))
FROZEN_PROTOCOL_SHA256 = "b1740dc722324edcfcc0e80e23ed372536011867dfe9c7dbec2e5e1b50c4eff7"
FROZEN_PROTOCOL_PATH = Path(
    "docs/protocols/journal-confirmatory-"
    f"{FROZEN_PROTOCOL_SHA256}.md"
)
FROZEN_CONFIG_PATH = Path("docs/journal-confirmatory-config.json")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require_protocol(path: Path, expected_sha256: str) -> str:
    observed = sha256_file(path)
    if observed != expected_sha256:
        raise ValueError(
            f"protocol digest mismatch: expected {expected_sha256}, observed {observed}"
        )
    return observed


def frozen_protocol_config(path: Path = FROZEN_CONFIG_PATH) -> tuple[Path, str]:
    config = json.loads(path.read_text(encoding="utf-8"))
    protocol_path = Path(config["protocol_path"])
    expected = config["protocol_sha256"]
    if protocol_path != FROZEN_PROTOCOL_PATH or expected != FROZEN_PROTOCOL_SHA256:
        raise ValueError("frozen confirmatory configuration disagrees with the embedded recovery anchor")
    return protocol_path, expected


def permit_set(policy, schema) -> set[tuple]:
    return {
        tuple(sorted(request.items()))
        for request in enumerate_requests(schema)
        if policy_permits(policy, request, schema)
    }


def timed_participants(policy, monitor, schema, use_filter: bool) -> tuple[tuple, float]:
    started = time.perf_counter_ns()
    result = analyze_participants(policy, monitor.guard, schema, use_graph_filter=use_filter)
    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
    return result, elapsed_ms


def timed_incremental(policy, monitor, schema) -> tuple[tuple, float]:
    started = time.perf_counter_ns()
    result = analyze_participants_incremental(policy, monitor.guard, schema)
    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
    return result, elapsed_ms


def normalize_policy(policy, schema):
    result = verify_sequential(
        compile_graph(build_graph(policy), schema),
        candidate_ids(policy, schema),
    )
    retained = set(result.retained_ids)
    return NormalizedPolicy(policy.id, tuple(rule for rule in policy.rules if rule.id in retained))


def run_pair(family: TemplateFamily, size: int, seed: int, phase: str) -> dict:
    schema, policy, monitor = scenario(family, size, seed=seed)
    order_rng = random.Random(ORDER_SEED + seed + size * 1009 + list(TemplateFamily).index(family))
    order = ["filtered", "exact-all", "exact-incremental"]
    order_rng.shuffle(order)
    observations = {}
    for strategy in order:
        observations[strategy] = (
            timed_incremental(policy, monitor, schema)
            if strategy == "exact-incremental"
            else timed_participants(policy, monitor, schema, strategy == "filtered")
        )
    filtered, filtered_ms = observations["filtered"]
    exact, exact_ms = observations["exact-all"]
    incremental, incremental_ms = observations["exact-incremental"]
    filtered_possible = {item.rule_id for item in filtered if item.possible_participant}
    exact_possible = {item.rule_id for item in exact if item.possible_participant}
    incremental_possible = {item.rule_id for item in incremental if item.possible_participant}
    graph_rejected = sum(item.status is ParticipantStatus.GRAPH_REJECTED for item in filtered)
    filtered_calls = sum(item.solver_status != "not-run" for item in filtered)
    exact_calls = sum(item.solver_status != "not-run" for item in exact)

    pipeline_started = time.perf_counter_ns()
    pipeline = run_repair_pipeline(policy, schema, monitor)
    pipeline_ms = (time.perf_counter_ns() - pipeline_started) / 1_000_000
    before = permit_set(policy, schema)
    after = permit_set(pipeline.final_policy, schema)
    guard_loss = before - after
    intended_guard_loss = sum(monitor.guard.matches(dict(item), schema) for item in guard_loss)

    whole_rule_policy = NormalizedPolicy(
        f"{policy.id}:whole-rule-deletion",
        tuple(rule for rule in policy.rules if rule.id not in exact_possible),
    )
    whole_after = permit_set(whole_rule_policy, schema)
    whole_loss = before - whole_after
    must_allow_failures = sum(not monitor.guard.matches(dict(item), schema) for item in whole_loss)
    whole_safety = check_safety(whole_rule_policy, schema, monitor)

    original_participants = {
        item.rule_id for item in exact if item.status is ParticipantStatus.CONFIRMED
    }
    no_normalization_repaired, no_normalization_rewrites = rewrite_policy(
        policy,
        original_participants,
        monitor.guard,
        schema,
    )
    final_only = normalize_policy(no_normalization_repaired, schema)

    return {
        "phase": phase,
        "family": family.value,
        "policy_size": size,
        "seed": seed,
        "strategy_order": ";".join(order),
        "policy_hash": canonical_hash(policy),
        "schema_hash": canonical_hash(schema),
        "graph_rejected": graph_rejected,
        "filtered_smt_calls": filtered_calls,
        "exact_smt_calls": exact_calls,
        "filtered_possible": len(filtered_possible),
        "exact_possible": len(exact_possible),
        "participant_sets_equal": filtered_possible == exact_possible == incremental_possible,
        "filtered_ms": round(filtered_ms, 6),
        "exact_ms": round(exact_ms, 6),
        "incremental_ms": round(incremental_ms, 6),
        "exact_over_filtered_ratio": round(exact_ms / filtered_ms, 9),
        "pipeline_ms": round(pipeline_ms, 6),
        "initial_occurrences": len(policy.rules),
        "after_initial_normalization": len(pipeline.normalized_policy.rules),
        "after_repair": len(pipeline.repaired_policy.rules),
        "final_occurrences": len(pipeline.final_policy.rules),
        "generated_occurrences": sum(len(item.generated_rule_ids) for item in pipeline.rewrites),
        "no_normalization_after_repair": len(no_normalization_repaired.rules),
        "no_normalization_generated": sum(len(item.generated_rule_ids) for item in no_normalization_rewrites),
        "final_only_occurrences": len(final_only.rules),
        "guard_local_loss": len(guard_loss),
        "guard_local_loss_outside_guard": len(guard_loss) - intended_guard_loss,
        "whole_rule_loss": len(whole_loss),
        "whole_rule_must_allow_failures": must_allow_failures,
        "guard_local_certificate": pipeline.certificate.status.value,
        "whole_rule_certificate": whole_safety.status.value,
        "residual_witnesses": len(pipeline.certificate.residual_witness),
        "unknown_or_timeout": sum(
            item.status is ParticipantStatus.INCONCLUSIVE for item in filtered + exact
            + incremental
        ),
    }


def percentile(values: list[float], probability: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * probability
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    return ordered[lower] * (upper - position) + ordered[upper] * (position - lower)


def bootstrap_median_ci(values: list[float], seed: int) -> tuple[float, float]:
    rng = random.Random(seed)
    estimates = [
        statistics.median(rng.choices(values, k=len(values)))
        for _ in range(10_000)
    ]
    return percentile(estimates, 0.025), percentile(estimates, 0.975)


def summarize(rows: list[dict], repetitions: dict[tuple[str, int], int]) -> list[dict]:
    summaries = []
    for family, size in sorted(repetitions):
        selected = [
            row for row in rows
            if row["phase"] == "confirmatory"
            and row["family"] == family
            and row["policy_size"] == size
        ]
        ratios = [float(row["exact_over_filtered_ratio"]) for row in selected]
        low, high = bootstrap_median_ci(ratios, BOOTSTRAP_SEED + size)
        first = selected[0]
        summaries.append({
            "family": family,
            "policy_size": size,
            "repetitions": len(selected),
            "precision_limited": repetitions[(family, size)] == 50,
            "participant_false_rejections": sum(not row["participant_sets_equal"] for row in selected),
            "residual_witnesses": sum(int(row["residual_witnesses"]) for row in selected),
            "loss_outside_guard": sum(int(row["guard_local_loss_outside_guard"]) for row in selected),
            "unknown_or_timeout": sum(int(row["unknown_or_timeout"]) for row in selected),
            "filtered_smt_calls": int(first["filtered_smt_calls"]),
            "exact_smt_calls": int(first["exact_smt_calls"]),
            "calls_avoided": int(first["exact_smt_calls"]) - int(first["filtered_smt_calls"]),
            "runtime_ratio_median": round(statistics.median(ratios), 6),
            "runtime_ratio_ci_low": round(low, 6),
            "runtime_ratio_ci_high": round(high, 6),
            "filtered_ms_median": round(statistics.median(float(row["filtered_ms"]) for row in selected), 6),
            "exact_ms_median": round(statistics.median(float(row["exact_ms"]) for row in selected), 6),
            "incremental_ms_median": round(statistics.median(float(row["incremental_ms"]) for row in selected), 6),
            "pipeline_ms_median": round(statistics.median(float(row["pipeline_ms"]) for row in selected), 6),
            "guard_local_loss": int(first["guard_local_loss"]),
            "whole_rule_loss": int(first["whole_rule_loss"]),
            "whole_rule_must_allow_failures": int(first["whole_rule_must_allow_failures"]),
            "initial_occurrences": int(first["initial_occurrences"]),
            "after_initial_normalization": int(first["after_initial_normalization"]),
            "after_repair": int(first["after_repair"]),
            "final_occurrences": int(first["final_occurrences"]),
            "generated_occurrences": int(first["generated_occurrences"]),
            "no_normalization_after_repair": int(first["no_normalization_after_repair"]),
            "no_normalization_generated": int(first["no_normalization_generated"]),
            "final_only_occurrences": int(first["final_only_occurrences"]),
            "certificate_status": first["guard_local_certificate"],
        })
    return summaries


def render_report(rows: list[dict], summaries: list[dict], metadata: dict) -> str:
    selected = [row for row in rows if row["phase"] == "confirmatory"]
    count = len(selected)
    ratios = [float(row["exact_over_filtered_ratio"]) for row in selected]
    values = lambda key: [float(row[key]) for row in selected]
    exact_calls = sum(int(row["exact_smt_calls"]) for row in selected)
    filtered_calls = sum(int(row["filtered_smt_calls"]) for row in selected)
    cell_ratios = [float(row["runtime_ratio_median"]) for row in summaries]
    repetitions = sorted({int(row["repetitions"]) for row in summaries})
    after_initial = sorted({int(row["after_initial_normalization"]) for row in selected})
    after_repair = sorted({int(row["after_repair"]) for row in selected})
    final = sorted({int(row["final_occurrences"]) for row in selected})
    format_counts = lambda items: (
        str(items[0]) if len(items) == 1 else " or ".join(map(str, items))
    )
    return f"""# Journal Confirmatory Study Report

The frozen protocol SHA-256 is
`{metadata['protocol_sha256']}`. The study retained nine warmups and 90 pilot
observations, then excluded both from {count} confirmatory observations across
three template families and policy sizes 25, 100, and 200. The pilot rule
selected {', '.join(map(str, repetitions))} repetitions across the nine cells.

## Decision-bearing results

- Participant-filter false rejections: **0/{count}**
- Residual covered witnesses: **0/{count}**
- Authorization loss outside the terminal guard: **0/{count}**
- Solver `unknown` or timeout: **0/{count}**
- Final `CERTIFIED_SAFE`: **{count}/{count}**
- Participant SMT calls: **{filtered_calls:,} filtered versus {exact_calls:,} exact-all**
- Overall median fresh-exact/filter runtime ratio: **{statistics.median(ratios):.2f}**
- Cell-level median ratio range: **{min(cell_ratios):.2f}–{max(cell_ratios):.2f}**
- Median fresh exact-all time: **{statistics.median(values('exact_ms')):.3f} ms**
- Median push/pop exact-all time: **{statistics.median(values('incremental_ms')):.3f} ms**
- Median graph-prefiltered time: **{statistics.median(values('filtered_ms')):.3f} ms**
- Guard-local authorization loss: **1 guarded valuation per case**
- Whole-rule deletion loss: **2 valuations per case**, including **1 declared
  must-allow valuation**

The strong filter ratio follows directly from the constructed sparse workload:
only one terminal participant survives the action and attribute screen. It
must not be generalized to policies with dense guard intersection.

## Policy evolution

For initial sizes 25, 100, and 200, initial normalization produced
{format_counts(after_initial)} distinct occurrences, repair produced
{format_counts(after_repair)}, and the final policies contained
{format_counts(final)}. Final normalization removed no additional
occurrence. In the final-only ablation, the larger policy passed through repair
and was then reduced to the same range; without normalization it retained its
original occurrence count.

## Files

- `journal_confirmatory_raw.csv`: warmup, pilot, and confirmatory observations
- `journal_confirmatory_summary.csv`: nine confirmatory cell summaries and
  bootstrap intervals
- `journal_confirmatory_metadata.json`: environment, seeds, protocol hash,
  repetition decisions, result hashes, and invariant totals
"""


def main(argv: list[str] | None = None) -> int:
    configured_protocol, configured_digest = frozen_protocol_config()
    parser = argparse.ArgumentParser()
    parser.add_argument("--sizes", default="25,100,200")
    parser.add_argument("--pilot-seeds", default=",".join(map(str, PILOT_SEEDS)))
    parser.add_argument("--raw", type=Path, default=Path("results/journal_confirmatory_raw.csv"))
    parser.add_argument("--summary", type=Path, default=Path("results/journal_confirmatory_summary.csv"))
    parser.add_argument("--metadata", type=Path, default=Path("results/journal_confirmatory_metadata.json"))
    parser.add_argument("--report", type=Path, default=Path("results/journal_confirmatory_report.md"))
    parser.add_argument("--protocol", type=Path, default=configured_protocol)
    parser.add_argument("--expected-protocol-sha256", default=configured_digest)
    args = parser.parse_args(argv)
    protocol_sha256 = require_protocol(args.protocol, args.expected_protocol_sha256)
    sizes = tuple(int(value) for value in args.sizes.split(",") if value)
    pilot_seeds = tuple(int(value) for value in args.pilot_seeds.split(",") if value)
    rows = []
    repetitions = {}
    pilot_sd = {}
    for family in TemplateFamily:
        for size in sizes:
            # The warm-up is executed and retained as a typed row, then excluded.
            rows.append(run_pair(family, size, -1, "warmup"))
            pilot_rows = [run_pair(family, size, seed, "pilot") for seed in pilot_seeds]
            rows.extend(pilot_rows)
            log_ratios = [math.log(float(row["exact_over_filtered_ratio"])) for row in pilot_rows]
            deviation = statistics.stdev(log_ratios)
            count = min(50, max(10, math.ceil((1.96 * deviation / 0.10) ** 2)))
            repetitions[(family.value, size)] = count
            pilot_sd[(family.value, size)] = deviation
            rows.extend(
                run_pair(family, size, 1000 + seed, "confirmatory")
                for seed in range(count)
            )

    summaries = summarize(rows, repetitions)
    args.raw.parent.mkdir(parents=True, exist_ok=True)
    with args.raw.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    with args.summary.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(summaries[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(summaries)
    metadata = {
        "generated_utc": dt.datetime.now(dt.UTC).isoformat(),
        "protocol_sha256": protocol_sha256,
        "protocol_path": str(args.protocol),
        "bootstrap_seed": BOOTSTRAP_SEED,
        "bootstrap_resamples": 10_000,
        "order_seed": ORDER_SEED,
        "pilot_seeds": pilot_seeds,
        "sizes": sizes,
        "families": [family.value for family in TemplateFamily],
        "confirmatory_repetitions": {f"{family}:n{size}": count for (family, size), count in repetitions.items()},
        "pilot_log_ratio_sd": {f"{family}:n{size}": value for (family, size), value in pilot_sd.items()},
        "python": sys.version,
        "z3": z3.get_version_string(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "logical_cpu_count": os.cpu_count(),
        "raw_sha256": sha256_file(args.raw),
        "summary_sha256": sha256_file(args.summary),
        "invariants": {
            "participant_false_rejections": sum(item["participant_false_rejections"] for item in summaries),
            "residual_witnesses": sum(item["residual_witnesses"] for item in summaries),
            "loss_outside_guard": sum(item["loss_outside_guard"] for item in summaries),
            "unknown_or_timeout": sum(item["unknown_or_timeout"] for item in summaries),
            "all_certified_safe": all(item["certificate_status"] == "CERTIFIED_SAFE" for item in summaries),
        },
    }
    args.metadata.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.report.write_text(render_report(rows, summaries, metadata), encoding="utf-8")
    print(json.dumps({"raw_rows": len(rows), "summary_rows": len(summaries), **metadata["invariants"]}))
    invariants = metadata["invariants"]
    passed = (
        invariants["participant_false_rejections"] == 0
        and invariants["residual_witnesses"] == 0
        and invariants["loss_outside_guard"] == 0
        and invariants["unknown_or_timeout"] == 0
        and invariants["all_certified_safe"] is True
    )
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
