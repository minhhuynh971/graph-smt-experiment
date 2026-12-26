#!/usr/bin/env python3
"""Evaluate typed candidates against exhaustive independent SMT verification."""

from __future__ import annotations

import argparse
import csv
from pathlib import Path

from abac_filter_verify.containment import candidate_ids
from abac_filter_verify.graph import build_graph
from abac_filter_verify.normalize import normalize_file
from abac_filter_verify.schema import AttributeSchema
from abac_filter_verify.smt import compile_graph
from abac_filter_verify.verify import verify_independent, verify_sequential


FIELDS = (
    "dataset", "N", "candidates", "independent_redundant", "true_positive",
    "false_positive", "false_negative", "precision", "independent_recall",
    "sequential_removed", "remaining", "final_equivalent",
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--xml", default="data/typed/typed_accuracy.xml")
    parser.add_argument("--schema", default="data/typed/typed_accuracy.schema.json")
    parser.add_argument("--output", default="results/typed_accuracy.csv")
    args = parser.parse_args()
    schema = AttributeSchema.from_json(args.schema)
    normalized = normalize_file(args.xml, schema)
    graph = build_graph(normalized)
    candidates = set(candidate_ids(graph, schema))
    compiled = compile_graph(graph, schema)
    independent = verify_independent(compiled)
    redundant = {item.member_id for item in independent if item.redundant}
    tp = candidates & redundant
    fp = candidates - redundant
    fn = redundant - candidates
    sequential = verify_sequential(compiled, tuple(sorted(candidates)))
    row = {
        "dataset": Path(args.xml).stem,
        "N": len(normalized.rules),
        "candidates": len(candidates),
        "independent_redundant": len(redundant),
        "true_positive": len(tp),
        "false_positive": len(fp),
        "false_negative": len(fn),
        "precision": round(len(tp) / len(candidates), 4) if candidates else "nan",
        "independent_recall": round(len(tp) / len(redundant), 4) if redundant else "nan",
        "sequential_removed": len(sequential.removed_ids),
        "remaining": len(sequential.retained_ids),
        "final_equivalent": sequential.final_equivalent,
    }
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerow(row)
    print(row)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
