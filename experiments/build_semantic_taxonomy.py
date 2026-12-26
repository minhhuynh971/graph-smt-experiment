#!/usr/bin/env python3
"""Separate semantic test structures from timing repetitions and seeds."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--confirmatory", type=Path, default=Path("results/journal_confirmatory_raw.csv"))
    parser.add_argument("--expanded", type=Path, default=Path("results/round2_validation_raw.csv"))
    parser.add_argument("--output", type=Path, default=Path("results/semantic-coverage-taxonomy.json"))
    args = parser.parse_args(argv)
    confirmatory = [row for row in read_csv(args.confirmatory) if row["phase"] == "confirmatory"]
    expanded = read_csv(args.expanded)

    original_structures = {
        (row["family"], row["policy_size"], row["filtered_possible"], row["guard_local_loss"])
        for row in confirmatory
    }
    expanded_structures = {
        (
            row["family"], row["policy_size"], row["guard_density"], row["abstraction"],
            row["post_filtered_possible"], row["dnf_growth"],
            row["false_blocked_history_pairs"],
        )
        for row in expanded
    }
    taxonomy = {
        "schema": "semantic-coverage-taxonomy/1.0",
        "original_confirmatory": {
            "performance_repetitions": len(confirmatory),
            "unique_semantic_structures": len(original_structures),
            "families": dict(sorted(Counter(row["family"] for row in confirmatory).items())),
            "structure_key": ["family", "policy_size", "participant_count", "guard_local_loss"],
            "interpretation": "Seeds repeat the same family-by-size semantic construction for paired timing and correctness checks."
        },
        "expanded_round2": {
            "validation_cases": len(expanded),
            "executions_per_structural_cell": 1,
            "unique_semantic_structures": len(expanded_structures),
            "families": dict(sorted(Counter(row["family"] for row in expanded).items())),
            "abstractions": dict(sorted(Counter(row["abstraction"] for row in expanded).items())),
            "structure_key": [
                "family", "policy_size", "guard_density", "abstraction",
                "participant_count", "dnf_growth", "false_blocked_history_pairs"
            ],
            "semantic_controls": 12,
            "control_interpretation": "Altered fixtures, targeted invariants, and shared-code consistency; not mutation-adequacy evidence.",
            "interpretation": "Structures vary family-specific bindings, density, abstraction, participants, DNF growth, and false blocking; each structure is executed once and timings are diagnostic."
        }
    }
    args.output.write_text(json.dumps(taxonomy, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "confirmatory_repetitions": len(confirmatory),
        "confirmatory_structures": len(original_structures),
        "expanded_cases": len(expanded),
        "expanded_structures": len(expanded_structures),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
