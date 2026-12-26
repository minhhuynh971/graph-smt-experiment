"""Run deterministic integrated-pipeline validation scenarios.

This is a correctness and instrumentation harness, not the paper's full
confirmatory experiment.  It exercises each supported template family at
several policy sizes and records the decision-bearing invariants needed before
larger corpus runs.
"""

from __future__ import annotations

import argparse
import csv
import json
import platform
import random
import sys
import time
from dataclasses import asdict
from pathlib import Path

import z3

from abac_filter_verify.evaluate import enumerate_requests, policy_permits
from abac_filter_verify.monitor import (
    EventPattern,
    SafetyTemplate,
    TemplateFamily,
    compile_template,
)
from abac_filter_verify.normalize import (
    NormalizedPolicy,
    NormalizedRule,
    Predicate,
    PredicateOp,
)
from abac_filter_verify.participants import ParticipantStatus, analyze_participants
from abac_filter_verify.pipeline import run_repair_pipeline
from abac_filter_verify.schema import AttributeKind, AttributeSchema, AttributeSpec, Side


def validation_schema() -> AttributeSchema:
    return AttributeSchema(
        (
            AttributeSpec("role", Side.USER, AttributeKind.CATEGORICAL, ("admin", "analyst")),
            AttributeSpec("resource", Side.OBJECT, AttributeKind.CATEGORICAL, ("protected", "public")),
            AttributeSpec("history", Side.ENVIRONMENT, AttributeKind.BOOLEAN, (False, True)),
            AttributeSpec(
                "action",
                Side.ACTION,
                AttributeKind.CATEGORICAL,
                ("delete", "insert", "source-hop", "target-hop", "observe", "modify", "read"),
            ),
        ),
        "action",
    )


def eq(schema: AttributeSchema, attribute_id: str, value) -> Predicate:
    spec = schema.get(attribute_id)
    return Predicate(attribute_id, spec.side, spec.kind, PredicateOp.EQ, value)


def make_rule(
    identifier: str,
    permission: str,
    predicates: tuple[Predicate, ...],
) -> NormalizedRule:
    return NormalizedRule(
        identifier,
        ("journal-validation",),
        identifier,
        f"{identifier}:branch",
        tuple(item for item in predicates if item.side is Side.USER),
        tuple(item for item in predicates if item.side is Side.OBJECT),
        tuple(item for item in predicates if item.side is Side.ENVIRONMENT),
        permission,
    )


def scenario(family: TemplateFamily, size: int, *, seed: int = 0):
    schema = validation_schema()
    pairs = {
        TemplateFamily.INSERT_DELETE: ("delete", "insert"),
        TemplateFamily.FORBIDDEN_TRANSITIVE: ("source-hop", "target-hop"),
        TemplateFamily.PROTECTED_STATE_MODIFICATION: ("observe", "modify"),
    }
    prerequisite_action, terminal_action = pairs[family]
    protected = eq(schema, "resource", "protected")
    admin = eq(schema, "role", "admin")
    rules = [
        make_rule(f"{family.value}:prerequisite", prerequisite_action, (admin, protected)),
        make_rule(f"{family.value}:terminal", terminal_action, (admin, protected)),
    ]
    rng = random.Random(seed)
    for index in range(max(0, size - len(rules))):
        role = rng.choice(("admin", "analyst"))
        resource = rng.choice(("protected", "public"))
        rules.append(make_rule(
            f"{family.value}:filler:{index}",
            "read",
            (eq(schema, "role", role), eq(schema, "resource", resource)),
        ))
    policy = NormalizedPolicy(f"validation:{family.value}:n{size}:seed{seed}", tuple(rules))
    template = SafetyTemplate(
        f"template:{family.value}",
        family,
        EventPattern(prerequisite_action, (protected,)),
        EventPattern(terminal_action, (protected,)),
        "history",
        ("resource",),
        ("action", "resource"),
        True,
    )
    return schema, policy, compile_template(template, schema)


def _permit_set(policy: NormalizedPolicy, schema: AttributeSchema) -> set[tuple]:
    return {
        tuple(sorted(request.items()))
        for request in enumerate_requests(schema)
        if policy_permits(policy, request, schema)
    }


def run_case(family: TemplateFamily, size: int) -> dict:
    schema, policy, monitor = scenario(family, size)
    filtered_started = time.perf_counter()
    filtered = analyze_participants(policy, monitor.guard, schema, use_graph_filter=True)
    filtered_ms = (time.perf_counter() - filtered_started) * 1000
    exact_started = time.perf_counter()
    exact = analyze_participants(policy, monitor.guard, schema, use_graph_filter=False)
    exact_ms = (time.perf_counter() - exact_started) * 1000
    filtered_possible = {item.rule_id for item in filtered if item.possible_participant}
    exact_possible = {item.rule_id for item in exact if item.possible_participant}

    before = _permit_set(policy, schema)
    pipeline_started = time.perf_counter()
    result = run_repair_pipeline(policy, schema, monitor)
    pipeline_ms = (time.perf_counter() - pipeline_started) * 1000
    after = _permit_set(result.final_policy, schema)
    loss = before - after
    monotonic = after <= before
    request_lookup = [dict(items) for items in loss]
    intended_loss = sum(monitor.guard.matches(request, schema) for request in request_lookup)

    return {
        "family": family.value,
        "policy_size": size,
        "graph_rejected": sum(item.status is ParticipantStatus.GRAPH_REJECTED for item in filtered),
        "filtered_possible": len(filtered_possible),
        "exact_possible": len(exact_possible),
        "participant_sets_equal": filtered_possible == exact_possible,
        "filtered_analysis_ms": round(filtered_ms, 6),
        "exact_analysis_ms": round(exact_ms, 6),
        "pipeline_ms": round(pipeline_ms, 6),
        "rewrite_count": len(result.rewrites),
        "pre_permitted": len(before),
        "post_permitted": len(after),
        "authorization_loss": len(loss),
        "repair_monotonic": monotonic,
        "intended_guard_loss": intended_loss,
        "loss_outside_guard": len(loss) - intended_loss,
        "initial_normalization_removed": len(result.initial_normalization.removed_ids),
        "final_normalization_removed": len(result.final_normalization.removed_ids),
        "normalization_equivalent": (
            result.initial_normalization.final_equivalent
            and result.final_normalization.final_equivalent
        ),
        "certificate_status": result.certificate.status.value,
        "policy_hash": result.certificate.policy_hash,
        "schema_hash": result.certificate.schema_hash,
        "template_id": result.certificate.template_id,
        "participant_ids": ";".join(result.certificate.participant_ids),
        "residual_witness_count": len(result.certificate.residual_witness),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sizes", default="10,25,50,100,200")
    parser.add_argument("--output", type=Path, default=Path("results/journal_validation_raw.csv"))
    parser.add_argument("--metadata", type=Path, default=Path("results/journal_validation_metadata.json"))
    args = parser.parse_args(argv)
    sizes = tuple(int(value) for value in args.sizes.split(",") if value)
    rows = [
        run_case(family, size)
        for family in TemplateFamily
        for size in sizes
    ]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    metadata = {
        "harness": "journal integrated validation",
        "scope": "correctness and instrumentation; not confirmatory paper results",
        "python": sys.version,
        "platform": platform.platform(),
        "z3": z3.get_version_string(),
        "sizes": sizes,
        "families": [family.value for family in TemplateFamily],
        "rows": len(rows),
        "invariants": {
            "participant_sets_equal": all(row["participant_sets_equal"] for row in rows),
            "no_loss_outside_guard": all(row["loss_outside_guard"] == 0 for row in rows),
            "repair_monotonic": all(row["repair_monotonic"] for row in rows),
            "normalization_equivalent": all(row["normalization_equivalent"] for row in rows),
            "all_certified_safe": all(row["certificate_status"] == "CERTIFIED_SAFE" for row in rows),
        },
    }
    args.metadata.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "metadata": str(args.metadata), **metadata["invariants"]}))
    return 0 if all(metadata["invariants"].values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
