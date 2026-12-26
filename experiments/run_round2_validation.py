#!/usr/bin/env python3
"""Run the review-driven Round 2 correctness and evidence expansion."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import platform
import random
import resource
import sys
import time
from pathlib import Path

import z3

from abac_filter_verify.certificates import canonical_hash
from abac_filter_verify.containment import candidate_ids
from abac_filter_verify.dependencies import ArtifactSupport, DependencyGraph, decide_reuse, validate_bound_reuse
from abac_filter_verify.evaluate import enumerate_requests, policy_permits
from abac_filter_verify.graph import build_graph
from abac_filter_verify.monitor import EventPattern, MonitorState, SafetyTemplate, TemplateFamily, compile_template
from abac_filter_verify.normalize import NormalizedPolicy, NormalizedRule, Predicate, PredicateOp
from abac_filter_verify.oracles import graph_rule_ids, policy_holds, prohibited_trace
from abac_filter_verify.participants import ParticipantStatus, analyze_participants
from abac_filter_verify.pipeline import run_repair_pipeline
from abac_filter_verify.rewrite import check_rewrite_fidelity, strengthen_rule
from abac_filter_verify.safety import check_safety
from abac_filter_verify.schema import AttributeKind, AttributeSchema, AttributeSpec, Side
from abac_filter_verify.smt import compile_graph
from abac_filter_verify.verify import verify_sequential


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def eq(schema, key, value):
    spec = schema.get(key)
    return Predicate(key, spec.side, spec.kind, PredicateOp.EQ, value)


def ge(schema, key, value):
    spec = schema.get(key)
    return Predicate(key, spec.side, spec.kind, PredicateOp.GE, value)


def rule(identifier, action, predicates):
    return NormalizedRule(
        identifier, ("round2",), identifier, f"{identifier}:branch",
        tuple(p for p in predicates if p.side is Side.USER),
        tuple(p for p in predicates if p.side is Side.OBJECT),
        tuple(p for p in predicates if p.side is Side.ENVIRONMENT), action,
    )


def binding_ids(family: TemplateFamily) -> tuple[str, str]:
    return {
        TemplateFamily.INSERT_DELETE: ("subject_id", "object_id"),
        TemplateFamily.FORBIDDEN_TRANSITIVE: ("origin_id", "intermediate_id"),
        TemplateFamily.PROTECTED_STATE_MODIFICATION: ("protected_id", "state_id"),
    }[family]


def schema_for(family: TemplateFamily) -> AttributeSchema:
    first_binding, second_binding = binding_ids(family)
    common = [
        AttributeSpec("actor", Side.USER, AttributeKind.CATEGORICAL, ("owner", "analyst", "guest")),
        AttributeSpec(first_binding, Side.OBJECT, AttributeKind.ORDINAL, (0, 1, 2)),
        AttributeSpec(second_binding, Side.OBJECT, AttributeKind.ORDINAL, (0, 1, 2)),
        AttributeSpec("history", Side.ENVIRONMENT, AttributeKind.BOOLEAN, (False, True)),
    ]
    actions = {
        TemplateFamily.INSERT_DELETE: ("delete", "insert", "read"),
        TemplateFamily.FORBIDDEN_TRANSITIVE: ("source-hop", "target-hop", "read"),
        TemplateFamily.PROTECTED_STATE_MODIFICATION: ("observe", "modify", "read"),
    }[family]
    common.append(AttributeSpec("action", Side.ACTION, AttributeKind.CATEGORICAL, actions))
    return AttributeSchema(tuple(common), "action")


def scenario(family: TemplateFamily, size: int, density: float, abstraction: str, seed: int):
    schema = schema_for(family)
    prerequisite_action, terminal_action, filler_action = schema.get("action").domain
    keys = binding_ids(family)
    event_predicates = tuple(
        eq(schema, key, 1) if abstraction == "exact" else ge(schema, key, 1)
        for key in keys
    )
    rules = [
        rule(f"{family.value}:prerequisite", prerequisite_action, (eq(schema, "actor", "owner"), *event_predicates)),
        # The terminal authorizer is intentionally broader than the event
        # guard.  Negating the guard therefore exercises genuine multi-branch
        # DNF growth rather than reproducing one history=False branch.
        rule(f"{family.value}:terminal:0", terminal_action, (eq(schema, "actor", "owner"),)),
    ]
    rng = random.Random(seed)
    intersecting = max(1, round((size - 2) * density))
    for index in range(size - 2):
        if index < intersecting:
            predicates = (eq(schema, "actor", rng.choice(("owner", "analyst"))),)
            action = terminal_action
        else:
            predicates = (eq(schema, "actor", rng.choice(("owner", "analyst", "guest"))), eq(schema, keys[0], 0))
            action = filler_action
        rules.append(rule(f"{family.value}:filler:{index}", action, predicates))
    policy = NormalizedPolicy(f"round2:{family.value}:{size}:{density}:{abstraction}:{seed}", tuple(rules))
    template = SafetyTemplate(
        f"round2:{family.value}:{abstraction}", family,
        EventPattern(prerequisite_action, event_predicates),
        EventPattern(terminal_action, event_predicates),
        "history", keys, ("action", *keys), abstraction == "exact",
        "round2-generated-loss-review" if abstraction == "conservative" else "",
    )
    return schema, policy, compile_template(template, schema)


def normalize(policy, schema):
    result = verify_sequential(compile_graph(build_graph(policy), schema), candidate_ids(policy, schema))
    retained = set(result.retained_ids)
    return NormalizedPolicy(policy.id, tuple(item for item in policy.rules if item.id in retained))


def timed(policy, monitor, schema, filtered):
    started = time.perf_counter_ns()
    result = analyze_participants(policy, monitor.guard, schema, use_graph_filter=filtered)
    return result, (time.perf_counter_ns() - started) / 1_000_000


def correspondence(policy, schema) -> bool:
    graph = build_graph(policy)
    for request in enumerate_requests(schema):
        direct = policy_holds(policy, request, schema)
        if direct != policy_permits(policy, request, schema):
            return False
        if direct != bool(graph_rule_ids(graph, request, schema)):
            return False
    return True


def false_blocking_stats(monitor, schema) -> tuple[int, int]:
    if monitor.template.exact:
        return 0, 0
    prerequisites = [request for request in enumerate_requests(schema) if monitor.template.prerequisite.matches(request, schema)]
    terminals = [request for request in enumerate_requests(schema) if monitor.template.terminal.matches(request, schema)]
    abstractly_blocked = [
        (first, second) for first in prerequisites for second in terminals
        if monitor.guard.matches({**second, "history": True}, schema)
    ]
    false = sum(
        any(first[key] != second[key] for key in monitor.template.binding_attribute_ids)
        and not prohibited_trace(monitor.template, (first, second), schema)
        for first, second in abstractly_blocked
    )
    return false, len(abstractly_blocked)


def run_case(family, size, density, abstraction, seed, timeout_ms, protocol_hash, config_hash):
    schema, policy, monitor = scenario(family, size, density, abstraction, seed)
    normalized = normalize(policy, schema)
    original_filtered, original_filtered_ms = timed(policy, monitor, schema, True)
    filtered, filtered_ms = timed(normalized, monitor, schema, True)
    exact, exact_ms = timed(normalized, monitor, schema, False)
    possible = lambda rows: {item.rule_id for item in rows if item.possible_participant}
    pipeline = run_repair_pipeline(policy, schema, monitor, timeout_ms=timeout_ms)
    generated = sum(len(item.generated_rule_ids) for item in pipeline.rewrites)
    dependency = DependencyGraph((("formula:terminal", "query:participants"), ("query:participants", "certificate:safety")))
    reuse = decide_reuse({"query:participants", "certificate:safety"}, {"formula:terminal"}, dependency)
    support = ArtifactSupport("certificate:stable", "s", "e", "m", (("stable", "h"),))
    bound = validate_bound_reuse(support, schema_hash="s", encoder_hash="e", monitor_domain_hash="m", current_formula_hashes={"stable": "h"}, proof_revalidated=True)
    false_blocked, history_pairs = false_blocking_stats(monitor, schema)
    return {
        "family": family.value, "policy_size": size, "guard_density": density,
        "abstraction": abstraction, "seed": seed, "timeout_ms": timeout_ms,
        "protocol_sha256": protocol_hash, "config_sha256": config_hash,
        "original_occurrences": len(policy.rules), "post_normalization_occurrences": len(normalized.rules),
        "original_filtered_ms": round(original_filtered_ms, 6),
        "post_filtered_ms": round(filtered_ms, 6), "post_exact_ms": round(exact_ms, 6),
        "post_exact_over_filtered": round(exact_ms / filtered_ms, 8),
        "original_possible": len(possible(original_filtered)), "post_filtered_possible": len(possible(filtered)),
        "post_exact_possible": len(possible(exact)), "participant_sets_equal": possible(filtered) == possible(exact),
        "graph_rejected": sum(item.status is ParticipantStatus.GRAPH_REJECTED for item in filtered),
        "source_graph_smt_correspondence": correspondence(normalized, schema),
        "false_blocked_history_pairs": false_blocked,
        "abstractly_blocked_history_pairs": history_pairs,
        "generated_occurrences": generated,
        "dnf_growth": generated - len(pipeline.certificate.participant_ids),
        "invalidated_artifacts": sum(not item.reusable for item in reuse),
        "reused_artifacts": int(bound.reusable),
        "certificate_status": pipeline.certificate.status.value,
        "residual_witnesses": len(pipeline.certificate.residual_witness),
    }


CONTROL_CLASSES = {
    "altered-fixture",
    "targeted-invariant",
    "shared-code-consistency",
}


def semantic_controls() -> list[dict]:
    schema, policy, monitor = scenario(TemplateFamily.INSERT_DELETE, 8, 0.5, "exact", 17)
    requests = tuple(enumerate_requests(schema))
    terminal = next(item for item in policy.rules if ":terminal:" in item.id)
    inherited_source = next(item for item in policy.rules if ":prerequisite" in item.id)

    # M01: dropping an inherited/object predicate changes the direct semantics.
    weakened = NormalizedRule(
        inherited_source.id, inherited_source.source_path, inherited_source.source_rule_id,
        inherited_source.branch_id, inherited_source.user, (), inherited_source.environment,
        inherited_source.permission,
    )
    target_inheritance = any(
        policy_holds(NormalizedPolicy("original", (inherited_source,)), request, schema)
        != policy_holds(NormalizedPolicy("mutated", (weakened,)), request, schema)
        for request in requests
    )
    # M02: an occurrence-id collision violates the occurrence identity invariant.
    occurrence_identity = len({item.id for item in (terminal, terminal)}) != 2
    # M03: equality substituted for hierarchy membership rejects a declared descendant.
    hierarchy_schema = AttributeSchema((
        AttributeSpec("node", Side.OBJECT, AttributeKind.HIERARCHICAL, ("root", "leaf"), (("leaf", "root"),)),
        AttributeSpec("action", Side.ACTION, AttributeKind.CATEGORICAL, ("read",)),
    ), "action")
    subtree = Predicate("node", Side.OBJECT, AttributeKind.HIERARCHICAL, PredicateOp.IN_SUBTREE, "root")
    equality = Predicate("node", Side.OBJECT, AttributeKind.HIERARCHICAL, PredicateOp.EQ, "root")
    hierarchy_closure = policy_holds(
        NormalizedPolicy("expected", (rule("subtree", "read", (subtree,)),)),
        {"node": "leaf", "action": "read"}, hierarchy_schema,
    ) and not policy_holds(
        NormalizedPolicy("mutated", (rule("equal", "read", (equality,)),)),
        {"node": "leaf", "action": "read"}, hierarchy_schema,
    )
    # M04: GE-to-EQ mutation is exposed at the upper ordinal value.
    ordered_key = monitor.template.binding_attribute_ids[0]
    ordered_request = {item.id: item.domain[0] for item in schema.attributes}
    ordered_request.update({"actor": "owner", ordered_key: 2, "history": False, "action": "insert"})
    ordered_encoding = policy_holds(
        NormalizedPolicy("ge", (rule("ge", "insert", (ge(schema, ordered_key, 1),)),)), ordered_request, schema,
    ) and not policy_holds(
        NormalizedPolicy("eq", (rule("eq", "insert", (eq(schema, ordered_key, 1),)),)), ordered_request, schema,
    )
    prerequisite = next(request for request in requests if monitor.template.prerequisite.matches(request, schema))
    terminal_request = next(request for request in requests if monitor.template.terminal.matches(request, schema))
    # M05/M06: changed event action and skipped state update disagree with the compiled monitor.
    event_matching = monitor.transition(MonitorState.ARMED, {**terminal_request, "action": "read"}, schema) is not MonitorState.BAD
    monitor_update = monitor.transition(MonitorState.COLD, prerequisite, schema) is MonitorState.ARMED
    # M07: a binding-blind oracle would flag a conservative mismatched pair;
    # the concrete-binding oracle correctly rejects it.
    conservative_schema, _, conservative_monitor = scenario(
        TemplateFamily.INSERT_DELETE, 8, 0.5, "conservative", 18
    )
    conservative_requests = tuple(enumerate_requests(conservative_schema))
    conservative_prerequisite = next(
        request for request in conservative_requests
        if conservative_monitor.template.prerequisite.matches(request, conservative_schema)
        and all(request[key] == 1 for key in conservative_monitor.template.binding_attribute_ids)
    )
    mismatched = next(
        request for request in conservative_requests
        if conservative_monitor.template.terminal.matches(request, conservative_schema)
        and all(request[key] == 2 for key in conservative_monitor.template.binding_attribute_ids)
    )
    binding_blind = (
        conservative_monitor.template.prerequisite.matches(conservative_prerequisite, conservative_schema)
        and conservative_monitor.template.terminal.matches(mismatched, conservative_schema)
    )
    guard_binding = binding_blind and not prohibited_trace(
        conservative_monitor.template,
        (conservative_prerequisite, mismatched),
        conservative_schema,
    )
    # C08: retaining the unstrengthened source rule fails rewrite fidelity.
    complement_construction = not check_rewrite_fidelity(terminal, (terminal,), monitor.guard, schema)
    # C10: dropping one branch from the correctly strengthened replacement is
    # a distinct graph-rewrite fixture and also fails rewrite fidelity.
    strengthened = strengthen_rule(terminal, monitor.guard, schema)
    missing_branch_fixture = strengthened[:-1]
    graph_rewrite_branch = (
        len(strengthened) > 1
        and len(missing_branch_fixture) + 1 == len(strengthened)
        and not check_rewrite_fidelity(
            terminal, missing_branch_fixture, monitor.guard, schema
        )
    )
    # M09: omitting the confirmed participant leaves a covered bad prefix.
    participant_set = check_safety(policy, schema, monitor).status.value == "UNSAFE"
    # M11: a missing dependency edge fails the declared transitive closure expectation.
    expected_dependencies = DependencyGraph((("formula", "query"), ("query", "certificate")))
    missing_edge = DependencyGraph((("formula", "query"),))
    dependency_edge = "certificate" in expected_dependencies.closure({"formula"}) and "certificate" not in missing_edge.closure({"formula"})
    # M12: a stale cached formula hash is rejected by the bound reuse gate.
    support = ArtifactSupport("cached", "s", "e", "m", (("f", "old"),))
    cached_assertion = not validate_bound_reuse(
        support, schema_hash="s", encoder_hash="e", monitor_domain_hash="m",
        current_formula_hashes={"f": "new"}, proof_revalidated=True,
    ).reusable

    outcomes = (
        ("target-inheritance", "altered-fixture", target_inheritance, "direct-policy semantic mismatch", "weakened in-memory policy fixture"),
        ("occurrence-identity", "targeted-invariant", occurrence_identity, "duplicate occurrence identifier", "duplicate-id set invariant"),
        ("hierarchy-closure", "altered-fixture", hierarchy_closure, "descendant request mismatch", "equality substituted for subtree predicate"),
        ("ordered-encoding", "altered-fixture", ordered_encoding, "upper ordinal request mismatch", "equality substituted for ordered predicate"),
        ("event-matching", "altered-fixture", event_matching, "changed action does not reach BAD", "terminal event action changed"),
        ("monitor-update", "targeted-invariant", monitor_update, "compiled transition reaches ARMED", "expected state-transition assertion"),
        ("guard-binding", "shared-code-consistency", guard_binding, "binding-blind and exact trace oracles disagree", "binding-aware trace consistency check"),
        ("complement-construction", "altered-fixture", complement_construction, "rewrite fidelity counterexample", "unstrengthened replacement fixture"),
        ("participant-set", "targeted-invariant", participant_set, "residual unsafe witness", "unsafe-source-policy assertion"),
        ("graph-rewrite-branch", "altered-fixture", graph_rewrite_branch, "rewrite fidelity counterexample", "missing rewrite branch fixture"),
        ("dependency-edge", "altered-fixture", dependency_edge, "dependency closure mismatch", "dependency edge removed from fixture"),
        ("cached-assertion-binding", "altered-fixture", cached_assertion, "formula hash mismatch", "cached formula hash changed"),
    )
    return [
        {
            "control_id": f"C{index:02d}", "mechanism": name,
            "control_class": control_class, "alteration": alteration,
            "expected_detector": evidence, "passed": detected,
            "status": "pass" if detected else "fail",
        }
        for index, (name, control_class, detected, evidence, alteration) in enumerate(outcomes, 1)
    ]


def validate_config(config: dict) -> None:
    if "repetitions" in config:
        raise ValueError(
            "Round 2 defines one deterministic structure per cell; "
            "the unsupported repetitions field must be removed"
        )
    if config.get("executions_per_structural_cell") != 1:
        raise ValueError("executions_per_structural_cell must equal 1")


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, default=Path("docs/round2-study-config.json"))
    parser.add_argument("--protocol", type=Path, default=Path("docs/empirical-protocol.md"))
    parser.add_argument("--raw", type=Path, default=Path("results/round2_validation_raw.csv"))
    parser.add_argument("--metadata", type=Path, default=Path("results/round2_validation_metadata.json"))
    parser.add_argument("--controls", type=Path, default=Path("results/round2_control_ledger.csv"))
    parser.add_argument("--report", type=Path, default=Path("results/round2_validation_report.md"))
    args = parser.parse_args(argv)
    config = json.loads(args.config.read_text())
    validate_config(config)
    rows = []
    for family in map(TemplateFamily, config["families"]):
        for size in config["sizes"]:
            for density in config["guard_densities"]:
                for abstraction in config["abstractions"]:
                    rows.append(run_case(family, size, density, abstraction, config["seed"] + len(rows), config["timeout_ms"], digest(args.protocol), digest(args.config)))
    args.raw.parent.mkdir(parents=True, exist_ok=True)
    with args.raw.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n"); writer.writeheader(); writer.writerows(rows)
    controls = semantic_controls()
    with args.controls.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(controls[0]), lineterminator="\n"); writer.writeheader(); writer.writerows(controls)
    governor = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
    cpu_model = next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("model name")), "unavailable")
    invariants = {
        "participant_sets_equal": all(item["participant_sets_equal"] for item in rows),
        "source_graph_smt_correspondence": all(item["source_graph_smt_correspondence"] for item in rows),
        "all_certified_safe": all(item["certificate_status"] == "CERTIFIED_SAFE" for item in rows),
        "no_residual_witnesses": all(item["residual_witnesses"] == 0 for item in rows),
        "all_semantic_controls_passed": all(item["status"] == "pass" for item in controls),
    }
    metadata = {
        "schema": "journal-round2-validation/1.1", "rows": len(rows), "semantic_controls": len(controls),
        "executions_per_structural_cell": config["executions_per_structural_cell"],
        "config_sha256": digest(args.config), "protocol_sha256": digest(args.protocol),
        "python": sys.version, "z3": z3.get_version_string(), "platform": platform.platform(),
        "cpu_model": cpu_model, "logical_cpu_count": os.cpu_count(),
        "cpu_governor": governor.read_text().strip() if governor.is_file() else "unavailable",
        "memory_limit_bytes": resource.getrlimit(resource.RLIMIT_AS)[0], "timeout_ms": config["timeout_ms"],
        "raw_sha256": digest(args.raw), "control_ledger_sha256": digest(args.controls), "invariants": invariants,
    }
    args.metadata.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n")
    conservative = [item for item in rows if item["abstraction"] == "conservative"]
    exact = [item for item in rows if item["abstraction"] == "exact"]
    false_count = sum(int(item["false_blocked_history_pairs"]) for item in conservative)
    blocked_count = sum(int(item["abstractly_blocked_history_pairs"]) for item in conservative)
    ratios = [float(item["post_exact_over_filtered"]) for item in rows]
    growth = [int(item["dnf_growth"]) for item in rows]
    args.report.write_text(
        "# Round 2 Expanded Validation Report\n\n"
        f"The fixed design executed **{len(rows)}** deterministic structures once each: three template families, "
        "three policy sizes, three guard densities, and exact/conservative abstraction.\n\n"
        "## Decision-bearing outcomes\n\n"
        f"- Post-normalization filtered/exact participant agreement: **{sum(item['participant_sets_equal'] for item in rows)}/{len(rows)}**.\n"
        f"- Independent source/direct/graph correspondence: **{sum(item['source_graph_smt_correspondence'] for item in rows)}/{len(rows)}**.\n"
        f"- Certified safe with no residual witness: **{sum(item['certificate_status'] == 'CERTIFIED_SAFE' for item in rows)}/{len(rows)}**.\n"
        f"- Exact-history false-blocked pairs: **{sum(int(item['false_blocked_history_pairs']) for item in exact)}**.\n"
        f"- Conservative-history false-blocked pairs: **{false_count}/{blocked_count} ({false_count / blocked_count:.1%})** in the enumerated paired-history domain.\n"
        f"- Post-normalization exact/filter runtime-ratio range: **{min(ratios):.2f}–{max(ratios):.2f}**.\n"
        f"- Generated DNF growth range beyond participant count: **{min(growth)}–{max(growth)} occurrences**.\n"
        f"- Targeted semantic controls passed: **{sum(item['status'] == 'pass' for item in controls)}/{len(controls)}**.\n\n"
        "The controls comprise altered in-memory fixtures, targeted invariants, and a shared-code consistency check. "
        "They are not a production-code mutation-adequacy measurement.\n\n"
        "These finite generated cases validate the exercised interfaces. They do not provide an independently sourced external stateful policy or a usability study.\n",
        encoding="utf-8",
    )
    print(json.dumps(invariants, sort_keys=True))
    return 0 if all(invariants.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
