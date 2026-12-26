"""Sound finite-domain typed containment used to nominate redundancy candidates."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from abac_filter_verify.graph import PolicyGraph
from abac_filter_verify.normalize import NormalizedPolicy, NormalizedRule, Predicate, PredicateOp
from abac_filter_verify.schema import AttributeKind, AttributeSchema, Scalar


class CandidateKind(StrEnum):
    STRICT = "strict"
    EQUIVALENT = "equivalent"


@dataclass(frozen=True, slots=True)
class Candidate:
    narrow_id: str
    broad_id: str
    kind: CandidateKind


def admitted_values(predicate: Predicate, schema: AttributeSchema) -> frozenset[Scalar]:
    spec = schema.get(predicate.attribute_id)
    if predicate.op is PredicateOp.IN_SUBTREE:
        if spec.kind is not AttributeKind.HIERARCHICAL:
            raise ValueError(f"in-subtree requires a hierarchy: {spec.id}")
        return schema.descendants(spec.id, predicate.value)
    if predicate.op is PredicateOp.EQ:
        return frozenset({predicate.value})

    def ordered(value: Scalar) -> int | float | Scalar:
        if spec.kind is AttributeKind.ORDINAL:
            return spec.domain.index(value)
        return value

    threshold = ordered(predicate.value)
    checks = {
        PredicateOp.LT: lambda value: ordered(value) < threshold,
        PredicateOp.LE: lambda value: ordered(value) <= threshold,
        PredicateOp.GT: lambda value: ordered(value) > threshold,
        PredicateOp.GE: lambda value: ordered(value) >= threshold,
    }
    check = checks.get(predicate.op)
    if check is None:
        raise ValueError(f"unsupported predicate operation {predicate.op}")
    return frozenset(value for value in spec.domain if check(value))


def rule_coverage(rule: NormalizedRule, schema: AttributeSchema) -> dict[str, frozenset[Scalar]]:
    coverage = {spec.id: frozenset(spec.domain) for spec in schema.attributes if spec.side.value != "action"}
    for predicate in rule.predicates:
        coverage[predicate.attribute_id] &= admitted_values(predicate, schema)
    return coverage


def contains(broad: NormalizedRule, narrow: NormalizedRule, schema: AttributeSchema) -> bool:
    if broad.permission != narrow.permission:
        return False
    broad_coverage = rule_coverage(broad, schema)
    narrow_coverage = rule_coverage(narrow, schema)
    if any(not values for values in narrow_coverage.values()):
        return True
    if any(not values for values in broad_coverage.values()):
        return False
    return all(broad_coverage[attr] >= narrow_coverage[attr] for attr in broad_coverage)


def overlap_coefficient(left: frozenset[Scalar], right: frozenset[Scalar]) -> float:
    """Finite-set nestedness score; direction is determined by explicit inclusion."""
    if not left and not right:
        return 1.0
    if not left or not right:
        return 0.0
    return len(left & right) / min(len(left), len(right))


def candidate_pairs(policy: NormalizedPolicy, schema: AttributeSchema) -> tuple[Candidate, ...]:
    candidates = []
    rules = policy.rules
    for i, left in enumerate(rules):
        for right in rules[i + 1:]:
            left_contains = contains(left, right, schema)
            right_contains = contains(right, left, schema)
            if left_contains and right_contains:
                broad, narrow = sorted((left, right), key=lambda rule: rule.id)
                candidates.append(Candidate(narrow.id, broad.id, CandidateKind.EQUIVALENT))
            elif left_contains:
                candidates.append(Candidate(right.id, left.id, CandidateKind.STRICT))
            elif right_contains:
                candidates.append(Candidate(left.id, right.id, CandidateKind.STRICT))
    return tuple(candidates)


def rules_from_graph(graph: PolicyGraph) -> NormalizedPolicy:
    """Reconstruct normalized typed rule occurrences from graph neighborhoods."""
    conditions = {node.id: node.predicate for node in graph.conditions}
    gates = {node.id: node for node in graph.gates}

    def predicates(gate_id: str) -> tuple[Predicate, ...]:
        return tuple(conditions[condition_id] for condition_id in gates[gate_id].condition_ids)

    rules = tuple(
        NormalizedRule(
            edge.id,
            (),
            edge.source_rule_id,
            edge.branch_id,
            predicates(edge.user_gate_id),
            predicates(edge.object_gate_id),
            predicates(edge.environment_gate_id),
            edge.permission,
        )
        for edge in graph.rules
    )
    return NormalizedPolicy(graph.policy_id, rules)


def graph_candidate_pairs(graph: PolicyGraph, schema: AttributeSchema) -> tuple[Candidate, ...]:
    """Nominate candidates by traversing typed graph gate neighborhoods."""
    policy = rules_from_graph(graph)
    candidates = []
    rules = policy.rules
    for index, left in enumerate(rules):
        for right in rules[index + 1:]:
            if left.permission != right.permission:
                continue
            left_coverage = rule_coverage(left, schema)
            right_coverage = rule_coverage(right, schema)
            left_empty = any(not values for values in left_coverage.values())
            right_empty = any(not values for values in right_coverage.values())
            if not left_empty and not right_empty and not all(
                overlap_coefficient(left_coverage[attr], right_coverage[attr]) == 1.0
                for attr in left_coverage
            ):
                continue
            left_contains = contains(left, right, schema)
            right_contains = contains(right, left, schema)
            if left_contains and right_contains:
                broad, narrow = sorted((left, right), key=lambda rule: rule.id)
                candidates.append(Candidate(narrow.id, broad.id, CandidateKind.EQUIVALENT))
            elif left_contains:
                candidates.append(Candidate(right.id, left.id, CandidateKind.STRICT))
            elif right_contains:
                candidates.append(Candidate(left.id, right.id, CandidateKind.STRICT))
    return tuple(candidates)


def candidate_ids(policy: NormalizedPolicy | PolicyGraph, schema: AttributeSchema) -> tuple[str, ...]:
    pairs = graph_candidate_pairs(policy, schema) if isinstance(policy, PolicyGraph) else candidate_pairs(policy, schema)
    return tuple(sorted({candidate.narrow_id for candidate in pairs}))
