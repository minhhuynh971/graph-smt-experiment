"""Structurally independent finite-domain evaluators for correspondence tests.

This module intentionally does not import containment, evaluate, SMT, or the
normalizer.  It consumes normalized value objects as data and implements the
admitted predicate semantics directly.
"""

from __future__ import annotations

from itertools import product
from typing import Iterable, Mapping

from .graph import PolicyGraph
from .monitor import SafetyTemplate
from .normalize import NormalizedPolicy, NormalizedRule, Predicate, PredicateOp
from .schema import AttributeKind, AttributeSchema, Scalar


def predicate_holds(predicate: Predicate, request: Mapping[str, Scalar], schema: AttributeSchema) -> bool:
    actual = request[predicate.attribute_id]
    expected = predicate.value
    if predicate.op is PredicateOp.EQ:
        return actual == expected
    spec = schema.get(predicate.attribute_id)
    if predicate.op is PredicateOp.IN_SUBTREE:
        parents: dict[Scalar, set[Scalar]] = {}
        for child, parent in spec.parents:
            parents.setdefault(child, set()).add(parent)
        pending = [actual]
        seen = {actual}
        while pending:
            value = pending.pop()
            for parent in parents.get(value, ()):
                if parent not in seen:
                    seen.add(parent)
                    pending.append(parent)
        return expected in seen
    left = spec.domain.index(actual) if spec.kind is AttributeKind.ORDINAL else actual
    right = spec.domain.index(expected) if spec.kind is AttributeKind.ORDINAL else expected
    return {
        PredicateOp.LT: left < right,
        PredicateOp.LE: left <= right,
        PredicateOp.GT: left > right,
        PredicateOp.GE: left >= right,
    }[predicate.op]


def enumerate_domain(schema: AttributeSchema) -> Iterable[dict[str, Scalar]]:
    ids = tuple(item.id for item in schema.attributes)
    for values in product(*(item.domain for item in schema.attributes)):
        yield dict(zip(ids, values))


def rule_holds(rule: NormalizedRule, request: Mapping[str, Scalar], schema: AttributeSchema) -> bool:
    return request[schema.action_id] == rule.permission and all(
        predicate_holds(predicate, request, schema) for predicate in rule.predicates
    )


def policy_holds(policy: NormalizedPolicy, request: Mapping[str, Scalar], schema: AttributeSchema) -> bool:
    return any(rule_holds(rule, request, schema) for rule in policy.rules)


def graph_rule_ids(graph: PolicyGraph, request: Mapping[str, Scalar], schema: AttributeSchema) -> frozenset[str]:
    conditions = {
        node.id: predicate_holds(node.predicate, request, schema)
        for node in graph.conditions
    }
    gates = {
        gate.id: all(conditions[item] for item in gate.condition_ids)
        for gate in graph.gates
    }
    return frozenset(
        edge.id for edge in graph.rules
        if request[schema.action_id] == edge.permission
        and gates[edge.user_gate_id]
        and gates[edge.object_gate_id]
        and gates[edge.environment_gate_id]
    )


def prohibited_trace(template: SafetyTemplate, trace: tuple[Mapping[str, Scalar], ...], schema: AttributeSchema) -> bool:
    def event(pattern, request):
        return request[schema.action_id] == pattern.permission and all(
            predicate_holds(predicate, request, schema) for predicate in pattern.predicates
        )
    for terminal_index, terminal in enumerate(trace):
        if not event(template.terminal, terminal):
            continue
        for prerequisite in trace[:terminal_index]:
            if event(template.prerequisite, prerequisite) and all(
                prerequisite[key] == terminal[key] for key in template.binding_attribute_ids
            ):
                return True
    return False
