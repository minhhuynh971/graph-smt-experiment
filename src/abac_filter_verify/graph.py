"""Multiplicity-preserving two-layer property graph for normalized ABAC rules."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from .normalize import NormalizedPolicy, Predicate
from .schema import Scalar, Side


def _id(prefix: str, value: object) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return f"{prefix}:{hashlib.sha256(raw.encode()).hexdigest()}"


@dataclass(frozen=True, slots=True)
class ConditionNode:
    id: str
    predicate: Predicate


@dataclass(frozen=True, slots=True)
class GateNode:
    id: str
    side: Side
    condition_ids: tuple[str, ...]

    @property
    def threshold(self) -> int:
        return len(self.condition_ids)


@dataclass(frozen=True, slots=True)
class FeedEdge:
    id: str
    condition_id: str
    gate_id: str
    weight: int = 1


@dataclass(frozen=True, slots=True)
class RuleEdge:
    id: str
    source_rule_id: str
    branch_id: str
    user_gate_id: str
    object_gate_id: str
    environment_gate_id: str
    permission: Scalar


@dataclass(frozen=True, slots=True)
class PolicyGraph:
    policy_id: str
    conditions: tuple[ConditionNode, ...]
    gates: tuple[GateNode, ...]
    feeds: tuple[FeedEdge, ...]
    rules: tuple[RuleEdge, ...]


def build_graph(policy: NormalizedPolicy) -> PolicyGraph:
    conditions: dict[str, ConditionNode] = {}
    gates: dict[str, GateNode] = {}
    feeds: dict[str, FeedEdge] = {}
    rule_edges: list[RuleEdge] = []

    def gate(side: Side, predicates: tuple[Predicate, ...]) -> str:
        condition_ids = []
        for predicate in predicates:
            condition_id = _id("condition", predicate.canonical())
            conditions.setdefault(condition_id, ConditionNode(condition_id, predicate))
            condition_ids.append(condition_id)
        ordered = tuple(sorted(condition_ids))
        gate_id = _id("gate", [side.value, ordered])
        gates.setdefault(gate_id, GateNode(gate_id, side, ordered))
        for condition_id in ordered:
            feed_id = _id("feed", [condition_id, gate_id])
            feeds.setdefault(feed_id, FeedEdge(feed_id, condition_id, gate_id))
        return gate_id

    for rule in policy.rules:
        user_gate = gate(Side.USER, rule.user)
        object_gate = gate(Side.OBJECT, rule.object)
        environment_gate = gate(Side.ENVIRONMENT, rule.environment)
        rule_edges.append(RuleEdge(
            rule.id,
            rule.source_rule_id,
            rule.branch_id,
            user_gate,
            object_gate,
            environment_gate,
            rule.permission,
        ))

    return PolicyGraph(
        policy.id,
        tuple(sorted(conditions.values(), key=lambda node: node.id)),
        tuple(sorted(gates.values(), key=lambda node: node.id)),
        tuple(sorted(feeds.values(), key=lambda edge: edge.id)),
        tuple(rule_edges),
    )
