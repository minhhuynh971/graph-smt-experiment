"""Translate a typed policy graph into permit-only SMT applicability formulas."""

from __future__ import annotations

import re
from dataclasses import dataclass
import z3

from .graph import GateNode, PolicyGraph
from .normalize import Predicate, PredicateOp
from .schema import AttributeKind, AttributeSchema, Scalar


def _sanitize(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", value)


@dataclass(frozen=True, slots=True)
class CompiledRule:
    id: str
    formula: z3.BoolRef


@dataclass(frozen=True, slots=True)
class CompiledPolicy:
    id: str
    rules: tuple[CompiledRule, ...]
    domain_constraint: z3.BoolRef

    def formula(self, rule_ids: set[str] | None = None) -> z3.BoolRef:
        selected = self.rules if rule_ids is None else tuple(rule for rule in self.rules if rule.id in rule_ids)
        permit = z3.Or(*(rule.formula for rule in selected)) if selected else z3.BoolVal(False)
        return z3.And(self.domain_constraint, permit)


class SMTContext:
    def __init__(self, schema: AttributeSchema) -> None:
        self.schema = schema
        self.variables: dict[str, z3.ExprRef] = {}
        self.values: dict[tuple[str, Scalar], z3.ExprRef] = {}
        constraints = []
        for spec in schema.attributes:
            name = f"attr_{len(self.variables)}_{_sanitize(spec.id)}"
            if spec.kind in (AttributeKind.CATEGORICAL, AttributeKind.HIERARCHICAL):
                variable = z3.Int(name)
                self.variables[spec.id] = variable
                self.values.update({(spec.id, value): z3.IntVal(i) for i, value in enumerate(spec.domain)})
                constraints.append(z3.Or(*(variable == i for i in range(len(spec.domain)))))
            elif spec.kind is AttributeKind.BOOLEAN:
                self.variables[spec.id] = z3.Bool(name)
                self.values[(spec.id, True)] = z3.BoolVal(True)
                self.values[(spec.id, False)] = z3.BoolVal(False)
            elif spec.kind in (AttributeKind.INTEGER, AttributeKind.TIME, AttributeKind.ORDINAL):
                variable = z3.Int(name)
                self.variables[spec.id] = variable
                if spec.kind is AttributeKind.ORDINAL:
                    self.values.update({(spec.id, value): z3.IntVal(i) for i, value in enumerate(spec.domain)})
                    constraints.append(z3.Or(*(variable == i for i in range(len(spec.domain)))))
                else:
                    self.values.update({(spec.id, value): z3.IntVal(int(value)) for value in spec.domain})
                    constraints.append(z3.Or(*(variable == int(value) for value in spec.domain)))
            elif spec.kind is AttributeKind.REAL:
                variable = z3.Real(name)
                self.variables[spec.id] = variable
                self.values.update({(spec.id, value): z3.RealVal(str(value)) for value in spec.domain})
                constraints.append(z3.Or(*(variable == z3.RealVal(str(value)) for value in spec.domain)))
            else:
                raise ValueError(f"unsupported attribute kind {spec.kind}")
        self.domain_constraint = z3.And(*constraints) if constraints else z3.BoolVal(True)

    def value(self, attribute_id: str, value: Scalar) -> z3.ExprRef:
        existing = self.values.get((attribute_id, value))
        if existing is not None:
            return existing
        spec = self.schema.get(attribute_id)
        if spec.kind in (AttributeKind.INTEGER, AttributeKind.TIME):
            return z3.IntVal(int(value))
        if spec.kind is AttributeKind.REAL:
            return z3.RealVal(str(value))
        raise KeyError(f"value {value!r} outside the finite domain of {attribute_id}")


def predicate_to_smt(predicate: Predicate, context: SMTContext) -> z3.BoolRef:
    variable = context.variables[predicate.attribute_id]
    if predicate.op is PredicateOp.IN_SUBTREE:
        values = context.schema.descendants(predicate.attribute_id, predicate.value)
        return z3.Or(*(variable == context.value(predicate.attribute_id, value) for value in values))
    literal = context.value(predicate.attribute_id, predicate.value)
    operators = {
        PredicateOp.EQ: lambda: variable == literal,
        PredicateOp.LT: lambda: variable < literal,
        PredicateOp.LE: lambda: variable <= literal,
        PredicateOp.GT: lambda: variable > literal,
        PredicateOp.GE: lambda: variable >= literal,
    }
    try:
        return operators[predicate.op]()
    except KeyError as error:
        raise ValueError(f"unsupported predicate operation {predicate.op}") from error


def compile_graph(graph: PolicyGraph, schema: AttributeSchema) -> CompiledPolicy:
    context = SMTContext(schema)
    condition_by_id = {node.id: node.predicate for node in graph.conditions}
    gate_by_id: dict[str, GateNode] = {node.id: node for node in graph.gates}

    def gate_formula(gate_id: str) -> z3.BoolRef:
        gate = gate_by_id[gate_id]
        atoms = [predicate_to_smt(condition_by_id[condition_id], context) for condition_id in gate.condition_ids]
        return z3.And(*atoms) if atoms else z3.BoolVal(True)

    action = context.variables[schema.action_id]
    rules = []
    for edge in graph.rules:
        applicability = z3.And(
            action == context.value(schema.action_id, edge.permission),
            gate_formula(edge.user_gate_id),
            gate_formula(edge.object_gate_id),
            gate_formula(edge.environment_gate_id),
        )
        rules.append(CompiledRule(edge.id, applicability))
    return CompiledPolicy(graph.policy_id, tuple(rules), context.domain_constraint)
