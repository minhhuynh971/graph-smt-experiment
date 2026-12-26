"""Occurrence-local guard-negation rewrite with finite-domain fidelity checks."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

import z3

from .containment import admitted_values, rule_coverage
from .evaluate import enumerate_requests, rule_applies
from .monitor import TerminalGuard
from .normalize import NormalizedPolicy, NormalizedRule, Predicate, PredicateOp
from .schema import AttributeSchema, Side
from .smt import SMTContext, predicate_to_smt


class RewriteInconclusiveError(RuntimeError):
    pass


def _stable_id(prefix: str, value: object) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return f"{prefix}:{hashlib.sha256(raw.encode()).hexdigest()}"


@dataclass(frozen=True, slots=True)
class RewriteResult:
    source_rule_id: str
    generated_rule_ids: tuple[str, ...]
    faithful: bool
    affected: bool
    verification_status: str
    witness: str = ""


def _with_predicate(rule: NormalizedRule, predicate: Predicate, branch_index: int) -> NormalizedRule:
    buckets = {
        Side.USER: list(rule.user),
        Side.OBJECT: list(rule.object),
        Side.ENVIRONMENT: list(rule.environment),
    }
    if predicate.side is Side.ACTION:
        raise ValueError("action constraints are represented by the rule permission")
    buckets[predicate.side].append(predicate)
    for side in buckets:
        buckets[side] = sorted(set(buckets[side]), key=Predicate.canonical)
    branch_id = _stable_id("repair-branch", [rule.branch_id, branch_index, predicate.canonical()])
    rule_id = _stable_id("repair-rule", [rule.id, branch_id, str(rule.permission)])
    return NormalizedRule(
        rule_id,
        rule.source_path,
        rule.source_rule_id,
        branch_id,
        tuple(buckets[Side.USER]),
        tuple(buckets[Side.OBJECT]),
        tuple(buckets[Side.ENVIRONMENT]),
        rule.permission,
    )


def _guard_matches(guard: TerminalGuard, request: dict, schema: AttributeSchema) -> bool:
    return guard.matches(request, schema)


def strengthen_rule(
    rule: NormalizedRule,
    guard: TerminalGuard,
    schema: AttributeSchema,
) -> tuple[NormalizedRule, ...]:
    if rule.permission != guard.permission:
        return (rule,)
    branches: list[NormalizedRule] = []
    branch_index = 0
    # A ∧ ¬(g1 ∧ ... ∧ gn) = ⋁i(A ∧ ¬gi).  Finite complements are
    # represented as equality branches, preserving the admitted fragment.
    for guard_predicate in guard.predicates:
        admitted = admitted_values(guard_predicate, schema)
        spec = schema.get(guard_predicate.attribute_id)
        for value in spec.domain:
            if value in admitted:
                continue
            complement = Predicate(
                guard_predicate.attribute_id,
                guard_predicate.side,
                guard_predicate.kind,
                PredicateOp.EQ,
                value,
            )
            branch = _with_predicate(rule, complement, branch_index)
            branch_index += 1
            if all(rule_coverage(branch, schema).values()):
                branches.append(branch)
    unique = {item.id: item for item in branches}
    return tuple(unique[key] for key in sorted(unique))


def check_rewrite_fidelity(
    source: NormalizedRule,
    generated: tuple[NormalizedRule, ...],
    guard: TerminalGuard,
    schema: AttributeSchema,
) -> bool:
    for request in enumerate_requests(schema):
        intended = rule_applies(source, request, schema) and not _guard_matches(guard, request, schema)
        actual = any(rule_applies(rule, request, schema) for rule in generated)
        if intended != actual:
            return False
    return True


def _rule_formula(rule: NormalizedRule, context: SMTContext) -> z3.BoolRef:
    action = context.variables[context.schema.action_id]
    return z3.And(
        action == context.value(context.schema.action_id, rule.permission),
        *(predicate_to_smt(predicate, context) for predicate in rule.predicates),
    )


def _guard_formula(guard: TerminalGuard, context: SMTContext) -> z3.BoolRef:
    action = context.variables[context.schema.action_id]
    return z3.And(
        action == context.value(context.schema.action_id, guard.permission),
        *(predicate_to_smt(predicate, context) for predicate in guard.predicates),
    )


def check_rewrite_fidelity_smt(
    source: NormalizedRule,
    generated: tuple[NormalizedRule, ...],
    guard: TerminalGuard,
    schema: AttributeSchema,
    *,
    timeout_ms: int | None = None,
) -> tuple[bool, str, str]:
    context = SMTContext(schema)
    actual = z3.Or(*(_rule_formula(rule, context) for rule in generated)) if generated else z3.BoolVal(False)
    intended = z3.And(_rule_formula(source, context), z3.Not(_guard_formula(guard, context)))
    solver = z3.Solver()
    if timeout_ms is not None:
        solver.set(timeout=timeout_ms)
    solver.add(context.domain_constraint, z3.Xor(actual, intended))
    verdict = solver.check()
    return verdict == z3.unsat, str(verdict), str(solver.model()) if verdict == z3.sat else ""


def rewrite_policy(
    policy: NormalizedPolicy,
    participant_ids: set[str],
    guard: TerminalGuard,
    schema: AttributeSchema,
    *,
    timeout_ms: int | None = None,
) -> tuple[NormalizedPolicy, tuple[RewriteResult, ...]]:
    rewritten: list[NormalizedRule] = []
    receipts = []
    for rule in policy.rules:
        if rule.id not in participant_ids:
            rewritten.append(rule)
            continue
        generated = strengthen_rule(rule, guard, schema)
        faithful, status, witness = check_rewrite_fidelity_smt(
            rule,
            generated,
            guard,
            schema,
            timeout_ms=timeout_ms,
        )
        receipts.append(RewriteResult(
            rule.id,
            tuple(item.id for item in generated),
            faithful,
            True,
            status,
            witness,
        ))
        if not faithful:
            if status == "unknown":
                raise RewriteInconclusiveError(f"representation-fidelity query inconclusive for {rule.id}")
            raise ValueError(f"representation-fidelity check failed for {rule.id}")
        rewritten.extend(generated)
    version = _stable_id("policy-version", [policy.id, guard.template_id, [rule.id for rule in rewritten]])
    return NormalizedPolicy(version, tuple(rewritten)), tuple(receipts)
