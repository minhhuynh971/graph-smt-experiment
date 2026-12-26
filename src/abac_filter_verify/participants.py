"""Graph-prefiltered, SMT-confirmed repair-participant analysis."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
import time

import z3

from .containment import admitted_values, rule_coverage
from .monitor import TerminalGuard
from .normalize import NormalizedPolicy, NormalizedRule
from .schema import AttributeSchema
from .smt import SMTContext, predicate_to_smt


class ParticipantStatus(StrEnum):
    GRAPH_REJECTED = "graph-rejected"
    CONFIRMED = "confirmed"
    NOT_PARTICIPANT = "not-participant"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True, slots=True)
class ParticipantResult:
    rule_id: str
    status: ParticipantStatus
    possible_participant: bool
    solver_status: str = "not-run"
    witness: str = ""
    rejection_attribute: str = ""


def _guard_coverage(guard: TerminalGuard, schema: AttributeSchema) -> dict[str, frozenset]:
    coverage = {
        spec.id: frozenset(spec.domain)
        for spec in schema.attributes
        if spec.id != schema.action_id
    }
    for predicate in guard.predicates:
        coverage[predicate.attribute_id] &= admitted_values(predicate, schema)
    return coverage


def graph_rejection_attribute(
    rule: NormalizedRule,
    guard: TerminalGuard,
    schema: AttributeSchema,
) -> str | None:
    if rule.permission != guard.permission:
        return schema.action_id
    left = rule_coverage(rule, schema)
    right = _guard_coverage(guard, schema)
    for attribute_id in sorted(left):
        if not (left[attribute_id] & right[attribute_id]):
            return attribute_id
    return None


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


def analyze_participants(
    policy: NormalizedPolicy,
    guard: TerminalGuard,
    schema: AttributeSchema,
    *,
    use_graph_filter: bool = True,
    timeout_ms: int | None = None,
    solver_factory: Callable[[], object] = z3.Solver,
    query_observer: Callable[[ParticipantResult, float], None] | None = None,
) -> tuple[ParticipantResult, ...]:
    context = SMTContext(schema)
    guard_formula = _guard_formula(guard, context)
    results = []
    for rule in policy.rules:
        query_started = time.perf_counter_ns()
        rejected_by = graph_rejection_attribute(rule, guard, schema) if use_graph_filter else None
        if rejected_by is not None:
            result = ParticipantResult(
                rule.id,
                ParticipantStatus.GRAPH_REJECTED,
                False,
                rejection_attribute=rejected_by,
            )
            results.append(result)
            if query_observer is not None:
                query_observer(result, (time.perf_counter_ns() - query_started) / 1_000_000)
            continue
        solver = solver_factory()
        if timeout_ms is not None:
            solver.set(timeout=timeout_ms)
        solver.add(context.domain_constraint, _rule_formula(rule, context), guard_formula)
        verdict = solver.check()
        if verdict == z3.sat:
            result = ParticipantResult(
                rule.id,
                ParticipantStatus.CONFIRMED,
                True,
                str(verdict),
                str(solver.model()),
            )
        elif verdict == z3.unsat:
            result = ParticipantResult(
                rule.id,
                ParticipantStatus.NOT_PARTICIPANT,
                False,
                str(verdict),
            )
        else:
            # Safety policy: inconclusive candidates remain possible participants.
            result = ParticipantResult(
                rule.id,
                ParticipantStatus.INCONCLUSIVE,
                True,
                str(verdict),
            )
        results.append(result)
        if query_observer is not None:
            query_observer(result, (time.perf_counter_ns() - query_started) / 1_000_000)
    return tuple(results)


def analyze_participants_incremental(
    policy: NormalizedPolicy,
    guard: TerminalGuard,
    schema: AttributeSchema,
    *,
    timeout_ms: int | None = None,
    solver_factory: Callable[[], object] = z3.Solver,
    query_observer: Callable[[ParticipantResult, float], None] | None = None,
) -> tuple[ParticipantResult, ...]:
    """Exact-all participant analysis using one push/pop solver context."""

    context = SMTContext(schema)
    solver = solver_factory()
    if timeout_ms is not None:
        solver.set(timeout=timeout_ms)
    solver.add(context.domain_constraint, _guard_formula(guard, context))
    results = []
    for rule in policy.rules:
        query_started = time.perf_counter_ns()
        solver.push()
        solver.add(_rule_formula(rule, context))
        verdict = solver.check()
        if verdict == z3.sat:
            result = ParticipantResult(
                rule.id,
                ParticipantStatus.CONFIRMED,
                True,
                str(verdict),
                str(solver.model()),
            )
        elif verdict == z3.unsat:
            result = ParticipantResult(
                rule.id,
                ParticipantStatus.NOT_PARTICIPANT,
                False,
                str(verdict),
            )
        else:
            result = ParticipantResult(
                rule.id,
                ParticipantStatus.INCONCLUSIVE,
                True,
                str(verdict),
            )
        results.append(result)
        if query_observer is not None:
            query_observer(result, (time.perf_counter_ns() - query_started) / 1_000_000)
        solver.pop()
    return tuple(results)
