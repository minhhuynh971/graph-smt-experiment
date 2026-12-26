"""Independent and sequential whole-policy redundancy verification."""

from __future__ import annotations

import time
from dataclasses import dataclass

import z3

from .smt import CompiledPolicy


@dataclass(frozen=True, slots=True)
class VerifyResult:
    member_id: str
    status: str
    redundant: bool
    removed: bool
    step: int
    current_n: int
    query_build_ms: float
    solver_ms: float
    query_wall_ms: float
    witness: str = ""


@dataclass(frozen=True, slots=True)
class SequentialResult:
    results: tuple[VerifyResult, ...]
    removed_ids: tuple[str, ...]
    retained_ids: tuple[str, ...]
    final_equivalent: bool
    validation_solver_ms: float


def _verify(policy: CompiledPolicy, current: set[str], member_id: str, step: int, timeout_ms: int | None) -> VerifyResult:
    started = time.perf_counter()
    build_started = time.perf_counter()
    full = policy.formula(current)
    reduced_ids = current - {member_id}
    reduced = policy.formula(reduced_ids)
    query = z3.Xor(full, reduced)
    build_ms = (time.perf_counter() - build_started) * 1000
    solver = z3.Solver()
    if timeout_ms is not None:
        solver.set(timeout=timeout_ms)
    solver.add(query)
    solve_started = time.perf_counter()
    verdict = solver.check()
    solver_ms = (time.perf_counter() - solve_started) * 1000
    status = str(verdict)
    redundant = verdict == z3.unsat
    witness = str(solver.model()) if verdict == z3.sat else ""
    return VerifyResult(
        member_id,
        status,
        redundant,
        redundant,
        step,
        len(current),
        build_ms,
        solver_ms,
        (time.perf_counter() - started) * 1000,
        witness,
    )


def verify_independent(policy: CompiledPolicy, member_ids: tuple[str, ...] | None = None, *, timeout_ms: int | None = None) -> tuple[VerifyResult, ...]:
    current = {rule.id for rule in policy.rules}
    selected = tuple(rule.id for rule in policy.rules) if member_ids is None else member_ids
    return tuple(_verify(policy, current, member_id, step, timeout_ms) for step, member_id in enumerate(selected))


def verify_sequential(policy: CompiledPolicy, member_ids: tuple[str, ...] | None = None, *, timeout_ms: int | None = None) -> SequentialResult:
    original = {rule.id for rule in policy.rules}
    current = set(original)
    selected = tuple(rule.id for rule in policy.rules) if member_ids is None else member_ids
    results = []
    for step, member_id in enumerate(selected):
        if member_id not in current:
            continue
        result = _verify(policy, current, member_id, step, timeout_ms)
        results.append(result)
        if result.removed:
            current.remove(member_id)
    solver = z3.Solver()
    solver.add(z3.Xor(policy.formula(original), policy.formula(current)))
    validation_started = time.perf_counter()
    equivalent = solver.check() == z3.unsat
    validation_ms = (time.perf_counter() - validation_started) * 1000
    return SequentialResult(
        tuple(results),
        tuple(sorted(original - current)),
        tuple(sorted(current)),
        equivalent,
        validation_ms,
    )
