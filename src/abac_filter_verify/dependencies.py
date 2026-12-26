"""Explicit analysis dependencies and conservative invalidation."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class DependencyGraph:
    """Edges point from a changed support object to artifacts it affects."""

    edges: tuple[tuple[str, str], ...]

    def closure(self, changed: set[str]) -> frozenset[str]:
        adjacency: dict[str, set[str]] = {}
        for source, target in self.edges:
            adjacency.setdefault(source, set()).add(target)
        reached = set(changed)
        pending = list(changed)
        while pending:
            source = pending.pop()
            for target in adjacency.get(source, ()):
                if target not in reached:
                    reached.add(target)
                    pending.append(target)
        return frozenset(reached)


@dataclass(frozen=True, slots=True)
class ReuseDecision:
    artifact_id: str
    reusable: bool
    reason: str


@dataclass(frozen=True, slots=True)
class ArtifactSupport:
    artifact_id: str
    schema_hash: str
    encoder_hash: str
    monitor_domain_hash: str
    formula_hashes: tuple[tuple[str, str], ...]


def validate_bound_reuse(
    support: ArtifactSupport,
    *,
    schema_hash: str,
    encoder_hash: str,
    monitor_domain_hash: str,
    current_formula_hashes: dict[str, str],
    proof_revalidated: bool,
) -> ReuseDecision:
    if support.schema_hash != schema_hash:
        return ReuseDecision(support.artifact_id, False, "schema-hash-mismatch")
    if support.encoder_hash != encoder_hash:
        return ReuseDecision(support.artifact_id, False, "encoder-hash-mismatch")
    if support.monitor_domain_hash != monitor_domain_hash:
        return ReuseDecision(support.artifact_id, False, "monitor-domain-hash-mismatch")
    for formula_id, expected_hash in support.formula_hashes:
        if current_formula_hashes.get(formula_id) != expected_hash:
            return ReuseDecision(support.artifact_id, False, f"formula-hash-mismatch:{formula_id}")
    if not proof_revalidated:
        return ReuseDecision(support.artifact_id, False, "proof-not-revalidated")
    return ReuseDecision(support.artifact_id, True, "bound-support-revalidated")


def decide_reuse(
    artifact_ids: set[str],
    changed_support: set[str],
    dependencies: DependencyGraph | None,
) -> tuple[ReuseDecision, ...]:
    if dependencies is None:
        return tuple(
            ReuseDecision(artifact_id, False, "proof-support-unavailable")
            for artifact_id in sorted(artifact_ids)
        )
    invalidated = dependencies.closure(changed_support)
    return tuple(
        ReuseDecision(
            artifact_id,
            artifact_id not in invalidated,
            "support-unchanged" if artifact_id not in invalidated else "dependency-reachable",
        )
        for artifact_id in sorted(artifact_ids)
    )
