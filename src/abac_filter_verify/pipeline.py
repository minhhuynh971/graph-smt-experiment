"""Integrated normalize-repair-renormalize execution for one template."""

from __future__ import annotations

from dataclasses import dataclass
import time
from typing import Callable, TypeVar

from .certificates import CertificationRecord, CertificationStatus, canonical_hash
from .containment import candidate_ids
from .graph import build_graph
from .monitor import CompiledMonitor
from .normalize import NormalizedPolicy
from .participants import ParticipantResult, ParticipantStatus, analyze_participants
from .rewrite import RewriteInconclusiveError, RewriteResult, rewrite_policy
from .safety import SafetyResult, check_safety
from .schema import AttributeSchema
from .smt import compile_graph
from .verify import SequentialResult, verify_sequential


ENCODER_HASH = canonical_hash({"encoder": "abac-filter-verify", "version": 1})


@dataclass(frozen=True, slots=True)
class ProcessedFinding:
    key: str
    input_policy_hash: str
    outcome: str
    output_policy_hash: str


@dataclass(frozen=True, slots=True)
class PipelineResult:
    normalized_policy: NormalizedPolicy
    repaired_policy: NormalizedPolicy
    final_policy: NormalizedPolicy
    participants: tuple[ParticipantResult, ...]
    rewrites: tuple[RewriteResult, ...]
    initial_normalization: SequentialResult | None
    final_normalization: SequentialResult
    safety: SafetyResult
    processed_findings: tuple[ProcessedFinding, ...]
    certificate: CertificationRecord


@dataclass(frozen=True, slots=True)
class MultiPipelineResult:
    final_policy: NormalizedPolicy
    steps: tuple[PipelineResult, ...]
    final_safety: tuple[tuple[str, SafetyResult], ...]
    certificate: CertificationRecord


_T = TypeVar("_T")
PhaseObserver = Callable[[str, float | None], None]


def _phase(observer: PhaseObserver | None, name: str, callback: Callable[[], _T]) -> _T:
    if observer is None:
        return callback()
    observer(name, None)
    started = time.perf_counter()
    try:
        return callback()
    finally:
        observer(name, time.perf_counter() - started)


def _normalize(
    policy: NormalizedPolicy,
    schema: AttributeSchema,
    timeout_ms: int | None,
    phase_observer: PhaseObserver | None = None,
    phase_prefix: str = "normalization",
) -> tuple[NormalizedPolicy, SequentialResult]:
    graph = _phase(phase_observer, f"{phase_prefix}.graph", lambda: build_graph(policy))
    compiled = _phase(phase_observer, f"{phase_prefix}.encoding", lambda: compile_graph(graph, schema))
    selected = _phase(phase_observer, f"{phase_prefix}.screen", lambda: candidate_ids(policy, schema))
    result = _phase(phase_observer, f"{phase_prefix}.deletions",
                    lambda: verify_sequential(compiled, selected, timeout_ms=timeout_ms))
    retained = set(result.retained_ids)
    normalized = NormalizedPolicy(
        policy.id,
        tuple(rule for rule in policy.rules if rule.id in retained),
    )
    return normalized, result


def _certificate(
    status: CertificationStatus,
    policy: NormalizedPolicy,
    schema: AttributeSchema,
    monitor: CompiledMonitor,
    rewrites: tuple[RewriteResult, ...],
    safety: SafetyResult,
    participant_ids: tuple[str, ...] = (),
    *,
    template_id: str | None = None,
    monitor_domain: object | None = None,
    reachability_evidence: object | None = None,
    detail: str = "",
) -> CertificationRecord:
    return CertificationRecord(
        status=status,
        policy_hash=canonical_hash(policy),
        schema_hash=canonical_hash(schema),
        encoder_hash=ENCODER_HASH,
        monitor_domain_hash=canonical_hash(monitor if monitor_domain is None else monitor_domain),
        formula_hashes=tuple((rule.id, canonical_hash(rule)) for rule in policy.rules),
        rewrite_hash=canonical_hash(rewrites),
        reachability_hash=canonical_hash(safety if reachability_evidence is None else reachability_evidence),
        template_id=template_id or monitor.template.id,
        participant_ids=participant_ids,
        residual_witness=safety.witness,
        detail=detail,
    )


def run_repair_pipeline(
    policy: NormalizedPolicy,
    schema: AttributeSchema,
    monitor: CompiledMonitor,
    *,
    timeout_ms: int | None = None,
    initial_cleanup: bool = True,
    phase_observer: PhaseObserver | None = None,
) -> PipelineResult:
    if initial_cleanup:
        normalized, initial_normalization = _normalize(policy, schema, timeout_ms, phase_observer, "initial-cleanup")
    else:
        normalized, initial_normalization = policy, None
    initial_safety = _phase(phase_observer, "initial-safety", lambda: check_safety(normalized, schema, monitor))
    empty_normalization = _phase(phase_observer, "identity-certificate",
                                lambda: verify_sequential(compile_graph(build_graph(normalized), schema), ()))
    finding_key = canonical_hash((monitor.template.id, canonical_hash(normalized)))
    if initial_safety.status is CertificationStatus.CERTIFIED_SAFE:
        finding = ProcessedFinding(
            finding_key, canonical_hash(normalized), "already-safe", canonical_hash(normalized)
        )
        certificate = _certificate(
            CertificationStatus.CERTIFIED_SAFE,
            normalized,
            schema,
            monitor,
            (),
            initial_safety,
            detail="no repair required; normalized policy was already safe",
        )
        return PipelineResult(
            normalized, normalized, normalized, (), (), initial_normalization,
            empty_normalization, initial_safety, (finding,), certificate,
        )
    participants = _phase(phase_observer, "participants", lambda: analyze_participants(
        normalized, monitor.guard, schema, timeout_ms=timeout_ms))
    if any(item.status is ParticipantStatus.INCONCLUSIVE for item in participants):
        finding = ProcessedFinding(
            finding_key, canonical_hash(normalized), "participant-inconclusive", canonical_hash(normalized)
        )
        certificate = _certificate(
            CertificationStatus.PARTICIPANT_INCONCLUSIVE, normalized, schema, monitor, (), initial_safety,
            detail="at least one participant query was inconclusive",
        )
        return PipelineResult(
            normalized,
            normalized,
            normalized,
            participants,
            (),
            initial_normalization,
            empty_normalization,
            initial_safety,
            (finding,),
            certificate,
        )

    participant_ids = {
        item.rule_id
        for item in participants
        if item.status is ParticipantStatus.CONFIRMED
    }
    if not participant_ids:
        finding = ProcessedFinding(
            finding_key, canonical_hash(normalized), "ineffective-no-participants", canonical_hash(normalized)
        )
        certificate = _certificate(
            CertificationStatus.INTERNAL_ANALYSIS_FAILURE, normalized, schema, monitor, (), initial_safety,
            detail="unsafe finding had no confirmed terminal participant",
        )
        return PipelineResult(
            normalized, normalized, normalized, participants, (), initial_normalization,
            empty_normalization, initial_safety, (finding,), certificate,
        )
    try:
        repaired, rewrites = _phase(phase_observer, "rewrite-fidelity", lambda: rewrite_policy(
            normalized, participant_ids, monitor.guard, schema, timeout_ms=timeout_ms))
    except RewriteInconclusiveError as error:
        empty_normalization = verify_sequential(compile_graph(build_graph(normalized), schema), ())
        finding = ProcessedFinding(
            finding_key, canonical_hash(normalized), "rewrite-inconclusive", canonical_hash(normalized)
        )
        certificate = _certificate(
            CertificationStatus.REWRITE_INCONCLUSIVE, normalized, schema, monitor, (), initial_safety,
            tuple(sorted(participant_ids)),
            detail=str(error),
        )
        return PipelineResult(
            normalized,
            normalized,
            normalized,
            participants,
            (),
            initial_normalization,
            empty_normalization,
            initial_safety,
            (finding,),
            certificate,
        )
    if canonical_hash(repaired) == canonical_hash(normalized):
        unchanged_safety = check_safety(repaired, schema, monitor)
        finding = ProcessedFinding(
            finding_key, canonical_hash(normalized), "ineffective-unchanged", canonical_hash(repaired)
        )
        certificate = _certificate(
            CertificationStatus.INTERNAL_ANALYSIS_FAILURE, repaired, schema, monitor, rewrites,
            unchanged_safety, tuple(sorted(participant_ids)),
            detail="repair did not change an unsafe policy",
        )
        return PipelineResult(
            normalized, repaired, repaired, participants, rewrites, initial_normalization,
            empty_normalization, unchanged_safety, (finding,), certificate,
        )
    final, final_normalization = _normalize(repaired, schema, timeout_ms, phase_observer, "final-cleanup")
    safety = _phase(phase_observer, "final-safety", lambda: check_safety(final, schema, monitor))
    if safety.status is CertificationStatus.CERTIFIED_SAFE:
        status = (
            CertificationStatus.CERTIFIED_SAFE
            if final_normalization.final_equivalent
            else CertificationStatus.CERTIFIED_SAFE_PARTIAL_NORMALIZATION
        )
    else:
        status = safety.status
    finding = ProcessedFinding(
        finding_key, canonical_hash(normalized), status.value.lower(), canonical_hash(final)
    )
    certificate = _certificate(
        status, final, schema, monitor, rewrites, safety, tuple(sorted(participant_ids)),
    )
    return PipelineResult(
        normalized,
        repaired,
        final,
        participants,
        rewrites,
        initial_normalization,
        final_normalization,
        safety,
        (finding,),
        certificate,
    )


def run_multi_repair_pipeline(
    policy: NormalizedPolicy,
    schema: AttributeSchema,
    monitors: tuple[CompiledMonitor, ...],
    *,
    timeout_ms: int | None = None,
) -> MultiPipelineResult:
    if not monitors:
        raise ValueError("at least one compiled monitor is required")
    if len({monitor.template.id for monitor in monitors}) != len(monitors):
        raise ValueError("template identifiers must be unique")
    current = policy
    steps = []
    all_participants: set[str] = set()
    for monitor in monitors:
        step = run_repair_pipeline(current, schema, monitor, timeout_ms=timeout_ms)
        steps.append(step)
        all_participants.update(step.certificate.participant_ids)
        current = step.final_policy
        if step.certificate.status not in (
            CertificationStatus.CERTIFIED_SAFE,
            CertificationStatus.CERTIFIED_SAFE_PARTIAL_NORMALIZATION,
        ):
            return MultiPipelineResult(current, tuple(steps), (), step.certificate)

    final_safety = tuple(
        (monitor.template.id, check_safety(current, schema, monitor))
        for monitor in monitors
    )
    unsafe = next(
        (result for _, result in final_safety if result.status is not CertificationStatus.CERTIFIED_SAFE),
        None,
    )
    status = CertificationStatus.CERTIFIED_SAFE if unsafe is None else unsafe.status
    aggregate_safety = unsafe or SafetyResult(CertificationStatus.CERTIFIED_SAFE, ())
    certificate = _certificate(
        status, current, schema, monitors[-1],
        tuple(rewrite for step in steps for rewrite in step.rewrites), aggregate_safety,
        tuple(sorted(all_participants)),
        template_id=",".join(monitor.template.id for monitor in monitors),
        monitor_domain=monitors,
        reachability_evidence=final_safety,
        detail=f"processed_templates={len(monitors)}",
    )
    return MultiPipelineResult(current, tuple(steps), final_safety, certificate)
