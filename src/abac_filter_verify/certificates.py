"""Typed journal-pipeline outcomes and canonical artifact hashes."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, is_dataclass
from enum import StrEnum


class CertificationStatus(StrEnum):
    CERTIFIED_SAFE = "CERTIFIED_SAFE"
    CERTIFIED_SAFE_PARTIAL_NORMALIZATION = "CERTIFIED_SAFE_PARTIAL_NORMALIZATION"
    UNSAFE = "UNSAFE"
    PARTICIPANT_INCONCLUSIVE = "PARTICIPANT_INCONCLUSIVE"
    REWRITE_INCONCLUSIVE = "REWRITE_INCONCLUSIVE"
    SOLVER_INCONCLUSIVE = "SOLVER_INCONCLUSIVE"
    TIMED_OUT = "TIMED_OUT"
    RESOURCE_EXHAUSTED = "RESOURCE_EXHAUSTED"
    ENCODING_ERROR = "ENCODING_ERROR"
    INTERNAL_ANALYSIS_FAILURE = "INTERNAL_ANALYSIS_FAILURE"


def canonical_hash(value: object) -> str:
    if is_dataclass(value):
        value = asdict(value)
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class CertificationRecord:
    status: CertificationStatus
    policy_hash: str
    schema_hash: str
    encoder_hash: str
    monitor_domain_hash: str
    formula_hashes: tuple[tuple[str, str], ...]
    rewrite_hash: str
    reachability_hash: str
    template_id: str
    participant_ids: tuple[str, ...] = ()
    residual_witness: tuple[tuple[tuple[str, str], ...], ...] = ()
    detail: str = ""
