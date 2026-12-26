"""Complete reachability over the finite policy-monitor product."""

from __future__ import annotations

from dataclasses import dataclass
from itertools import product

from .certificates import CertificationStatus
from .containment import admitted_values
from .monitor import CompiledMonitor, MonitorState
from .normalize import NormalizedPolicy
from .schema import AttributeSchema, Scalar


SYSTEM_STATE_SCOPE = "request-and-generated-history-only"


@dataclass(frozen=True, slots=True)
class SafetyResult:
    status: CertificationStatus
    reachable_states: tuple[MonitorState, ...]
    witness: tuple[tuple[tuple[str, str], ...], ...] = ()


def observe_post_state(
    monitor: CompiledMonitor,
    state: MonitorState,
    request: dict[str, Scalar],
    post_state: dict[str, Scalar],
    schema: AttributeSchema,
) -> MonitorState:
    """Apply an explicit post-event observation before the monitor transition.

    The complete safety search below has no separate mutable ``Sigma_abs``
    component.  This helper makes the narrower observation contract executable:
    callers may provide a validated post-event valuation for declared request
    fields, but templates requiring independent mutable state are rejected by
    the compiler.
    """
    observed = dict(request)
    for attribute_id, value in post_state.items():
        spec = schema.get(attribute_id)
        if attribute_id in (schema.action_id, monitor.template.history_attribute_id):
            raise ValueError(f"post-state cannot replace controlled field {attribute_id!r}")
        if value not in spec.domain:
            raise ValueError(f"post-state value {value!r} is outside {attribute_id!r}")
        observed[attribute_id] = value
    return monitor.transition(state, observed, schema)


def _requests_for_state(
    schema: AttributeSchema,
    history_attribute_id: str,
    history_value: bool,
) -> tuple[dict[str, Scalar], ...]:
    specs = tuple(spec for spec in schema.attributes if spec.id != history_attribute_id)
    requests = []
    for values in product(*(spec.domain for spec in specs)):
        request = {spec.id: value for spec, value in zip(specs, values)}
        request[history_attribute_id] = history_value
        requests.append(request)
    return tuple(requests)


def _permitted_requests_for_state(
    policy: NormalizedPolicy,
    schema: AttributeSchema,
    history_attribute_id: str,
    history_value: bool,
) -> tuple[dict[str, Scalar], ...]:
    """Exactly the requests of ``_requests_for_state`` that ``policy`` permits,
    in the same enumeration order.

    Instead of evaluating every rule on every request of the full product
    domain, each rule's admitted region is enumerated once.  A request is in a
    rule's region iff ``rule_applies`` holds, so the union equals the filtered
    enumeration; sorting by domain positions restores the original order.
    """
    specs = tuple(spec for spec in schema.attributes if spec.id != history_attribute_id)
    positions = tuple({value: index for index, value in enumerate(spec.domain)} for spec in specs)
    history_spec = schema.get(history_attribute_id)
    if history_value not in history_spec.domain:
        return ()
    permitted: set[tuple[Scalar, ...]] = set()
    for rule in policy.rules:
        allowed = {spec.id: frozenset(spec.domain) for spec in schema.attributes}
        allowed[schema.action_id] = allowed[schema.action_id] & frozenset({rule.permission})
        for predicate in rule.predicates:
            allowed[predicate.attribute_id] = allowed[predicate.attribute_id] & admitted_values(predicate, schema)
        if history_value not in allowed[history_attribute_id]:
            continue
        axes = [tuple(value for value in spec.domain if value in allowed[spec.id]) for spec in specs]
        if any(not axis for axis in axes):
            continue
        permitted.update(product(*axes))
    ordered = sorted(permitted, key=lambda values: tuple(p[v] for p, v in zip(positions, values)))
    requests = []
    for values in ordered:
        request = {spec.id: value for spec, value in zip(specs, values)}
        request[history_attribute_id] = history_value
        requests.append(request)
    return tuple(requests)


def check_safety(
    policy: NormalizedPolicy,
    schema: AttributeSchema,
    monitor: CompiledMonitor,
) -> SafetyResult:
    reachable = {monitor.initial_state}
    predecessor: dict[MonitorState, tuple[MonitorState, dict[str, Scalar]]] = {}
    pending = [monitor.initial_state]
    while pending:
        state = pending.pop(0)
        # Unpermitted requests contribute no successor, so skipping them is exact.
        requests = _permitted_requests_for_state(
            policy,
            schema,
            monitor.template.history_attribute_id,
            monitor.history_value(state),
        )
        for request in requests:
            successor = monitor.transition(state, request, schema)
            if successor not in predecessor and successor != monitor.initial_state:
                predecessor[successor] = (state, request)
            if successor is MonitorState.BAD:
                path = []
                cursor = successor
                while cursor in predecessor:
                    previous, event = predecessor[cursor]
                    path.append(tuple(sorted((key, str(value)) for key, value in event.items())))
                    cursor = previous
                path.reverse()
                return SafetyResult(
                    CertificationStatus.UNSAFE,
                    tuple(sorted(reachable | {successor}, key=lambda item: item.value)),
                    tuple(path),
                )
            if successor not in reachable:
                reachable.add(successor)
                pending.append(successor)
    return SafetyResult(
        CertificationStatus.CERTIFIED_SAFE,
        tuple(sorted(reachable, key=lambda item: item.value)),
    )
