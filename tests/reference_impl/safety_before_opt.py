"""Complete reachability over the finite policy-monitor product."""

from __future__ import annotations

from dataclasses import dataclass
from itertools import product

from abac_filter_verify.certificates import CertificationStatus
from abac_filter_verify.evaluate import policy_permits
from abac_filter_verify.monitor import CompiledMonitor, MonitorState
from abac_filter_verify.normalize import NormalizedPolicy
from abac_filter_verify.schema import AttributeSchema, Scalar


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
        requests = _requests_for_state(
            schema,
            monitor.template.history_attribute_id,
            monitor.history_value(state),
        )
        for request in requests:
            if not policy_permits(policy, request, schema):
                continue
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
