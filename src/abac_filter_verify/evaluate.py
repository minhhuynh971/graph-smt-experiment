"""Independent finite-domain semantics for normalized policies."""

from __future__ import annotations

from itertools import product
from typing import Iterator, Mapping

from .containment import admitted_values
from .normalize import NormalizedPolicy, NormalizedRule
from .schema import AttributeSchema, Scalar


Request = Mapping[str, Scalar]


def enumerate_requests(schema: AttributeSchema) -> Iterator[dict[str, Scalar]]:
    ids = tuple(spec.id for spec in schema.attributes)
    domains = tuple(spec.domain for spec in schema.attributes)
    for values in product(*domains):
        yield dict(zip(ids, values))


def rule_applies(rule: NormalizedRule, request: Request, schema: AttributeSchema) -> bool:
    if request[schema.action_id] != rule.permission:
        return False
    return all(request[predicate.attribute_id] in admitted_values(predicate, schema) for predicate in rule.predicates)


def policy_permits(
    policy: NormalizedPolicy,
    request: Request,
    schema: AttributeSchema,
    rule_ids: set[str] | None = None,
) -> bool:
    selected = policy.rules if rule_ids is None else tuple(rule for rule in policy.rules if rule.id in rule_ids)
    return any(rule_applies(rule, request, schema) for rule in selected)


def equivalent(
    policy: NormalizedPolicy,
    schema: AttributeSchema,
    left_ids: set[str],
    right_ids: set[str],
) -> bool:
    return all(
        policy_permits(policy, request, schema, left_ids)
        == policy_permits(policy, request, schema, right_ids)
        for request in enumerate_requests(schema)
    )
