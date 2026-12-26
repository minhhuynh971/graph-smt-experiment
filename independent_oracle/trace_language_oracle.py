"""Standalone evaluator for neutral two-event trace-template cases.

This module deliberately imports no ``abac_filter_verify`` code.  It consumes
plain JSON-compatible values and implements typed predicates, hierarchy
closure, binding equality, and declared versus compiled trace semantics from
scratch.  Production objects are converted to this neutral representation in
the test boundary, never inside the oracle.
"""

from __future__ import annotations

from itertools import product
from typing import Any, Iterable, Mapping, Sequence


class TraceOracleError(ValueError):
    """Raised when a neutral trace case is malformed or unsupported."""


SUPPORTED_KINDS = {
    "categorical", "ordinal", "integer", "real", "boolean", "time",
    "hierarchical",
}
SUPPORTED_OPS = {"eq", "lt", "le", "gt", "ge", "in-subtree"}


def _attribute_map(case: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    attributes = case.get("attributes")
    if not isinstance(attributes, list) or not attributes:
        raise TraceOracleError("attributes must be a nonempty list")
    by_id: dict[str, Mapping[str, Any]] = {}
    for spec in attributes:
        if not isinstance(spec, Mapping):
            raise TraceOracleError("attribute specifications must be objects")
        attribute_id = spec.get("id")
        kind = spec.get("kind")
        domain = spec.get("domain")
        if not isinstance(attribute_id, str) or not attribute_id:
            raise TraceOracleError("attribute id must be a nonempty string")
        if attribute_id in by_id:
            raise TraceOracleError(f"duplicate attribute {attribute_id!r}")
        if kind not in SUPPORTED_KINDS:
            raise TraceOracleError(f"unsupported kind {kind!r}")
        if not isinstance(domain, list) or not domain or len(set(map(repr, domain))) != len(domain):
            raise TraceOracleError(f"attribute {attribute_id!r} needs a unique finite domain")
        by_id[attribute_id] = spec
    return by_id


def _ancestors(value: Any, spec: Mapping[str, Any]) -> set[Any]:
    parents: dict[Any, set[Any]] = {}
    domain = set(spec["domain"])
    for edge in spec.get("parents", []):
        if not isinstance(edge, list) or len(edge) != 2:
            raise TraceOracleError(f"invalid hierarchy edge for {spec['id']!r}")
        child, parent = edge
        if child not in domain or parent not in domain:
            raise TraceOracleError(f"hierarchy edge outside domain for {spec['id']!r}")
        parents.setdefault(child, set()).add(parent)
    seen = {value}
    pending = [value]
    while pending:
        current = pending.pop()
        for parent in parents.get(current, ()):
            if parent not in seen:
                seen.add(parent)
                pending.append(parent)
    return seen


def _predicate_holds(
    predicate: Mapping[str, Any],
    event: Mapping[str, Any],
    attributes: Mapping[str, Mapping[str, Any]],
) -> bool:
    attribute_id = predicate.get("attribute_id")
    op = predicate.get("op")
    if attribute_id not in attributes:
        raise TraceOracleError(f"undeclared predicate attribute {attribute_id!r}")
    if op not in SUPPORTED_OPS:
        raise TraceOracleError(f"unsupported predicate operation {op!r}")
    spec = attributes[attribute_id]
    if attribute_id not in event:
        raise TraceOracleError(f"event omits attribute {attribute_id!r}")
    actual = event[attribute_id]
    expected = predicate.get("value")
    domain = spec["domain"]
    if actual not in domain or expected not in domain:
        raise TraceOracleError(f"value outside declared domain for {attribute_id!r}")
    if op == "eq":
        return actual == expected
    if op == "in-subtree":
        if spec["kind"] != "hierarchical":
            raise TraceOracleError("in-subtree requires a hierarchical attribute")
        return expected in _ancestors(actual, spec)
    if spec["kind"] not in {"ordinal", "integer", "real", "time"}:
        raise TraceOracleError(f"ordered operation on unordered attribute {attribute_id!r}")
    left = domain.index(actual) if spec["kind"] == "ordinal" else actual
    right = domain.index(expected) if spec["kind"] == "ordinal" else expected
    return {"lt": left < right, "le": left <= right, "gt": left > right, "ge": left >= right}[op]


def _event_matches(
    pattern: Mapping[str, Any],
    event: Mapping[str, Any],
    action_id: str,
    attributes: Mapping[str, Mapping[str, Any]],
) -> bool:
    if event.get(action_id) != pattern.get("action"):
        return False
    predicates = pattern.get("predicates", [])
    if not isinstance(predicates, list):
        raise TraceOracleError("pattern predicates must be a list")
    return all(_predicate_holds(item, event, attributes) for item in predicates)


def _admitted_values(
    pattern: Mapping[str, Any],
    attribute_id: str,
    attributes: Mapping[str, Mapping[str, Any]],
) -> set[Any]:
    spec = attributes[attribute_id]
    relevant = [item for item in pattern.get("predicates", []) if item.get("attribute_id") == attribute_id]
    return {
        value for value in spec["domain"]
        if all(_predicate_holds(item, {attribute_id: value}, attributes) for item in relevant)
    }


def validate_case(case: Mapping[str, Any]) -> None:
    """Validate the closed neutral representation before evaluating it."""
    if case.get("schema") != "trace-template-case/1.0":
        raise TraceOracleError("unsupported trace-template case schema")
    attributes = _attribute_map(case)
    action_id = case.get("action_id")
    if action_id not in attributes:
        raise TraceOracleError("action_id must identify a declared attribute")
    template = case.get("template")
    if not isinstance(template, Mapping):
        raise TraceOracleError("template must be an object")
    if template.get("family") not in {
        "insert-delete", "forbidden-transitive", "protected-state-modification"
    }:
        raise TraceOracleError("unsupported template family")
    if not isinstance(template.get("exact"), bool):
        raise TraceOracleError("template exact flag must be Boolean")
    for name in ("prerequisite", "terminal"):
        pattern = template.get(name)
        if not isinstance(pattern, Mapping):
            raise TraceOracleError(f"{name} pattern must be an object")
        if pattern.get("action") not in attributes[action_id]["domain"]:
            raise TraceOracleError(f"{name} action lies outside the action domain")
        for predicate in pattern.get("predicates", []):
            # Exercise validation using every domain value rather than trusting
            # the predicate's declared type or operator.
            _admitted_values({"predicates": [predicate]}, predicate.get("attribute_id"), attributes)
    bindings = template.get("binding_attribute_ids")
    if not isinstance(bindings, list) or not bindings:
        raise TraceOracleError("a nonempty binding tuple is required")
    if len(bindings) != len(set(bindings)) or any(item not in attributes for item in bindings):
        raise TraceOracleError("binding fields must be unique declared attributes")
    if template["exact"]:
        for attribute_id in bindings:
            prerequisite = _admitted_values(template["prerequisite"], attribute_id, attributes)
            terminal = _admitted_values(template["terminal"], attribute_id, attributes)
            if prerequisite != terminal or len(prerequisite) != 1:
                raise TraceOracleError(
                    f"exact binding field {attribute_id!r} must preserve one admitted value"
                )
    trace = case.get("trace")
    if not isinstance(trace, list):
        raise TraceOracleError("trace must be a list")
    for event in trace:
        if not isinstance(event, Mapping):
            raise TraceOracleError("trace events must be objects")
        for attribute_id, spec in attributes.items():
            if attribute_id not in event or event[attribute_id] not in spec["domain"]:
                raise TraceOracleError(f"event has no valid value for {attribute_id!r}")


def evaluate_trace(case: Mapping[str, Any], *, semantics: str = "declared") -> bool:
    """Return whether a trace is bad under declared or compiled semantics.

    ``declared`` requires the same concrete binding at both events.
    ``compiled`` models the persistent Boolean monitor: once a prerequisite
    matches, any later terminal match is bad.  Exact singleton templates make
    the two languages equal; conservative aggregation can make ``compiled`` a
    strict superset.
    """
    validate_case(case)
    if semantics not in {"declared", "compiled"}:
        raise TraceOracleError(f"unsupported semantics {semantics!r}")
    attributes = _attribute_map(case)
    action_id = case["action_id"]
    template = case["template"]
    trace = case["trace"]
    bindings = template["binding_attribute_ids"]
    for terminal_index, terminal in enumerate(trace):
        if not _event_matches(template["terminal"], terminal, action_id, attributes):
            continue
        for prerequisite in trace[:terminal_index]:
            if not _event_matches(template["prerequisite"], prerequisite, action_id, attributes):
                continue
            if semantics == "compiled" or all(
                prerequisite[key] == terminal[key] for key in bindings
            ):
                return True
    return False


def enumerate_events(case: Mapping[str, Any]) -> Iterable[dict[str, Any]]:
    """Enumerate the complete finite event domain for a validated case."""
    validate_case({**case, "trace": []})
    attributes = _attribute_map(case)
    identifiers = tuple(attributes)
    for values in product(*(attributes[key]["domain"] for key in identifiers)):
        yield dict(zip(identifiers, values))
