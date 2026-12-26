"""Independent evaluator for the declared strict XACML fragment.

This module deliberately imports no production ``abac_filter_verify`` code.
It parses raw XML and schema JSON directly so importer defects cannot be
shared through normalization helpers.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Mapping

from defusedxml.ElementTree import parse as safe_parse


class OracleUnsupported(ValueError):
    pass


def _tag(node: ET.Element) -> str:
    return node.tag.rsplit("}", 1)[-1].lower()


def _attr(node: ET.Element, name: str, default: str = "") -> str:
    return next((value for key, value in node.attrib.items() if key.rsplit("}", 1)[-1].lower() == name.lower()), default)


def _tail(value: str) -> str:
    return value.rsplit(":", 1)[-1].lower()


def load_schema(path: str | Path) -> dict[str, Any]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return {item["id"]: item for item in raw["attributes"]} | {"__action_id__": raw["action_id"]}


def _parse(raw: str, kind: str):
    if kind in ("integer", "ordinal"):
        try:
            return int(raw)
        except ValueError:
            return raw
    if kind == "real":
        return float(raw)
    if kind == "boolean":
        return raw.lower() == "true"
    if kind == "time":
        hours, minutes, seconds = raw.split(":")
        return int(hours) * 3600 + int(minutes) * 60 + int(float(seconds))
    return raw


def _ancestors(value, spec: dict[str, Any]) -> set:
    parents: dict[Any, set[Any]] = {}
    for child, parent in spec.get("parents", []):
        parents.setdefault(_parse(str(child), spec["kind"]), set()).add(_parse(str(parent), spec["kind"]))
    seen = {value}
    pending = [value]
    while pending:
        current = pending.pop()
        for parent in parents.get(current, ()):
            if parent not in seen:
                seen.add(parent)
                pending.append(parent)
    return seen


def _match(node: ET.Element, request: Mapping[str, Any], schema: dict[str, Any]) -> bool:
    function = _tail(_attr(node, "MatchId") or _attr(node, "FunctionId"))
    children = list(node)
    values = [item for item in node.iter() if _tag(item) == "attributevalue"]
    designators = [item for item in node.iter() if _tag(item) == "attributedesignator"]
    if len(values) != 1 or len(designators) != 1:
        raise OracleUnsupported(f"one literal/designator required for {function}")
    attribute_id = _attr(designators[0], "AttributeId")
    if attribute_id not in schema:
        raise OracleUnsupported(f"undeclared attribute {attribute_id}")
    spec = schema[attribute_id]
    literal = _parse((values[0].text or "").strip(), spec["kind"])
    actual = request[attribute_id]
    if function in ("in-subtree", "hierarchical-member"):
        return literal in _ancestors(actual, spec)
    value_first = children.index(values[0]) < children.index(designators[0])
    left, right = (literal, actual) if value_first else (actual, literal)
    if spec["kind"] == "ordinal":
        domain = [_parse(str(item), spec["kind"]) for item in spec["domain"]]
        left, right = domain.index(left), domain.index(right)
    if function.endswith("greater-than-or-equal"):
        return left >= right
    if function.endswith("less-than-or-equal"):
        return left <= right
    if function.endswith("greater-than"):
        return left > right
    if function.endswith("less-than"):
        return left < right
    if function.endswith("equal") or function.endswith("match"):
        return actual == literal
    raise OracleUnsupported(f"unsupported function {function}")


def _apply(node: ET.Element, request: Mapping[str, Any], schema: dict[str, Any]) -> bool:
    tag = _tag(node)
    if tag in ("match",):
        return _match(node, request, schema)
    if tag == "condition":
        children = list(node)
        return True if not children else _apply(children[0], request, schema)
    if tag != "apply":
        raise OracleUnsupported(f"unsupported expression {tag}")
    function = _tail(_attr(node, "FunctionId"))
    if function == "and":
        return all(_apply(child, request, schema) for child in node)
    if function == "or":
        return any(_apply(child, request, schema) for child in node)
    return _match(node, request, schema)


def _target(node: ET.Element | None, request: Mapping[str, Any], schema: dict[str, Any]) -> bool:
    if node is None or not list(node):
        return True
    any_of_nodes = [child for child in node if _tag(child) == "anyof"]
    if len(any_of_nodes) != len(list(node)):
        raise OracleUnsupported("target contains a non-AnyOf child")
    return all(
        any(all(_match(match, request, schema) for match in all_of if _tag(match) == "match") for all_of in any_of if _tag(all_of) == "allof")
        for any_of in any_of_nodes
    )


def evaluate_policy(xml_path: str | Path, schema_path: str | Path, request: Mapping[str, Any]) -> bool:
    schema = load_schema(schema_path)
    root = safe_parse(xml_path).getroot()

    def child(node, name):
        return next((item for item in node if _tag(item) == name), None)

    def walk(node: ET.Element, inherited_targets: tuple[ET.Element | None, ...]) -> bool:
        targets = inherited_targets + (child(node, "target"),)
        if not all(_target(target, request, schema) for target in targets):
            return False
        for item in node:
            tag = _tag(item)
            if tag in ("policy", "policyset") and walk(item, targets):
                return True
            if tag != "rule":
                continue
            if _attr(item, "Effect", "Permit").lower() != "permit":
                raise OracleUnsupported("deny effects are outside the strict oracle")
            if not _target(child(item, "target"), request, schema):
                continue
            condition = child(item, "condition")
            if condition is None or _apply(condition, request, schema):
                return True
        return False

    return walk(root, ())


def evaluate_graph_export(export: Mapping[str, Any], request: Mapping[str, Any], schema: Mapping[str, Any]) -> frozenset[str]:
    """Evaluate a plain JSON graph export without production graph classes."""
    conditions = {
        item["id"]: _plain_predicate(item["predicate"], request, schema)
        for item in export["conditions"]
    }
    gates = {
        item["id"]: all(conditions[key] for key in item["condition_ids"])
        for item in export["gates"]
    }
    action_id = schema["__action_id__"]
    return frozenset(
        item["id"] for item in export["rules"]
        if request[action_id] == item["permission"]
        and gates[item["user_gate_id"]]
        and gates[item["object_gate_id"]]
        and gates[item["environment_gate_id"]]
    )


def _plain_predicate(predicate: Mapping[str, Any], request: Mapping[str, Any], schema: Mapping[str, Any]) -> bool:
    attribute_id = predicate["attribute_id"]
    actual = request[attribute_id]
    value = predicate["value"]
    op = predicate["op"]
    spec = schema[attribute_id]
    if op == "eq":
        return actual == value
    if op == "in-subtree":
        return value in _ancestors(actual, spec)
    if spec["kind"] == "ordinal":
        domain = spec["domain"]
        actual, value = domain.index(actual), domain.index(value)
    return {"lt": actual < value, "le": actual <= value, "gt": actual > value, "ge": actual >= value}[op]
