"""Normalize a restricted XACML 3.0 fragment into typed conjunctive rules."""

from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from enum import StrEnum
from itertools import product
from pathlib import Path

from defusedxml.ElementTree import parse as safe_parse

from .schema import AttributeKind, AttributeSchema, Scalar, Side, XACML_NAMESPACE


class PredicateOp(StrEnum):
    EQ = "eq"
    LT = "lt"
    LE = "le"
    GT = "gt"
    GE = "ge"
    IN_SUBTREE = "in-subtree"


@dataclass(frozen=True, slots=True)
class Predicate:
    attribute_id: str
    side: Side
    kind: AttributeKind
    op: PredicateOp
    value: Scalar

    def canonical(self) -> tuple[str, str, str, str, str]:
        return (self.attribute_id, self.side.value, self.kind.value, self.op.value, str(self.value))


@dataclass(frozen=True, slots=True)
class NormalizedRule:
    id: str
    source_path: tuple[str, ...]
    source_rule_id: str
    branch_id: str
    user: tuple[Predicate, ...]
    object: tuple[Predicate, ...]
    environment: tuple[Predicate, ...]
    permission: Scalar

    @property
    def predicates(self) -> tuple[Predicate, ...]:
        return self.user + self.object + self.environment


@dataclass(frozen=True, slots=True)
class NormalizedPolicy:
    id: str
    rules: tuple[NormalizedRule, ...]


class NormalizationError(ValueError):
    pass


class DNFOverflowError(NormalizationError):
    pass


def _tag(element: ET.Element) -> str:
    return element.tag.rsplit("}", 1)[-1].lower()


def _attr(element: ET.Element, name: str, default: str = "") -> str:
    return element.attrib.get(name, default)


# Admit XACML 1.0/3.0 permit-overrides and 3.0 ordered-permit-overrides
# and deny-unless-permit. The older ordered ID uses 1.1, not 1.0, and
# is outside this closed whitelist. Each reduces to the
# disjunction of Permit children for total singleton, error-free, Permit-only
# inputs. This claims Permit membership, not equality of all XACML decisions.
RULE_COMBINING_ALGORITHMS = frozenset({
    f"urn:oasis:names:tc:xacml:{version}:rule-combining-algorithm:{name}"
    for version, name in (("1.0", "permit-overrides"), ("3.0", "permit-overrides"),
                          ("3.0", "ordered-permit-overrides"), ("3.0", "deny-unless-permit"))
})
POLICY_COMBINING_ALGORITHMS = frozenset(
    value.replace(":rule-combining-algorithm:", ":policy-combining-algorithm:")
    for value in RULE_COMBINING_ALGORITHMS
)


def _validate_document(root: ET.Element) -> None:
    """Enforce the bounded grammar over every node before DNF conversion."""
    attributes = {
        "PolicySet": ({"PolicySetId", "PolicyCombiningAlgId"}, {"Version"}),
        "Policy": ({"PolicyId", "RuleCombiningAlgId"}, {"Version"}),
        "Rule": ({"RuleId", "Effect"}, set()),
        "Match": ({"MatchId"}, set()), "Apply": ({"FunctionId"}, set()),
        "AttributeValue": ({"DataType"}, set()),
        "AttributeDesignator": ({"AttributeId", "Category", "DataType", "MustBePresent"}, set()),
        **{name: (set(), set()) for name in ("Description", "Target", "AnyOf", "AllOf", "Condition")},
    }
    children = {
        "PolicySet": {"Description", "Target", "Policy", "PolicySet"},
        "Policy": {"Description", "Target", "Rule"},
        "Rule": {"Description", "Target", "Condition"},
        "Target": {"AnyOf"}, "AnyOf": {"AllOf"}, "AllOf": {"Match"},
        "Condition": {"Apply"},
        "Match": {"AttributeValue", "AttributeDesignator"},
        "Apply": {"Apply", "AttributeValue", "AttributeDesignator"},
        "Description": set(), "AttributeValue": set(), "AttributeDesignator": set(),
    }

    def validate(node: ET.Element) -> str:
        prefix = "{" + XACML_NAMESPACE + "}"
        if not isinstance(node.tag, str) or not node.tag.startswith(prefix):
            raise NormalizationError("all elements require the exact XACML 3.0 namespace")
        name = node.tag[len(prefix):]
        if name not in attributes:
            raise NormalizationError(f"unsupported or mis-cased element {name!r}")
        required, optional = attributes[name]
        unexpected = set(node.attrib) - required - optional
        if unexpected:
            raise NormalizationError(f"unsupported {name} attributes: {sorted(unexpected)}")
        missing = [key for key in required if not node.attrib.get(key)]
        if missing:
            raise NormalizationError(f"{name} missing required attributes: {sorted(missing)}")
        for key in required & {"PolicyId", "PolicySetId", "RuleId", "AttributeId"}:
            if not node.attrib[key].strip(" \t\r\n"):
                raise NormalizationError(f"{name} requires nonempty {key}")
        if name == "AttributeDesignator" and node.attrib["MustBePresent"] not in ("true", "false", "1", "0"):
            raise NormalizationError("MustBePresent requires true, false, 1 or 0")
        if name == "Rule" and node.attrib["Effect"] != "Permit":
            if node.attrib["Effect"] == "Deny":
                raise NormalizationError(f"deny rule {node.attrib['RuleId']} is outside the permit-only fragment")
            raise NormalizationError("Effect must be exactly Permit in the permit-only fragment")
        if name in ("Policy", "PolicySet"):
            if "Version" in node.attrib and not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", node.attrib["Version"]):
                raise NormalizationError(f"invalid {name} Version")
            key, allowed = ("RuleCombiningAlgId", RULE_COMBINING_ALGORITHMS) if name == "Policy" else ("PolicyCombiningAlgId", POLICY_COMBINING_ALGORITHMS)
            if node.attrib[key] not in allowed:
                raise NormalizationError(f"unsupported combining algorithm {node.attrib[key]!r}")
        if name in ("AttributeValue", "AttributeDesignator") and list(node):
            raise NormalizationError(f"{name} must be a leaf operand")
        names = [validate(child) for child in node]
        unexpected_children = set(names) - children[name]
        if unexpected_children:
            raise NormalizationError(f"unsupported {name} children: {sorted(unexpected_children)}")
        for singleton in ("Description", "Target", "Condition"):
            if names.count(singleton) > 1:
                raise NormalizationError(f"{name} has duplicate {singleton} containers")
        if name in ("Policy", "PolicySet") and names.count("Target") != 1:
            raise NormalizationError(f"{name} requires exactly one Target")
        if name in ("AnyOf", "AllOf") and not names:
            raise NormalizationError(f"{name} requires at least one child")
        if name == "Condition" and len(names) != 1:
            raise NormalizationError("Condition requires exactly one expression")
        if name in ("AttributeValue", "AttributeDesignator") and names:
            raise NormalizationError(f"{name} must be a leaf operand")
        if name not in ("AttributeValue", "Description") and node.text and node.text.strip(" \t\r\n"):
            raise NormalizationError(f"unexpected text in {name}")
        if any(child.tail and child.tail.strip(" \t\r\n") for child in node):
            raise NormalizationError(f"unexpected mixed text in {name}")
        # Containers follow their declared order; repeated alternatives and Rule/Policy children retain source order.
        ranks = {"Description": 0, "Target": 1, "Condition": 2, "Rule": 2, "Policy": 2, "PolicySet": 2}
        if name in ("Policy", "PolicySet", "Rule") and [ranks[n] for n in names] != sorted(ranks[n] for n in names):
            raise NormalizationError(f"invalid child order in {name}")
        if name in ("Policy", "PolicySet"):
            identities = [child.attrib.get("RuleId", child.attrib.get("PolicyId", child.attrib.get("PolicySetId")))
                          for child in node if _tag(child) in ("rule", "policy", "policyset")]
            if len(identities) != len(set(identities)):
                raise NormalizationError(f"duplicate child source identities in {name}")
        return name

    if validate(root) not in ("Policy", "PolicySet"):
        raise NormalizationError("root must be Policy or PolicySet")


def _stable_id(prefix: str, value: object) -> str:
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return f"{prefix}:{hashlib.sha256(canonical.encode()).hexdigest()}"


def _cross(left: list[tuple[Predicate, ...]], right: list[tuple[Predicate, ...]], limit: int) -> list[tuple[Predicate, ...]]:
    if len(left) * len(right) > limit:
        raise DNFOverflowError(f"DNF expansion exceeds {limit} terms")
    return [tuple(sorted(set(a + b), key=Predicate.canonical)) for a, b in product(left, right)]


_FUNCTION_PREFIX = "urn:oasis:names:tc:xacml:1.0:function:"
_DATATYPES = {
    name: f"http://www.w3.org/2001/XMLSchema#{name}"
    for name in ("string", "anyURI", "integer", "double", "boolean", "time")
}
# Closed full-identifier contracts; a shared suffix never implies shared semantics.
_COMPARISONS = {
    f"{_FUNCTION_PREFIX}{datatype}-equal": (PredicateOp.EQ, {_DATATYPES[datatype]})
    for datatype in _DATATYPES
}
_COMPARISONS.update({
    f"{_FUNCTION_PREFIX}{datatype}-{name}": (op, {_DATATYPES[datatype]})
    for datatype in ("integer", "double", "time")
    for name, op in (
        ("less-than", PredicateOp.LT), ("less-than-or-equal", PredicateOp.LE),
        ("greater-than", PredicateOp.GT), ("greater-than-or-equal", PredicateOp.GE),
    )
})
# These two exact IDs belong to the retained artifact, rather than to OASIS.
_COMPARISONS.update({
    "urn:artifact:function:string-equal": (PredicateOp.EQ, {_DATATYPES["string"]}),
    "urn:example:function:in-subtree": (
        PredicateOp.IN_SUBTREE, {_DATATYPES["string"], _DATATYPES["anyURI"]},
    ),
})
_EXTRACTIONS = {
    f"{_FUNCTION_PREFIX}{datatype}-one-and-only": uri
    for datatype, uri in _DATATYPES.items()
}


def _comparison(function_id: str) -> PredicateOp:
    if function_id not in _COMPARISONS:
        raise NormalizationError(f"unsupported predicate function {function_id}")
    return _COMPARISONS[function_id][0]


def _operand(node: ET.Element, *, allow_extraction: bool) -> ET.Element:
    """Validate a leaf or typed extraction after D(P), under singleton inputs."""
    tag = _tag(node)
    if tag in ("attributevalue", "attributedesignator"):
        if list(node):
            raise NormalizationError(f"{tag} must be a leaf operand")
        return node
    if tag == "apply" and allow_extraction:
        function_id = _attr(node, "FunctionId")
        if function_id not in _EXTRACTIONS:
            raise NormalizationError(f"unsupported operand function {function_id}")
        children = list(node)
        if len(children) != 1 or _tag(children[0]) != "attributedesignator":
            raise NormalizationError(f"{function_id} requires exactly one designator")
        designator = _operand(children[0], allow_extraction=False)
        if _attr(designator, "DataType") != _EXTRACTIONS[function_id]:
            raise NormalizationError(f"datatype mismatch for extraction {function_id}")
        return designator
    raise NormalizationError(f"unsupported scalar operand {tag}")


_INVERT = {
    PredicateOp.LT: PredicateOp.GT,
    PredicateOp.LE: PredicateOp.GE,
    PredicateOp.GT: PredicateOp.LT,
    PredicateOp.GE: PredicateOp.LE,
    PredicateOp.EQ: PredicateOp.EQ,
    PredicateOp.IN_SUBTREE: PredicateOp.IN_SUBTREE,
}


def _predicate(element: ET.Element, schema: AttributeSchema, *, allow_category_rewrite: bool = False) -> Predicate:
    function_attribute = "MatchId" if _tag(element) == "match" else "FunctionId"
    function_id = _attr(element, function_attribute)
    op = _comparison(function_id)
    children = list(element)
    if len(children) != 2:
        raise NormalizationError(f"{function_id} requires exactly two operands")
    if _tag(element) == "match" and [_tag(child) for child in children] != [
        "attributevalue", "attributedesignator",
    ]:
        raise NormalizationError("Match requires a literal followed by a designator")
    operands = [_operand(child, allow_extraction=_tag(element) == "apply") for child in children]
    values = [e for e in operands if _tag(e) == "attributevalue"]
    designators = [e for e in operands if _tag(e) == "attributedesignator"]
    if len(values) != 1 or len(designators) != 1:
        raise NormalizationError(f"{function_id} must compare one literal and one designator")
    designator = designators[0]
    attribute_id = _attr(designator, "AttributeId")
    try:
        spec = schema.get(attribute_id)
    except KeyError as exc:
        raise NormalizationError(str(exc)) from exc
    value_type = _attr(values[0], "DataType")
    designator_type = _attr(designator, "DataType")
    if value_type != designator_type or value_type != spec.xacml_datatype:
        raise NormalizationError(
            f"datatype mismatch for {attribute_id}: schema={spec.kind.value}, "
            f"value={value_type}, designator={designator_type}"
        )
    if op in (PredicateOp.LT, PredicateOp.LE, PredicateOp.GT, PredicateOp.GE) and spec.kind not in (
        AttributeKind.ORDINAL, AttributeKind.INTEGER, AttributeKind.REAL, AttributeKind.TIME,
    ):
        raise NormalizationError(f"ordered predicate is invalid for {spec.kind.value} attribute {attribute_id}")
    if value_type not in _COMPARISONS[function_id][1]:
        raise NormalizationError(f"datatype mismatch for function {function_id}: {value_type}")
    if op is PredicateOp.IN_SUBTREE and spec.kind is not AttributeKind.HIERARCHICAL:
        raise NormalizationError("in-subtree requires a declared hierarchical attribute")
    category = _attr(designator, "Category")
    if category != spec.category:
        raise NormalizationError(f"category mismatch for {attribute_id}: expected {spec.category}")
    raw_literal = values[0].text or ""
    try:
        literal = spec.parse(raw_literal)
    except ValueError as exc:
        raise NormalizationError(f"invalid literal for {attribute_id}: {exc}") from exc
    if literal not in spec.domain and spec.kind not in (AttributeKind.INTEGER, AttributeKind.REAL, AttributeKind.TIME):
        raise NormalizationError(f"value {literal!r} outside domain of {attribute_id}")
    value_position = operands.index(values[0])
    designator_position = operands.index(designator)
    if value_position < designator_position and op not in (PredicateOp.EQ, PredicateOp.IN_SUBTREE):
        op = _INVERT[op]
    return Predicate(attribute_id, spec.side, spec.kind, op, literal)


def _target_dnf(
    target: ET.Element | None,
    schema: AttributeSchema,
    limit: int,
    *,
    allow_category_rewrite: bool = False,
) -> list[tuple[Predicate, ...]]:
    if target is None or not list(target):
        return [()]
    unexpected = [_tag(child) for child in target if _tag(child) != "anyof"]
    if unexpected:
        raise NormalizationError(f"unsupported target children: {unexpected}")
    result: list[tuple[Predicate, ...]] = [()]
    for any_of in (child for child in target if _tag(child) == "anyof"):
        unexpected_any = [_tag(child) for child in any_of if _tag(child) != "allof"]
        if unexpected_any:
            raise NormalizationError(f"unsupported AnyOf children: {unexpected_any}")
        alternatives = []
        for all_of in (child for child in any_of if _tag(child) == "allof"):
            unexpected_all = [_tag(child) for child in all_of if _tag(child) != "match"]
            if unexpected_all:
                raise NormalizationError(f"unsupported AllOf children: {unexpected_all}")
            alternatives.append(tuple(
                _predicate(match, schema, allow_category_rewrite=allow_category_rewrite)
                for match in all_of if _tag(match) == "match"
            ))
        if not alternatives:
            return []
        result = _cross(result, alternatives, limit)
    return result


def _condition_dnf(
    condition: ET.Element | None,
    schema: AttributeSchema,
    limit: int,
    *,
    allow_category_rewrite: bool = False,
) -> list[tuple[Predicate, ...]]:
    if condition is None:
        return [()]
    if len(list(condition)) != 1:
        raise NormalizationError("Condition requires exactly one expression")

    def convert(node: ET.Element) -> list[tuple[Predicate, ...]]:
        tag = _tag(node)
        if tag != "apply":
            raise NormalizationError(f"unsupported condition node {tag}")
        fn = _attr(node, "FunctionId")
        if fn in (_FUNCTION_PREFIX + "and", _FUNCTION_PREFIX + "or") and len(list(node)) < 2:
            raise NormalizationError(f"{fn} requires at least two Boolean expressions")
        if fn == _FUNCTION_PREFIX + "and":
            out = [()]
            for child in node:
                out = _cross(out, convert(child), limit)
            return out
        if fn == _FUNCTION_PREFIX + "or":
            out = [term for child in node for term in convert(child)]
            if len(out) > limit:
                raise DNFOverflowError(f"DNF expansion exceeds {limit} terms")
            return out
        return [(_predicate(node, schema, allow_category_rewrite=allow_category_rewrite),)]

    return convert(list(condition)[0])


def _child(element: ET.Element, name: str) -> ET.Element | None:
    return next((child for child in element if _tag(child) == name), None)


def desugar_scalar_conditions(root: ET.Element) -> ET.Element:
    """Apply the artifact-source D(P) conversion in place to a parsed tree.

    In scalar Condition comparisons, wrap each bare AttributeDesignator
    with its datatype's standard one-and-only extraction. Target Match
    designators already have bag semantics and are left untouched. Explicit
    extractions and all other syntax are unchanged and validated separately.
    Correspondence concerns D(P), not standard evaluation of original shorthand.
    """
    extraction_for_type = {datatype: fid for fid, datatype in _EXTRACTIONS.items()}
    for condition in root.iter():
        if _tag(condition) != "condition":
            continue
        for expression in list(condition.iter()):
            if _tag(expression) != "apply" or _attr(expression, "FunctionId") not in _COMPARISONS:
                continue
            for index, operand in enumerate(list(expression)):
                if _tag(operand) != "attributedesignator":
                    continue
                datatype = _attr(operand, "DataType")
                if datatype not in extraction_for_type:
                    raise NormalizationError(f"unsupported shorthand datatype {datatype}")
                extraction = ET.Element(operand.tag[:-len("AttributeDesignator")] + "Apply",
                                        {"FunctionId": extraction_for_type[datatype]})
                expression.remove(operand)
                extraction.append(operand)
                expression.insert(index, extraction)
    return root


def normalize_file(
    path: str | Path,
    schema: AttributeSchema,
    *,
    max_dnf_terms: int = 4096,
    skip_deny: bool = False,
    allow_combining_rewrite: bool = False,
    allow_category_rewrite: bool = False,
) -> NormalizedPolicy:
    if skip_deny or allow_combining_rewrite or allow_category_rewrite:
        raise NormalizationError("source rewrites are outside the enforced importer profile")
    if max_dnf_terms < 1:
        raise NormalizationError("max_dnf_terms must be positive")
    root = safe_parse(path).getroot()
    _validate_document(root)
    desugar_scalar_conditions(root)
    root_id = _attr(root, "PolicySetId") or _attr(root, "PolicyId")
    rules: list[NormalizedRule] = []

    def walk(policy: ET.Element, ancestors: list[list[tuple[Predicate, ...]]], path_ids: tuple[str, ...]) -> None:
        policy_id = _attr(policy, "PolicySetId") or _attr(policy, "PolicyId")
        current_path = path_ids + (policy_id,)
        inherited = ancestors + [_target_dnf(
            _child(policy, "target"), schema, max_dnf_terms,
            allow_category_rewrite=allow_category_rewrite,
        )]
        for element in policy:
            tag = _tag(element)
            if tag in ("policy", "policyset"):
                walk(element, inherited, current_path)
            elif tag == "rule":
                unexpected = [_tag(child) for child in element if _tag(child) not in {"description", "target", "condition"}]
                if unexpected:
                    raise NormalizationError(f"unsupported rule children: {unexpected}")
                rule_id = _attr(element, "RuleId")
                terms = [()]
                for target_terms in inherited:
                    terms = _cross(terms, target_terms, max_dnf_terms)
                terms = _cross(terms, _target_dnf(
                    _child(element, "target"), schema, max_dnf_terms,
                    allow_category_rewrite=allow_category_rewrite,
                ), max_dnf_terms)
                terms = _cross(terms, _condition_dnf(
                    _child(element, "condition"), schema, max_dnf_terms,
                    allow_category_rewrite=allow_category_rewrite,
                ), max_dnf_terms)
                source_id = _stable_id("source", [current_path, rule_id])
                unique_terms = {
                    tuple(predicate.canonical() for predicate in term): term
                    for term in terms
                }
                for canonical_term, term in sorted(unique_terms.items()):
                    actions = [p for p in term if p.side is Side.ACTION]
                    non_actions = tuple(p for p in term if p.side is not Side.ACTION)
                    permissions = _admitted_actions(actions, schema)
                    branch_id = _stable_id("branch", [source_id, canonical_term])
                    for permission in permissions:
                        rid = _stable_id("rule", [source_id, branch_id, str(permission)])
                        rules.append(NormalizedRule(
                            rid,
                            current_path,
                            rule_id,
                            branch_id,
                            tuple(p for p in non_actions if p.side is Side.USER),
                            tuple(p for p in non_actions if p.side is Side.OBJECT),
                            tuple(p for p in non_actions if p.side is Side.ENVIRONMENT),
                            permission,
                        ))

    walk(root, [], ())
    if len({r.id for r in rules}) != len(rules):
        raise NormalizationError("normalized rule ids are not unique")
    return NormalizedPolicy(root_id, tuple(rules))


def _admitted_actions(predicates: list[Predicate], schema: AttributeSchema) -> tuple[Scalar, ...]:
    action = schema.get(schema.action_id)
    allowed = set(action.domain)
    for predicate in predicates:
        if predicate.attribute_id != schema.action_id or predicate.op is not PredicateOp.EQ:
            raise NormalizationError("action constraints must be equality predicates")
        allowed &= {predicate.value}
    return tuple(value for value in action.domain if value in allowed)
