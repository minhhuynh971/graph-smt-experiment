"""Finite typed attribute schemas used by both filtering and SMT encoding."""

from __future__ import annotations

import json
import math
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from decimal import Decimal
from enum import StrEnum
from pathlib import Path

from defusedxml.ElementTree import parse as safe_parse


class Side(StrEnum):
    USER = "user"
    OBJECT = "object"
    ACTION = "action"
    ENVIRONMENT = "environment"


class AttributeKind(StrEnum):
    CATEGORICAL = "categorical"
    ORDINAL = "ordinal"
    INTEGER = "integer"
    REAL = "real"
    BOOLEAN = "boolean"
    TIME = "time"
    HIERARCHICAL = "hierarchical"


Scalar = str | int | Decimal | bool
XACML_NAMESPACE = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"
XSD_PREFIX = "http://www.w3.org/2001/XMLSchema#"
CATEGORIES = {
    Side.USER: "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject",
    **{side: f"urn:oasis:names:tc:xacml:3.0:attribute-category:{name}"
       for side, name in ((Side.OBJECT, "resource"), (Side.ACTION, "action"),
                          (Side.ENVIRONMENT, "environment"))},
}
_DOUBLE_LEXICAL = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\Z")
_TIME_LEXICAL = re.compile(r"([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])\Z")
_DATATYPE_NAMES = {
    AttributeKind.CATEGORICAL: {"string", "anyURI"},
    AttributeKind.HIERARCHICAL: {"string", "anyURI"},
    AttributeKind.ORDINAL: {"string", "integer"},
    AttributeKind.INTEGER: {"integer"}, AttributeKind.REAL: {"double"},
    AttributeKind.BOOLEAN: {"boolean"}, AttributeKind.TIME: {"time"},
}


def collapse_xml_whitespace(raw: str) -> str:
    """XML Schema collapse: only #x9, #xA, #xD and #x20 are whitespace."""
    return re.sub(r"[ \t\r\n]+", " ", raw).strip(" ")


def exact_double(raw: str) -> Decimal:
    """Admit only finite Decimal values exactly representable in binary64."""
    if not _DOUBLE_LEXICAL.fullmatch(raw):
        raise ValueError(f"unsupported double lexical value {raw!r}")
    value = Decimal(raw)
    binary = float(value)
    if not math.isfinite(binary) or Decimal.from_float(binary) != value:
        raise ValueError(f"double value {raw!r} is not exactly finite binary64-representable")
    return value


@dataclass(frozen=True, slots=True)
class AttributeSpec:
    id: str
    side: Side
    kind: AttributeKind
    domain: tuple[Scalar, ...]
    parents: tuple[tuple[Scalar, Scalar], ...] = ()
    datatype: str | None = None

    @property
    def datatype_name(self) -> str:
        if self.datatype is not None:
            return self.datatype.removeprefix(XSD_PREFIX)
        if self.kind is AttributeKind.ORDINAL and self.domain and all(type(v) is int for v in self.domain):
            return "integer"
        return {AttributeKind.REAL: "double", AttributeKind.BOOLEAN: "boolean",
                AttributeKind.TIME: "time", AttributeKind.INTEGER: "integer"}.get(self.kind, "string")

    @property
    def xacml_datatype(self) -> str:
        return XSD_PREFIX + self.datatype_name

    @property
    def category(self) -> str:
        return CATEGORIES[self.side]

    def __post_init__(self) -> None:
        if self.datatype_name not in _DATATYPE_NAMES[self.kind]:
            raise ValueError(f"unsupported schema datatype {self.datatype!r} for {self.id}")
        if self.kind is AttributeKind.REAL:
            object.__setattr__(self, "domain", tuple(exact_double(str(v)) for v in self.domain))
        elif self.kind is AttributeKind.TIME:
            if any(type(v) is not int or not 0 <= v < 86400 for v in self.domain):
                raise ValueError(f"time domain {self.id} requires integer whole seconds in [0, 86400)")
        elif self.kind is AttributeKind.BOOLEAN:
            if any(type(v) is not bool for v in self.domain):
                raise ValueError(f"boolean domain {self.id} requires parsed Boolean values")
        elif self.kind is AttributeKind.INTEGER or (self.kind is AttributeKind.ORDINAL and self.datatype_name == "integer"):
            if any(type(v) is not int for v in self.domain):
                raise ValueError(f"integer domain {self.id} requires parsed integer values")
            if self.kind is AttributeKind.ORDINAL and self.domain != tuple(sorted(self.domain)):
                raise ValueError(f"integer ordinal domain {self.id} must follow increasing integer order")
        elif self.datatype_name == "anyURI":
            if any(not isinstance(v, str) for v in self.domain):
                raise ValueError(f"anyURI domain {self.id} requires strings")
            object.__setattr__(self, "domain", tuple(collapse_xml_whitespace(v) for v in self.domain))
            object.__setattr__(self, "parents", tuple(
                (collapse_xml_whitespace(str(c)), collapse_xml_whitespace(str(p))) for c, p in self.parents
            ))
        elif self.datatype_name == "string" and any(not isinstance(v, str) for v in self.domain):
            raise ValueError(f"string domain {self.id} requires strings")

    def parse(self, raw: str) -> Scalar:
        if self.datatype_name != "string":
            raw = collapse_xml_whitespace(raw)
        if self.kind in (AttributeKind.INTEGER, AttributeKind.ORDINAL):
            if self.kind is AttributeKind.ORDINAL and self.datatype_name == "string":
                return raw
            if not re.fullmatch(r"[+-]?[0-9]+", raw):
                raise ValueError(f"invalid integer {raw!r} for {self.id}")
            return int(raw)
        if self.kind is AttributeKind.REAL:
            return exact_double(raw)
        if self.kind is AttributeKind.BOOLEAN:
            if raw not in ("true", "false", "1", "0"):
                raise ValueError(f"invalid boolean {raw!r} for {self.id}")
            return raw in ("true", "1")
        if self.kind is AttributeKind.TIME:
            match = _TIME_LEXICAL.fullmatch(raw)
            if match is None:
                raise ValueError(f"unsupported time {raw!r}: expected unzoned HH:MM:SS whole seconds")
            hours, minutes, seconds = map(int, match.groups())
            return hours * 3600 + minutes * 60 + seconds
        return raw


@dataclass(frozen=True, slots=True)
class AttributeSchema:
    attributes: tuple[AttributeSpec, ...]
    action_id: str
    fixed_timezone: str | None = None

    def __post_init__(self) -> None:
        if self.fixed_timezone is not None and not re.fullmatch(
            r"[+-](?:(?:0[0-9]|1[0-3]):[0-5][0-9]|14:00)", self.fixed_timezone
        ):
            raise ValueError("fixed_timezone must be a canonical fixed offset +/-HH:MM up to 14:00")
        if self.fixed_timezone == "-00:00":
            raise ValueError("fixed_timezone zero offset must be +00:00")
        if any(a.kind is AttributeKind.TIME for a in self.attributes) and self.fixed_timezone is None:
            raise ValueError("time schemas require a declared common fixed_timezone")
        ids = [a.id for a in self.attributes]
        if len(ids) != len(set(ids)):
            raise ValueError("attribute ids must be unique")
        if any(not a.domain for a in self.attributes):
            raise ValueError("every attribute requires a non-empty finite domain")
        action = self.get(self.action_id)
        if action.side is not Side.ACTION:
            raise ValueError("action_id must identify an action attribute")
        for spec in self.attributes:
            domain = set(spec.domain)
            if len(domain) != len(spec.domain):
                raise ValueError(f"duplicate values in domain {spec.id}")
            if spec.parents and spec.kind is not AttributeKind.HIERARCHICAL:
                raise ValueError(f"parents are only valid for hierarchical attribute {spec.id}")
            for child, parent in spec.parents:
                if child not in domain or parent not in domain:
                    raise ValueError(f"hierarchy edge outside domain {spec.id}: {child}->{parent}")
            self._assert_acyclic(spec)
            if spec.kind is AttributeKind.BOOLEAN and set(spec.domain) != {False, True}:
                raise ValueError(f"boolean domain {spec.id} must contain false and true")

    @staticmethod
    def _assert_acyclic(spec: AttributeSpec) -> None:
        parents: dict[Scalar, set[Scalar]] = {}
        for child, parent in spec.parents:
            parents.setdefault(child, set()).add(parent)

        def visit(node: Scalar, path: set[Scalar]) -> None:
            if node in path:
                raise ValueError(f"cycle in hierarchy {spec.id}")
            for parent in parents.get(node, ()):
                visit(parent, path | {node})

        for value in spec.domain:
            visit(value, set())

    def get(self, attribute_id: str) -> AttributeSpec:
        for spec in self.attributes:
            if spec.id == attribute_id:
                return spec
        raise KeyError(f"attribute {attribute_id!r} is not declared in the schema")

    def descendants(self, attribute_id: str, value: Scalar) -> frozenset[Scalar]:
        spec = self.get(attribute_id)
        children: dict[Scalar, set[Scalar]] = {}
        for child, parent in spec.parents:
            children.setdefault(parent, set()).add(child)
        out = {value}
        pending = [value]
        while pending:
            parent = pending.pop()
            for child in children.get(parent, ()):
                if child not in out:
                    out.add(child)
                    pending.append(child)
        return frozenset(out)

    @classmethod
    def from_json(cls, path: str | Path) -> "AttributeSchema":
        # Preserve JSON numeric lexemes before checking the binary64 subset:
        # json's default float decoding would already round 9007199254740993.0.
        raw = json.loads(Path(path).read_text(encoding="utf-8"), parse_float=Decimal)
        if set(raw) - {"attributes", "action_id", "fixed_timezone"}:
            raise ValueError("unsupported schema fields")
        attrs = []
        for item in raw["attributes"]:
            if set(item) - {"id", "side", "kind", "domain", "parents", "datatype"}:
                raise ValueError(f"unsupported schema attribute fields for {item.get('id')}")
            kind = AttributeKind(item["kind"])
            # A lexical prototype has no domain yet; domain validation occurs after parsing.
            datatype = item.get("datatype")
            if datatype is None and kind is AttributeKind.ORDINAL and item["domain"] and all(type(v) is int for v in item["domain"]):
                datatype = "integer"
            temp = AttributeSpec(item["id"], Side(item["side"]), kind, (), datatype=datatype)
            domain = tuple(temp.parse("true" if value is True else "false" if value is False else str(value))
                           for value in item["domain"])
            parents = tuple((temp.parse(str(c)), temp.parse(str(p))) for c, p in item.get("parents", []))
            attrs.append(AttributeSpec(item["id"], Side(item["side"]), kind, domain, parents, item.get("datatype")))
        return cls(tuple(attrs), raw["action_id"], raw.get("fixed_timezone"))

    def to_dict(self) -> dict:
        return {
            "action_id": self.action_id,
            **({"fixed_timezone": self.fixed_timezone} if self.fixed_timezone is not None else {}),
            "attributes": [
                {
                    "id": spec.id,
                    "side": spec.side.value,
                    "kind": spec.kind.value,
                    "domain": [
                        f"{value // 3600:02d}:{value // 60 % 60:02d}:{value % 60:02d}"
                        if spec.kind is AttributeKind.TIME else
                        "true" if value is True else "false" if value is False else str(value)
                        for value in spec.domain
                    ],
                    **({"datatype": spec.datatype_name} if spec.datatype is not None or (spec.kind is AttributeKind.ORDINAL and spec.datatype_name == "integer") else {}),
                    **({"parents": [[str(child), str(parent)] for child, parent in spec.parents]} if spec.parents else {}),
                }
                for spec in self.attributes
            ],
        }


def infer_categorical_schema(path: str | Path, *, action_id: str | None = None) -> AttributeSchema:
    """Build a conservative observed-literal abstraction for an equality-only corpus.

    Every non-action domain includes an explicit OTHER value so a literal seen in the
    policy is never treated as the complete real-world domain by accident.
    """
    root = safe_parse(path).getroot()
    # Inference cannot become an alternate path around document validation.
    from .normalize import _validate_document
    _validate_document(root)

    def tag(element: ET.Element) -> str:
        return element.tag.rsplit("}", 1)[-1].lower()

    def attr(element: ET.Element, name: str) -> str:
        for key, value in element.attrib.items():
            if key.rsplit("}", 1)[-1].lower() == name.lower():
                return value
        return ""

    domains: dict[str, list[str]] = {}
    sides: dict[str, Side] = {}
    datatypes: dict[str, str] = {}
    detected_action = action_id
    for expression in root.iter():
        if tag(expression) not in ("match", "apply"):
            continue
        values = [item for item in expression.iter() if tag(item) == "attributevalue"]
        designators = [item for item in expression.iter() if tag(item) == "attributedesignator"]
        if len(values) != 1 or len(designators) != 1:
            continue
        designator = designators[0]
        attribute_id = attr(designator, "AttributeId")
        datatype = attr(designator, "DataType")
        if datatype not in (XSD_PREFIX + "string", XSD_PREFIX + "anyURI") or attr(values[0], "DataType") != datatype:
            raise ValueError("categorical inference requires matching string or anyURI datatypes")
        value = values[0].text or ""
        if datatype == XSD_PREFIX + "anyURI":
            value = collapse_xml_whitespace(value)
        if not attribute_id:
            continue
        bucket = domains.setdefault(attribute_id, [])
        if value not in bucket:
            bucket.append(value)
        category = designator.attrib.get("Category", "")
        if category not in CATEGORIES.values() or "Issuer" in designator.attrib:
            raise ValueError(f"unsupported category or Issuer for {attribute_id}")
        side = next(side for side, exact in CATEGORIES.items() if exact == category)
        if side is Side.ACTION:
            detected_action = detected_action or attribute_id
        previous = sides.get(attribute_id)
        if previous is not None and previous is not side:
            raise ValueError(f"inconsistent category for {attribute_id}")
        sides[attribute_id] = side
        if attribute_id in datatypes and datatypes[attribute_id] != datatype:
            raise ValueError(f"inconsistent datatype for {attribute_id}")
        datatypes[attribute_id] = datatype
    if detected_action is None:
        raise ValueError("no action attribute found")
    attributes = []
    for attribute_id, values in sorted(domains.items()):
        domain = list(values)
        if sides[attribute_id] is not Side.ACTION:
            other = "__OTHER__"
            if other not in domain:
                domain.append(other)
        attributes.append(AttributeSpec(attribute_id, sides[attribute_id], AttributeKind.CATEGORICAL, tuple(domain),
                                        datatype=datatypes[attribute_id]))
    return AttributeSchema(tuple(attributes), detected_action)
