#!/usr/bin/env python3
"""Create a traceable permit-only derivative of Continue with inherited targets preserved."""

from __future__ import annotations

import argparse
import hashlib
import json
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

from defusedxml.ElementTree import parse as safe_parse

from abac_filter_verify.normalize import PredicateOp, normalize_file
from abac_filter_verify.schema import infer_categorical_schema


NS = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"
PO_POLICY = "urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:permit-overrides"
PO_SET = "urn:oasis:names:tc:xacml:3.0:policy-combining-algorithm:permit-overrides"
FUNCTIONS = {
    PredicateOp.EQ: "string-equal",
    PredicateOp.LT: "integer-less-than",
    PredicateOp.LE: "integer-less-than-or-equal",
    PredicateOp.GT: "integer-greater-than",
    PredicateOp.GE: "integer-greater-than-or-equal",
    PredicateOp.IN_SUBTREE: "in-subtree",
}


def count_effects(path: Path) -> dict[str, int]:
    root = safe_parse(path).getroot()
    counts: dict[str, int] = {}
    for element in root.iter():
        if element.tag.rsplit("}", 1)[-1].lower() != "rule":
            continue
        effect = next((value for key, value in element.attrib.items() if key.rsplit("}", 1)[-1].lower() == "effect"), "Permit")
        counts[effect] = counts.get(effect, 0) + 1
    return counts


def match(attribute_id: str, value: object, operation: PredicateOp, side: str) -> str:
    function = FUNCTIONS[operation]
    category = {
        "user": "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject",
        "object": "urn:oasis:names:tc:xacml:3.0:attribute-category:resource",
        "action": "urn:oasis:names:tc:xacml:3.0:attribute-category:action",
        "environment": "urn:oasis:names:tc:xacml:3.0:attribute-category:environment",
    }[side]
    return (
        f'<Match MatchId="urn:artifact:function:{function}">'
        f'<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">{value}</AttributeValue>'
        f'<AttributeDesignator AttributeId="{attribute_id}" Category="{category}" '
        f'DataType="http://www.w3.org/2001/XMLSchema#string" '
        f'MustBePresent="false"/></Match>'
    )


def emit(policy, action_id: str) -> str:
    rules = []
    for index, rule in enumerate(policy.rules):
        predicates = "".join(match(predicate.attribute_id, predicate.value, predicate.op, predicate.side.value) for predicate in rule.predicates)
        predicates += match(action_id, rule.permission, PredicateOp.EQ, "action")
        rules.append(
            f'<Rule RuleId="unit-{index}" Effect="Permit"><Target><AnyOf><AllOf>{predicates}'
            f'</AllOf></AnyOf></Target></Rule>'
        )
    return (
        f'<?xml version="1.0" encoding="UTF-8"?><PolicySet xmlns="{NS}" '
        f'PolicySetId="{policy.id}-permit-derivative" PolicyCombiningAlgId="{PO_SET}">'
        f'<Target/><Policy PolicyId="normalized" RuleCombiningAlgId="{PO_POLICY}"><Target/>'
        f'{"".join(rules)}</Policy></PolicySet>'
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source")
    parser.add_argument("--output", default="data/continue")
    args = parser.parse_args()
    source = Path(args.source)
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    source_bytes = source.read_bytes()
    schema = infer_categorical_schema(source)
    normalized = normalize_file(
        source,
        schema,
        skip_deny=True,
        allow_combining_rewrite=True,
        allow_category_rewrite=True,
    )
    xml = emit(normalized, schema.action_id)
    xml_path = output / "continue_permit_derivative.xml"
    schema_path = output / "continue_permit_derivative.schema.json"
    xml_path.write_text(xml, encoding="utf-8")
    schema_path.write_text(json.dumps(schema.to_dict(), indent=2, sort_keys=True), encoding="utf-8")
    evaluated = normalize_file(xml_path, schema)
    source_hash = hashlib.sha256(source_bytes).hexdigest()
    output_hash = hashlib.sha256(xml.encode()).hexdigest()
    effect_counts = count_effects(source)
    audit_summary = {
        "source_rules_total": sum(effect_counts.values()),
        "source_permit_rules": effect_counts.get("Permit", 0),
        "source_deny_rules": effect_counts.get("Deny", 0),
        "distinct_source_permit_rules": len({rule.source_rule_id for rule in normalized.rules}),
        "emitted_units": len(normalized.rules),
        "evaluated_units": len(evaluated.rules),
        "permission_units": dict(sorted(Counter(str(rule.permission) for rule in normalized.rules).items())),
        "schema_attributes_by_side": dict(sorted(Counter(spec.side.value for spec in schema.attributes).items())),
        "schema_attributes_total": len(schema.attributes),
        "non_action_attributes_with_other": sum(
            spec.side.value != "action" and "__OTHER__" in spec.domain for spec in schema.attributes
        ),
        "source_sha256": source_hash,
        "output_sha256": output_hash,
    }
    manifest = {
        "audit_summary": audit_summary,
        "source_file": source.name,
        "source_sha256": source_hash,
        "output_file": xml_path.name,
        "output_sha256": output_hash,
        "source_effect_counts": effect_counts,
        "emitted_units": len(normalized.rules),
        "normalization": "all ancestor PolicySet/Policy targets, rule targets, and supported rule conditions are conjoined and DNF-expanded",
        "scope": "permit-only derivative; deny rules omitted, source combining algorithms rewritten to permit-overrides/default-deny, and inconsistent/missing source categories rewritten from the inferred attribute-side schema",
        "schema_semantics": "observed literals plus an explicit OTHER representative for each non-action attribute",
        "source_rules": [
            {
                "source_normalized_unit_id": rule.id,
                "output_rule_id": f"unit-{index}",
                "evaluated_unit_id": evaluated.rules[index].id,
                "source_path": rule.source_path,
                "source_rule_id": rule.source_rule_id,
                "branch_id": rule.branch_id,
                "permission": str(rule.permission),
            }
            for index, rule in enumerate(normalized.rules)
        ],
    }
    (output / "continue_permit_derivative.manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8"
    )
    print(f"wrote {len(normalized.rules)} units to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
