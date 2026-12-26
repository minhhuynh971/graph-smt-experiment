"""Regression and boundary controls for the enforced Round 13 source profile."""
from decimal import Decimal
import json
import operator
from xml.etree.ElementTree import ParseError

import pytest
import z3

from abac_filter_verify.evaluate import policy_permits
from abac_filter_verify.graph import build_graph
from abac_filter_verify.normalize import NormalizationError, normalize_file
from abac_filter_verify.schema import AttributeKind, AttributeSchema, AttributeSpec, Side
from abac_filter_verify.smt import compile_graph

NS = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"
XS = "http://www.w3.org/2001/XMLSchema#"
FN = "urn:oasis:names:tc:xacml:1.0:function:"
SUBJECT = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"
RULE = "urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:permit-overrides"


def declared(kind=AttributeKind.INTEGER, domain=(0, 1), **kwargs):
    return AttributeSchema((AttributeSpec("x", Side.USER, kind, domain, datatype=kwargs.get("datatype")),
                            AttributeSpec("action", Side.ACTION, AttributeKind.CATEGORICAL, ("read",))),
                           "action", kwargs.get("fixed_timezone"))


def source(value="0", datatype="integer", comparison="equal", category=SUBJECT):
    return (f'<Policy xmlns="{NS}" PolicyId="p" RuleCombiningAlgId="{RULE}"><Target/>'
            '<Rule RuleId="r" Effect="Permit"><Target><AnyOf><AllOf>'
            f'<Match MatchId="{FN}{datatype}-{comparison}"><AttributeValue DataType="{XS}{datatype}">{value}</AttributeValue>'
            f'<AttributeDesignator AttributeId="x" Category="{category}" DataType="{XS}{datatype}" MustBePresent="true"/>'
            '</Match></AllOf></AnyOf></Target></Rule></Policy>')


def xml_file(tmp_path, xml):
    path = tmp_path / "source.xml"
    path.write_text(xml, encoding="utf-8")
    return path


def json_schema(tmp_path, kind, values, **kwargs):
    path = tmp_path / "schema.json"
    path.write_text(json.dumps({"action_id": "action", **kwargs,
                               "attributes": [{"id": "x", "side": "user", "kind": kind, "domain": values},
                                              {"id": "action", "side": "action", "kind": "categorical", "domain": ["read"]}]}))
    return path


@pytest.mark.parametrize("lexical", ["12:00:00.1", "12:00:00.9", "12:00:00.0", "12:00:00Z",
                                     "12:00:00+07:00", "24:00:00", "12:60:00", "12:00:60", "1:00:00", "-01:00:00"])
def test_time_rejected_in_domains_and_out_of_domain_comparison_literals(tmp_path, lexical):
    with pytest.raises(ValueError, match="unsupported time"):
        AttributeSchema.from_json(json_schema(tmp_path, "time", [lexical], fixed_timezone="+07:00"))
    with pytest.raises(NormalizationError, match="unsupported time"):
        normalize_file(xml_file(tmp_path, source(lexical, "time", "less-than")), declared(AttributeKind.TIME, (43200,), fixed_timezone="+07:00"))


def test_time_requires_declared_fixed_timezone_and_roundtrips(tmp_path):
    with pytest.raises(ValueError, match="fixed_timezone"):
        declared(AttributeKind.TIME, (43200,))
    with pytest.raises(ValueError, match="fixed_timezone"):
        declared(AttributeKind.TIME, (43200,), fixed_timezone="Asia/Ho_Chi_Minh")
    with pytest.raises(ValueError, match="whole seconds"):
        declared(AttributeKind.TIME, (Decimal("43200.1"),), fixed_timezone="+00:00")
    spec = AttributeSchema.from_json(json_schema(tmp_path, "time", ["00:00:00", "12:00:00", "23:59:59"], fixed_timezone="+07:00"))
    assert spec.get("x").domain == (0, 43200, 86399)
    path = tmp_path / "roundtrip.json"
    path.write_text(json.dumps(spec.to_dict()))
    assert AttributeSchema.from_json(path) == spec


@pytest.mark.parametrize("lexical", ["9007199254740993", "0.1", "NaN", "INF", "-INF", "Infinity",
                                     "1e309", "1e-400", "1_0", "0x1p0", "1.0000000000000000000000000000001"])
def test_double_rounding_special_and_nonstandard_values_rejected_everywhere(tmp_path, lexical):
    with pytest.raises(ValueError, match="double"):
        AttributeSchema.from_json(json_schema(tmp_path, "real", [lexical]))
    with pytest.raises(ValueError, match="double"):
        declared(AttributeKind.REAL, (lexical,))
    with pytest.raises(NormalizationError, match="double"):
        normalize_file(xml_file(tmp_path, source(lexical, "double", "less-than")), declared(AttributeKind.REAL, (Decimal("1"),)))


@pytest.mark.parametrize("lexical", ["9007199254740992", "9007199254740994", "1.5", "-0", "+0.5E+1",
                                     str(Decimal.from_float(float.fromhex("0x0.0000000000001p-1022"))),
                                     str(Decimal.from_float(float.fromhex("0x1.fffffffffffffp+1023")))])
def test_exact_double_subset_includes_boundaries_and_subnormals(tmp_path, lexical):
    spec = AttributeSchema.from_json(json_schema(tmp_path, "real", [lexical]))
    normalized = normalize_file(xml_file(tmp_path, source(lexical, "double")), spec)
    assert policy_permits(normalized, {"x": Decimal(lexical), "action": "read"}, spec)


def test_json_numbers_are_not_rounded_before_double_domain_validation(tmp_path):
    path = json_schema(tmp_path, "real", ["9007199254740993.0"])
    path.write_text(path.read_text().replace('"9007199254740993.0"', '9007199254740993.0'))
    with pytest.raises(ValueError, match="binary64"):
        AttributeSchema.from_json(path)


@pytest.mark.parametrize("name,operation", [("equal", operator.eq), ("less-than", operator.lt),
                                          ("less-than-or-equal", operator.le), ("greater-than", operator.gt),
                                          ("greater-than-or-equal", operator.ge)])
@pytest.mark.parametrize("datatype,kind,domain,literal,literal_value", [
    ("time", AttributeKind.TIME, (43199, 43200, 43201), "12:00:00", 43200),
    ("double", AttributeKind.REAL, tuple(map(Decimal, ("9007199254740990", "9007199254740992", "9007199254740994"))), "9007199254740992", 9007199254740992.0),
])
def test_accepted_time_and_binary64_comparison_truth_sets(tmp_path, name, operation, datatype, kind, domain, literal, literal_value):
    spec = declared(kind, domain, fixed_timezone="+00:00" if kind is AttributeKind.TIME else None)
    normalized = normalize_file(xml_file(tmp_path, source(literal, datatype, name)), spec)
    compiled = compile_graph(build_graph(normalized), spec)
    for value in domain:
        source_value = float(value) if kind is AttributeKind.REAL else value
        expected = operation(literal_value, source_value)  # Match has literal first.
        assert policy_permits(normalized, {"x": value, "action": "read"}, spec) == expected
        solver = z3.Solver()
        variable = z3.Real("attr_0_x") if kind is AttributeKind.REAL else z3.Int("attr_0_x")
        solver.add(compiled.formula(), variable == (z3.RealVal(str(value)) if kind is AttributeKind.REAL else value), z3.Int("attr_1_action") == 0)
        assert (solver.check() == z3.sat) == expected


@pytest.mark.parametrize("lexical,expected", [("true", True), ("false", False), ("1", True), ("0", False), (" \t1\n", True)])
def test_boolean_exact_lexical_forms_in_schema_and_source(tmp_path, lexical, expected):
    spec = AttributeSchema.from_json(json_schema(tmp_path, "boolean", [lexical, "false" if expected else "true"]))
    assert spec.get("x").domain[0] is expected
    normalized = normalize_file(xml_file(tmp_path, source(lexical, "boolean")), spec)
    for value in (False, True):
        assert policy_permits(normalized, {"x": value, "action": "read"}, spec) == (value is expected)
    path = tmp_path / "boolean-roundtrip.json"
    path.write_text(json.dumps(spec.to_dict()))
    assert AttributeSchema.from_json(path) == spec


@pytest.mark.parametrize("lexical", ["TRUE", "False", "yes", "01", "-0", "1.0"])
def test_malformed_boolean_forms_rejected_in_schema_and_source(tmp_path, lexical):
    with pytest.raises(ValueError, match="boolean"):
        AttributeSchema.from_json(json_schema(tmp_path, "boolean", [lexical, "true"]))
    with pytest.raises(NormalizationError, match="boolean"):
        normalize_file(xml_file(tmp_path, source(lexical, "boolean")), declared(AttributeKind.BOOLEAN, (False, True)))


def test_native_json_booleans_and_uri_collapse_without_string_loss(tmp_path):
    assert AttributeSchema.from_json(json_schema(tmp_path, "boolean", [False, True])).get("x").domain == (False, True)
    uri = declared(AttributeKind.CATEGORICAL, (" \thttps://example.org/ a\nb \n", "other"), datatype="anyURI")
    assert uri.get("x").domain == ("https://example.org/ a b", "other")
    normalized = normalize_file(xml_file(tmp_path, source("\n https://example.org/ a\t b \n", "anyURI")), uri)
    assert policy_permits(normalized, {"x": "https://example.org/ a b", "action": "read"}, uri)
    strings = declared(AttributeKind.CATEGORICAL, (" a ", "a"))
    normalized = normalize_file(xml_file(tmp_path, source(" a ", "string")), strings)
    assert [policy_permits(normalized, {"x": value, "action": "read"}, strings) for value in strings.get("x").domain] == [True, False]
    assert declared(AttributeKind.CATEGORICAL, ("\u00a0a\u00a0",), datatype="anyURI").get("x").domain == ("\u00a0a\u00a0",)
    with pytest.raises(ValueError, match="duplicate"):
        declared(AttributeKind.CATEGORICAL, (" a ", "a"), datatype="anyURI")


def test_uri_schema_json_normalizes_domain_and_roundtrips(tmp_path):
    path = json_schema(tmp_path, "categorical", [" a \tb ", "other"])
    raw = json.loads(path.read_text())
    raw["attributes"][0]["datatype"] = "anyURI"
    path.write_text(json.dumps(raw))
    spec = AttributeSchema.from_json(path)
    assert spec.get("x").domain == ("a b", "other")
    path.write_text(json.dumps(spec.to_dict()))
    assert AttributeSchema.from_json(path).get("x").domain == spec.get("x").domain


@pytest.mark.parametrize("version,name", [("1.0", "permit-overrides"), ("3.0", "permit-overrides"),
                                        ("3.0", "ordered-permit-overrides"),
                                        ("3.0", "deny-unless-permit")])
def test_exact_rule_and_policy_combining_ids_are_admitted(tmp_path, version, name):
    rule_id = f"urn:oasis:names:tc:xacml:{version}:rule-combining-algorithm:{name}"
    policy_id = f"urn:oasis:names:tc:xacml:{version}:policy-combining-algorithm:{name}"
    xml = source().replace(RULE, rule_id)
    xml = f'<PolicySet xmlns="{NS}" PolicySetId="outer" PolicyCombiningAlgId="{policy_id}"><Target/>{xml}</PolicySet>'
    assert len(normalize_file(xml_file(tmp_path, xml), declared()).rules) == 1


@pytest.mark.parametrize("level", ["rule", "policy"])
def test_nonstandard_10_ordered_permit_overrides_is_rejected(tmp_path, level):
    algorithm = f"urn:oasis:names:tc:xacml:1.0:{level}-combining-algorithm:ordered-permit-overrides"
    xml = source()
    if level == "rule":
        xml = xml.replace(RULE, algorithm)
    else:
        xml = f'<PolicySet xmlns="{NS}" PolicySetId="outer" PolicyCombiningAlgId="{algorithm}"><Target/>{xml}</PolicySet>'
    with pytest.raises(NormalizationError, match="combining algorithm"):
        normalize_file(xml_file(tmp_path, xml), declared())


@pytest.mark.parametrize("algorithm", ["urn:evil:permit-overrides", "permit-overrides", RULE.upper(),
                                     RULE.replace(":rule-", ":policy-"), RULE.replace(":1.0:", ":2.0:"),
                                     "urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:deny-unless-permit"])
def test_spoofed_mismatched_or_unknown_algorithms_are_rejected(tmp_path, algorithm):
    with pytest.raises(NormalizationError, match="combining algorithm"):
        normalize_file(xml_file(tmp_path, source().replace(RULE, algorithm)), declared())


@pytest.mark.parametrize("category", ["urn:evil:subject", SUBJECT.upper(),
                                    "urn:oasis:names:tc:xacml:3.0:attribute-category:subject",
                                    "urn:oasis:names:tc:xacml:1.0:subject-category:recipient-subject",
                                    "urn:oasis:names:tc:xacml:3.0:attribute-category:resource"])
def test_exact_category_identity_rejects_aliases_and_cross_category(tmp_path, category):
    with pytest.raises(NormalizationError, match="category mismatch"):
        normalize_file(xml_file(tmp_path, source(category=category)), declared())


@pytest.mark.parametrize("issuer", ["", "authority-A", "authority-B"])
def test_issuer_distinctions_are_rejected(tmp_path, issuer):
    with pytest.raises(NormalizationError, match="Issuer"):
        normalize_file(xml_file(tmp_path, source().replace('MustBePresent="true"', f'MustBePresent="true" Issuer="{issuer}"')), declared())


def test_schema_binds_one_datatype_per_attribute(tmp_path):
    with pytest.raises(NormalizationError, match="datatype mismatch"):
        normalize_file(xml_file(tmp_path, source("a", "anyURI")), declared(AttributeKind.CATEGORICAL, ("a",)))


def test_integer_ordinal_domain_preserves_the_standard_comparison_order():
    with pytest.raises(ValueError, match="increasing integer order"):
        declared(AttributeKind.ORDINAL, (20, 10), datatype="integer")


def test_schema_cannot_declare_ignored_identity_fields(tmp_path):
    path = json_schema(tmp_path, "integer", [0, 1])
    raw = json.loads(path.read_text())
    raw["attributes"][0]["Issuer"] = "authority-A"
    path.write_text(json.dumps(raw))
    with pytest.raises(ValueError, match="unsupported schema attribute fields"):
        AttributeSchema.from_json(path)


@pytest.mark.parametrize("before,after", [
    (NS, "urn:evil:schema"), (' xmlns="' + NS + '"', ""), ("<Policy ", "<policy "),
    ("</Policy>", "</policy>"), ('PolicyId="p"', 'policyid="p"'), ('PolicyId="p"', ""),
    ('Effect="Permit"', ""), ('Effect="Permit"', 'Effect="permit"'), ('Effect="Permit"', 'Effect="Deny"'),
    ('MustBePresent="true"', 'MustBePresent="TRUE"'), ('MustBePresent="true"', ""),
    ('<Target/><Rule', '<Target/><Target/><Rule'), ('<Target/><Rule', '<Rule'),
    ('<Target><AnyOf>', '<Target/><Target><AnyOf>'), ('</Target></Rule>', '</Target><Condition/><Condition/></Rule>'),
    ('<AnyOf><AllOf>', '<AnyOf/><AnyOf><AllOf>'), ('<AllOf><Match', '<AllOf/><AllOf><Match'),
    ('</Target></Rule>', '</Target><Unknown/></Rule>'), ('PolicyId="p"', 'PolicyId="p" Unknown="x"'),
    ('<Target/><Rule', '<Description>bad<Apply FunctionId="x"/></Description><Target/><Rule'),
    ('<Target/><Rule', '<Target/>unparsed-text<Rule'),
    ('PolicyId="p"', 'PolicyId="p" Version="banana"'),
])
def test_whole_document_rejects_malformed_structure_case_namespace_and_cardinality(tmp_path, before, after):
    with pytest.raises((NormalizationError, ParseError)):
        normalize_file(xml_file(tmp_path, source().replace(before, after)), declared())


def test_root_child_categories_and_duplicate_source_identities(tmp_path):
    with pytest.raises(NormalizationError, match="root"):
        normalize_file(xml_file(tmp_path, f'<Rule xmlns="{NS}" RuleId="r" Effect="Permit"/>'), declared())
    child = source().replace('PolicyId="p"', 'PolicyId="child"')
    with pytest.raises(NormalizationError, match="Policy children"):
        normalize_file(xml_file(tmp_path, source().replace("</Policy>", child + "</Policy>")), declared())
    duplicate = source().replace("</Policy>", '<Rule RuleId="r" Effect="Permit"/></Policy>')
    with pytest.raises(NormalizationError, match="duplicate child source identities"):
        normalize_file(xml_file(tmp_path, duplicate), declared())


@pytest.mark.parametrize("flag", ["skip_deny", "allow_combining_rewrite", "allow_category_rewrite"])
def test_rewrite_flags_cannot_bypass_enforced_profile(tmp_path, flag):
    with pytest.raises(NormalizationError, match="outside the enforced importer profile"):
        normalize_file(xml_file(tmp_path, source()), declared(), **{flag: True})
