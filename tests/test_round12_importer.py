"""Source-semantic counterexamples and correspondence for the closed importer.

Expected values below come from integer operators and explicit truth tables,
without using the importer's function decoder or the existing raw-source oracle.
"""
from pathlib import Path
import operator
import re

import pytest
import z3

from abac_filter_verify.evaluate import policy_permits
from abac_filter_verify.graph import build_graph
from abac_filter_verify.normalize import NormalizationError, normalize_file
from abac_filter_verify.schema import AttributeKind, AttributeSchema, AttributeSpec, Side
from abac_filter_verify.smt import compile_graph


FIXTURES = Path(__file__).parent / "fixtures" / "round12_importer"
FN = "urn:oasis:names:tc:xacml:1.0:function:"
XS = "http://www.w3.org/2001/XMLSchema#"
SUBJECT = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"


def schema(kind=AttributeKind.INTEGER, domain=(-1, 0, 1)):
    return AttributeSchema((
        AttributeSpec("x", Side.USER, kind, domain),
        AttributeSpec("action", Side.ACTION, AttributeKind.CATEGORICAL, ("read",)),
    ), "action")


def literal(value="0", datatype="integer"):
    return f'<AttributeValue DataType="{XS}{datatype}">{value}</AttributeValue>'


def designator(datatype="integer"):
    return (f'<AttributeDesignator AttributeId="x" Category="{SUBJECT}" '
            f'DataType="{XS}{datatype}" MustBePresent="true"/>')


def apply(function, *operands):
    return f'<Apply FunctionId="{function}">{"".join(operands)}</Apply>'


def policy(tmp_path, body):
    path = tmp_path / "source.xml"
    path.write_text(
        '<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="p" '
        'RuleCombiningAlgId="urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:permit-overrides">'
        f'<Target/><Rule RuleId="r" Effect="Permit">{body}</Rule></Policy>',
        encoding="utf-8",
    )
    return path


def condition(expression):
    return f'<Target/><Condition>{expression}</Condition>'


def match(function, left, right):
    return (f'<Target><AnyOf><AllOf><Match MatchId="{function}">{left}{right}'
            '</Match></AllOf></AnyOf></Target>')


def assert_correspondence(path, declared_schema, expected):
    normalized = normalize_file(path, declared_schema)
    compiled = compile_graph(build_graph(normalized), declared_schema)
    for index, (value, source_permits) in enumerate(zip(declared_schema.get("x").domain, expected, strict=True)):
        request = {"x": value, "action": "read"}
        assert policy_permits(normalized, request, declared_schema) == source_permits
        solver = z3.Solver()
        encoded_value = value if declared_schema.get("x").kind is AttributeKind.INTEGER else index
        solver.add(compiled.formula(), z3.Int("attr_0_x") == encoded_value, z3.Int("attr_1_action") == 0)
        assert (solver.check() == z3.sat) == source_permits


def test_regex_source_counterexample_is_rejected():
    declared_schema = schema(AttributeKind.CATEGORICAL, ("a.*", "ab"))
    source_truth = [re.fullmatch(r"a.*", value) is not None for value in declared_schema.get("x").domain]
    flattened_truth = [value == "a.*" for value in declared_schema.get("x").domain]
    assert source_truth == [True, True]
    assert flattened_truth == [True, False]
    with pytest.raises(NormalizationError, match="unsupported predicate function.*string-regexp-match"):
        normalize_file(FIXTURES / "regexp-match.xml", declared_schema)


def test_nested_abs_source_counterexample_is_rejected():
    declared_schema = schema(domain=(-1, 1))
    # Standard one-and-only extracts the unique integer from each total singleton.
    source_truth = [abs(value) == 1 for value in declared_schema.get("x").domain]
    flattened_truth = [value == 1 for value in declared_schema.get("x").domain]
    assert source_truth == [True, True]
    assert flattened_truth == [False, True]
    with pytest.raises(NormalizationError, match="unsupported operand function.*integer-abs"):
        normalize_file(FIXTURES / "nested-abs.xml", declared_schema)


@pytest.mark.parametrize("name,source_operator", [
    ("equal", operator.eq), ("less-than", operator.lt),
    ("less-than-or-equal", operator.le), ("greater-than", operator.gt),
    ("greater-than-or-equal", operator.ge),
])
@pytest.mark.parametrize("form", ["match", "literal-first-extraction", "attribute-first-extraction", "scalar-shorthand"])
def test_integer_source_correspondence_including_operand_order(tmp_path, name, source_operator, form):
    function = FN + "integer-" + name
    extraction = apply(FN + "integer-one-and-only", designator())
    if form == "match":
        body = match(function, literal(), designator())
    elif form == "literal-first-extraction":
        body = condition(apply(function, literal(), extraction))
    elif form == "attribute-first-extraction":
        body = condition(apply(function, extraction, literal()))
    else:
        # Retained artifact scalar shorthand, under the same total-singleton profile.
        body = condition(apply(function, literal(), designator()))
    declared_schema = schema()
    expected = [source_operator(value, 0) if form == "attribute-first-extraction"
                else source_operator(0, value) for value in declared_schema.get("x").domain]
    assert_correspondence(policy(tmp_path, body), declared_schema, expected)


@pytest.mark.parametrize("connective,expected", [("and", [False, True, False]), ("or", [True, True, True])])
def test_boolean_source_composition_truth_table(tmp_path, connective, expected):
    extracted = apply(FN + "integer-one-and-only", designator())
    left = apply(FN + "integer-less-than-or-equal", extracted, literal())
    right = apply(FN + "integer-greater-than-or-equal", extracted, literal())
    assert_correspondence(policy(tmp_path, condition(apply(FN + connective, left, right))), schema(), expected)


@pytest.mark.parametrize("body,error", [
    (match(FN + "string-equal", literal(), designator()), "datatype mismatch for function"),
    (match("urn:unknown:function:integer-equal", literal(), designator()), "unsupported predicate function"),
    (match(FN + "integer-equal", literal(datatype="evil#integer"), designator(datatype="evil#integer")), "datatype mismatch"),
    (match(FN + "integer-equal", designator(), literal()), "Match requires"),
    (condition(apply(FN + "integer-equal", designator(), literal(), literal("1"))), "exactly two operands"),
    (condition(apply(FN + "integer-equal", literal(), literal("1"))), "one literal and one designator"),
    (condition(apply(FN + "integer-equal", apply(FN + "string-one-and-only", designator()), literal())), "datatype mismatch for extraction"),
    (condition(apply(FN + "integer-equal", apply(FN + "integer-one-and-only", designator(), designator()), literal())), "exactly one designator"),
    (condition(apply(FN + "integer-equal", apply(FN + "integer-one-and-only", apply(FN + "integer-abs", designator())), literal())), "exactly one designator"),
    (condition(apply("urn:unknown:function:and", apply(FN + "integer-equal", designator(), literal()))), "unsupported predicate function"),
    (condition(apply(FN + "and", apply(FN + "integer-equal", designator(), literal()))), "at least two Boolean"),
    (condition(apply(FN + "integer-equal", designator(), literal()) * 2), "Condition requires exactly one"),
    ('<Target/><Condition/>', "Condition requires exactly one"),
    (condition(apply(FN + "integer-equal", designator(), '<AttributeValue DataType="' + XS + 'integer">0<Apply FunctionId="' + FN + 'integer-abs"/></AttributeValue>')), "leaf operand"),
])
def test_unadmitted_expression_contracts_are_rejected(tmp_path, body, error):
    with pytest.raises(NormalizationError, match=error):
        normalize_file(policy(tmp_path, body), schema())


def test_retained_artifact_alias_and_string_whitespace_semantics(tmp_path):
    declared_schema = schema(AttributeKind.CATEGORICAL, (" a ", "a"))
    body = match("urn:artifact:function:string-equal", literal(" a ", "string"), designator("string"))
    assert_correspondence(policy(tmp_path, body), declared_schema, [True, False])
