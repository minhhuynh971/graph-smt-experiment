from __future__ import annotations

from decimal import Decimal
from pathlib import Path

import z3

from abac_filter_verify.containment import Candidate, CandidateKind, candidate_ids, candidate_pairs
from abac_filter_verify.evaluate import enumerate_requests, policy_permits
from abac_filter_verify.graph import build_graph
from abac_filter_verify.normalize import NormalizationError, normalize_file
from abac_filter_verify.schema import AttributeKind, AttributeSchema, AttributeSpec, Side
from abac_filter_verify.smt import compile_graph
from abac_filter_verify.verify import verify_independent, verify_sequential


NS = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"
STR = "http://www.w3.org/2001/XMLSchema#string"
INT = "http://www.w3.org/2001/XMLSchema#integer"
DOUBLE = "http://www.w3.org/2001/XMLSchema#double"
EQ = "urn:oasis:names:tc:xacml:1.0:function:string-equal"
LE = "urn:oasis:names:tc:xacml:1.0:function:integer-less-than-or-equal"
GE = "urn:oasis:names:tc:xacml:1.0:function:integer-greater-than-or-equal"
DOUBLE_GE = "urn:oasis:names:tc:xacml:1.0:function:double-greater-than-or-equal"
AND = "urn:oasis:names:tc:xacml:1.0:function:and"


def schema() -> AttributeSchema:
    return AttributeSchema(
        (
            AttributeSpec("role", Side.USER, AttributeKind.CATEGORICAL, ("eng", "mgr")),
            AttributeSpec("clearance", Side.USER, AttributeKind.INTEGER, tuple(range(0, 5))),
            AttributeSpec(
                "group",
                Side.USER,
                AttributeKind.HIERARCHICAL,
                ("Staff", "Faculty", "Professor"),
                (("Faculty", "Staff"), ("Professor", "Faculty")),
            ),
            AttributeSpec("resource", Side.OBJECT, AttributeKind.CATEGORICAL, ("paper", "review")),
            AttributeSpec("action", Side.ACTION, AttributeKind.CATEGORICAL, ("read", "write")),
        ),
        "action",
    )


def match(attr: str, value: str, function: str = EQ, datatype: str = STR) -> str:
    side = "action" if attr == "action" else ("resource" if attr == "resource" else "subject")
    category = (f"urn:oasis:names:tc:xacml:3.0:attribute-category:{side}" if side != "subject"
                else "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject")
    return f"""
    <Match MatchId="{function}">
      <AttributeValue DataType="{datatype}">{value}</AttributeValue>
      <AttributeDesignator AttributeId="{attr}" Category="{category}" DataType="{datatype}" MustBePresent="false"/>
    </Match>"""


def apply(attr: str, value: str, function: str, datatype: str = INT) -> str:
    side = "action" if attr == "action" else ("resource" if attr == "resource" else "subject")
    category = (f"urn:oasis:names:tc:xacml:3.0:attribute-category:{side}" if side != "subject"
                else "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject")
    return f"""
    <Apply FunctionId="{function}">
      <AttributeValue DataType="{datatype}">{value}</AttributeValue>
      <AttributeDesignator AttributeId="{attr}" Category="{category}" DataType="{datatype}" MustBePresent="false"/>
    </Apply>"""


def target(*matches: str) -> str:
    return f"<Target><AnyOf><AllOf>{''.join(matches)}</AllOf></AnyOf></Target>"


def policy_xml(rules: str, outer_target: str = "<Target/>") -> str:
    return f"""<?xml version="1.0"?>
    <PolicySet xmlns="{NS}" PolicySetId="root"
      PolicyCombiningAlgId="urn:oasis:names:tc:xacml:3.0:policy-combining-algorithm:permit-overrides">
      {outer_target}
      <Policy PolicyId="inner"
        RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:permit-overrides">
        <Target/>{rules}
      </Policy>
    </PolicySet>"""


def rule(rule_id: str, matches: tuple[str, ...], condition: str = "") -> str:
    return f"""<Rule RuleId="{rule_id}" Effect="Permit">
      {target(*matches)}{condition}
    </Rule>"""


def write(tmp_path: Path, xml: str) -> Path:
    path = tmp_path / "policy.xml"
    path.write_text(xml, encoding="utf-8")
    return path


def test_ancestor_target_and_condition_are_conjoined(tmp_path: Path):
    condition = f"<Condition><Apply FunctionId=\"{AND}\">{apply('clearance', '1', LE)}{apply('clearance', '3', GE)}</Apply></Condition>"
    xml = policy_xml(
        rule("r1", (match("role", "eng"), match("action", "read")), condition),
        target(match("resource", "paper")),
    )
    normalized = normalize_file(write(tmp_path, xml), schema())
    assert len(normalized.rules) == 1
    item = normalized.rules[0]
    assert {predicate.attribute_id for predicate in item.predicates} == {"role", "resource", "clearance"}
    assert item.permission == "read"
    assert {predicate.op.value for predicate in item.user if predicate.attribute_id == "clearance"} == {"ge", "le"}


def test_graph_preserves_parallel_duplicate_rules(tmp_path: Path):
    common = (match("role", "eng"), match("action", "read"))
    normalized = normalize_file(write(tmp_path, policy_xml(rule("r1", common) + rule("r2", common))), schema())
    graph = build_graph(normalized)
    compiled = compile_graph(graph, schema())
    assert len(graph.rules) == 2
    assert len({edge.id for edge in graph.rules}) == 2
    assert len(compiled.rules) == 2
    independent = verify_independent(compiled)
    assert all(result.redundant for result in independent)
    sequential = verify_sequential(compiled)
    assert len(sequential.removed_ids) == 1
    assert len(sequential.retained_ids) == 1
    assert sequential.final_equivalent


def test_range_containment_is_oriented_and_verified(tmp_path: Path):
    broad = rule("broad", (match("action", "read"), match("clearance", "1", LE, INT)))
    narrow = rule("narrow", (match("action", "read"), match("clearance", "3", LE, INT)))
    normalized = normalize_file(write(tmp_path, policy_xml(broad + narrow)), schema())
    by_source = {item.source_rule_id: item for item in normalized.rules}
    candidates = candidate_pairs(normalized, schema())
    assert candidates == (Candidate(by_source["narrow"].id, by_source["broad"].id, CandidateKind.STRICT),)
    compiled = compile_graph(build_graph(normalized), schema())
    verdict = verify_independent(compiled, (by_source["narrow"].id,))[0]
    assert verdict.status == "unsat"
    broad_verdict = verify_independent(compiled, (by_source["broad"].id,))[0]
    assert broad_verdict.status == "sat"


def test_finite_real_domain_containment_is_oriented_and_verified(tmp_path: Path):
    real_schema = AttributeSchema(
        (
            AttributeSpec("risk", Side.USER, AttributeKind.REAL, (Decimal("0.0"), Decimal("0.5"), Decimal("1.0"))),
            AttributeSpec("action", Side.ACTION, AttributeKind.CATEGORICAL, ("read",)),
        ),
        "action",
    )
    broad = rule("broad", (match("action", "read"), match("risk", "1.0", DOUBLE_GE, DOUBLE)))
    narrow = rule("narrow", (match("action", "read"), match("risk", "0.5", DOUBLE_GE, DOUBLE)))
    normalized = normalize_file(write(tmp_path, policy_xml(broad + narrow)), real_schema)
    by_source = {item.source_rule_id: item for item in normalized.rules}
    candidates = candidate_pairs(normalized, real_schema)
    assert candidates == (Candidate(by_source["narrow"].id, by_source["broad"].id, CandidateKind.STRICT),)
    compiled = compile_graph(build_graph(normalized), real_schema)
    assert verify_independent(compiled, (by_source["narrow"].id,))[0].status == "unsat"
    assert verify_independent(compiled, (by_source["broad"].id,))[0].status == "sat"


def test_environment_gate_is_preserved_in_graph_and_smt(tmp_path: Path):
    env_schema = AttributeSchema(
        (
            AttributeSpec("shift", Side.ENVIRONMENT, AttributeKind.CATEGORICAL, ("day", "night")),
            AttributeSpec("action", Side.ACTION, AttributeKind.CATEGORICAL, ("read", "write")),
        ),
        "action",
    )
    env_match = f"""
    <Match MatchId="{EQ}">
      <AttributeValue DataType="{STR}">night</AttributeValue>
      <AttributeDesignator AttributeId="shift" Category="urn:oasis:names:tc:xacml:3.0:attribute-category:environment" DataType="{STR}" MustBePresent="false"/>
    </Match>"""
    normalized = normalize_file(write(tmp_path, policy_xml(rule("night-read", (env_match, match("action", "read"))))), env_schema)
    graph = build_graph(normalized)
    env_gates = [gate for gate in graph.gates if gate.side is Side.ENVIRONMENT]
    assert [gate.threshold for gate in env_gates] == [1]
    compiled = compile_graph(graph, env_schema)
    variables = {spec.id: z3.Int(f"attr_{index}_{spec.id}") for index, spec in enumerate(env_schema.attributes)}
    indexes = {spec.id: {value: index for index, value in enumerate(spec.domain)} for spec in env_schema.attributes}
    for request in enumerate_requests(env_schema):
        solver = z3.Solver()
        solver.add(compiled.formula())
        solver.add(*(variables[attr] == indexes[attr][value] for attr, value in request.items()))
        assert (solver.check() == z3.sat) == policy_permits(normalized, request, env_schema)


def test_hierarchy_containment_uses_descendant_closure(tmp_path: Path):
    hierarchy = "urn:example:function:in-subtree"
    broad = rule("broad", (match("action", "read"), match("group", "Staff", hierarchy)))
    narrow = rule("narrow", (match("action", "read"), match("group", "Faculty", hierarchy)))
    normalized = normalize_file(write(tmp_path, policy_xml(broad + narrow)), schema())
    candidates = candidate_pairs(normalized, schema())
    assert len(candidates) == 1
    assert candidates[0].kind is CandidateKind.STRICT
    compiled = compile_graph(build_graph(normalized), schema())
    assert verify_independent(compiled, (candidates[0].narrow_id,))[0].redundant


def test_empty_gates_are_true(tmp_path: Path):
    xml = policy_xml(rule("all-read", (match("action", "read"),)))
    normalized = normalize_file(write(tmp_path, xml), schema())
    graph = build_graph(normalized)
    assert sorted(gate.threshold for gate in graph.gates) == [0, 0, 0]
    compiled = compile_graph(graph, schema())
    solver = z3.Solver()
    solver.add(compiled.formula())
    assert solver.check() == z3.sat


def test_deny_is_rejected_instead_of_silently_dropped(tmp_path: Path):
    xml = policy_xml(rule("r1", (match("action", "read"),)).replace('Effect="Permit"', 'Effect="Deny"'))
    try:
        normalize_file(write(tmp_path, xml), schema())
    except NormalizationError as error:
        assert "outside the permit-only fragment" in str(error)
    else:
        raise AssertionError("deny rule should be rejected")


def test_candidate_ids_deduplicate_multiple_broad_witnesses(tmp_path: Path):
    b1 = rule("b1", (match("action", "read"),))
    b2 = rule("b2", (match("role", "eng"), match("action", "read")))
    narrow = rule("n", (match("role", "eng"), match("resource", "paper"), match("action", "read")))
    normalized = normalize_file(write(tmp_path, policy_xml(b1 + b2 + narrow)), schema())
    ids = candidate_ids(normalized, schema())
    assert len(ids) == 2


def test_empty_candidate_sequence_runs_no_removal_queries(tmp_path: Path):
    normalized = normalize_file(write(tmp_path, policy_xml(rule("only", (match("action", "read"),)))), schema())
    compiled = compile_graph(build_graph(normalized), schema())
    result = verify_sequential(compiled, ())
    assert result.results == ()
    assert result.removed_ids == ()
    assert len(result.retained_ids) == 1
    assert result.final_equivalent


def test_graph_candidate_filter_matches_normalized_filter(tmp_path: Path):
    broad = rule("broad", (match("action", "read"),))
    narrow = rule("narrow", (match("role", "eng"), match("action", "read")))
    normalized = normalize_file(write(tmp_path, policy_xml(broad + narrow)), schema())
    assert candidate_ids(build_graph(normalized), schema()) == candidate_ids(normalized, schema())


def test_smt_matches_independent_finite_semantics(tmp_path: Path):
    hierarchy = "urn:example:function:in-subtree"
    rules = (
        rule("range", (match("action", "read"), match("clearance", "2", LE, INT)))
        + rule("hierarchy", (match("action", "write"), match("group", "Faculty", hierarchy)))
        + rule("categorical", (match("action", "read"), match("role", "mgr"), match("resource", "review")))
    )
    normalized = normalize_file(write(tmp_path, policy_xml(rules)), schema())
    compiled = compile_graph(build_graph(normalized), schema())
    variables = {
        spec.id: z3.Int(f"attr_{index}_{spec.id}")
        for index, spec in enumerate(schema().attributes)
    }
    indexes = {spec.id: {value: index for index, value in enumerate(spec.domain)} for spec in schema().attributes}
    for request in enumerate_requests(schema()):
        solver = z3.Solver()
        solver.add(compiled.formula())
        solver.add(*(variables[attr] == indexes[attr][value] for attr, value in request.items()))
        assert (solver.check() == z3.sat) == policy_permits(normalized, request, schema())


def test_branch_ids_are_stable_under_or_reordering(tmp_path: Path):
    first = f"""<?xml version="1.0"?><Policy xmlns="{NS}" PolicyId="p"
      RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:permit-overrides">
      <Target/><Rule RuleId="r" Effect="Permit"><Target><AnyOf>
      <AllOf>{match('role', 'eng')}{match('action', 'read')}</AllOf>
      <AllOf>{match('role', 'mgr')}{match('action', 'read')}</AllOf>
      </AnyOf></Target></Rule></Policy>"""
    second = first.replace(
        f"<AllOf>{match('role', 'eng')}{match('action', 'read')}</AllOf>\n      <AllOf>{match('role', 'mgr')}{match('action', 'read')}</AllOf>",
        f"<AllOf>{match('role', 'mgr')}{match('action', 'read')}</AllOf>\n      <AllOf>{match('role', 'eng')}{match('action', 'read')}</AllOf>",
    )
    first_path = tmp_path / "first.xml"
    second_path = tmp_path / "second.xml"
    first_path.write_text(first, encoding="utf-8")
    second_path.write_text(second, encoding="utf-8")
    first_ids = {rule.id for rule in normalize_file(first_path, schema()).rules}
    second_ids = {rule.id for rule in normalize_file(second_path, schema()).rules}
    assert first_ids == second_ids


def test_unsatisfiable_narrow_rule_is_covered(tmp_path: Path):
    impossible_condition = (
        f"<Condition><Apply FunctionId=\"{AND}\">"
        f"{apply('clearance', '3', LE)}{apply('clearance', '1', GE)}"
        f"</Apply></Condition>"
    )
    broad = rule("broad", (match("role", "mgr"), match("action", "read")))
    impossible = rule("impossible", (match("role", "eng"), match("action", "read")), impossible_condition)
    normalized = normalize_file(write(tmp_path, policy_xml(broad + impossible)), schema())
    by_source = {item.source_rule_id: item for item in normalized.rules}
    candidates = candidate_pairs(normalized, schema())
    assert candidates == (Candidate(by_source["impossible"].id, by_source["broad"].id, CandidateKind.STRICT),)
    compiled = compile_graph(build_graph(normalized), schema())
    assert verify_independent(compiled, (by_source["impossible"].id,))[0].redundant


def test_unsupported_combining_algorithm_is_rejected(tmp_path: Path):
    xml = policy_xml(rule("r", (match("action", "read"),))).replace(
        "policy-combining-algorithm:permit-overrides",
        "policy-combining-algorithm:only-one-applicable",
    )
    try:
        normalize_file(write(tmp_path, xml), schema())
    except NormalizationError as error:
        assert "unsupported combining algorithm" in str(error)
    else:
        raise AssertionError("unsupported combining algorithm should be rejected")


def test_ordered_comparison_on_categorical_attribute_is_rejected(tmp_path: Path):
    xml = policy_xml(rule("r", (match("role", "eng", LE), match("action", "read"))))
    try:
        normalize_file(write(tmp_path, xml), schema())
    except NormalizationError as error:
        assert "ordered predicate is invalid" in str(error)
    else:
        raise AssertionError("categorical ordering should be rejected")


def test_xacml_datatype_mismatch_is_rejected(tmp_path: Path):
    xml = policy_xml(rule("r", (match("clearance", "1", EQ, STR), match("action", "read"))))
    try:
        normalize_file(write(tmp_path, xml), schema())
    except NormalizationError as error:
        assert "datatype mismatch" in str(error)
    else:
        raise AssertionError("datatype mismatch should be rejected")
