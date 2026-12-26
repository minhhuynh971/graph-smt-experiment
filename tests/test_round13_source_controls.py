"""Targeted source assurance against hand-specified complete finite truth sets.

The expectation is controls.json, authored without importing production code.
Neither normalize_file nor another raw-source extractor supplies the oracle.
"""
from decimal import Decimal
from itertools import product
import json
from pathlib import Path
import xml.etree.ElementTree as ET

import pytest
import z3

from abac_filter_verify.graph import build_graph
from abac_filter_verify.normalize import normalize_file
from abac_filter_verify.oracles import graph_rule_ids
from abac_filter_verify.schema import AttributeKind, AttributeSchema
from abac_filter_verify.smt import SMTContext, compile_graph

FIXTURES = Path(__file__).parent / 'fixtures' / 'round13_source_controls'
CONTROLS = json.loads((FIXTURES / 'controls.json').read_text(encoding='utf-8'))


@pytest.mark.parametrize('case', CONTROLS['accepted'], ids=lambda case: case['id'])
def test_complete_source_matches_hand_specified_truth_set(case):
    schema = AttributeSchema.from_json(FIXTURES / case['schema'])
    raw_schema = json.loads((FIXTURES / case['schema']).read_text(encoding='utf-8'))
    assert [spec.id for spec in schema.attributes] == [item['id'] for item in raw_schema['attributes']]
    # Exact parsed domains are independently specified, so faulty schema coercion
    # cannot make an index-based truth set agree with an altered request universe.
    expected_domains = tuple(
        tuple(Decimal(value) if spec.kind is AttributeKind.REAL else value for value in domain)
        for spec, domain in zip(schema.attributes, case['expected_domains'], strict=True)
    )
    assert tuple(spec.domain for spec in schema.attributes) == expected_domains
    assert tuple(tuple(type(v) for v in spec.domain) for spec in schema.attributes) == tuple(
        tuple(type(v) for v in domain) for domain in expected_domains
    )
    policy = normalize_file(FIXTURES / case['xml'], schema)
    graph = build_graph(policy)
    compiled = compile_graph(graph, schema)
    context = SMTContext(schema)
    expected = {tuple(indices) for indices in case['permit_indices']}
    all_indices = tuple(product(*(range(len(domain)) for domain in expected_domains)))
    assert expected <= set(all_indices)
    graph_permitted = set()
    smt_permitted = set()
    expected_identities = case.get('expected_source_identities')
    if expected_identities:
        identities = {rule.source_path + (rule.source_rule_id,) for rule in policy.rules}
        assert identities == {tuple(identity) for identity in expected_identities}
        assert len(policy.rules) == len(graph.rules) == len(compiled.rules) == 3
        assert len({edge.id for edge in graph.rules}) == 3
        assert len({(edge.user_gate_id, edge.object_gate_id, edge.environment_gate_id, edge.permission)
                    for edge in graph.rules}) == 1
    solver = z3.Solver()
    solver.add(compiled.formula())
    for indices in all_indices:
        request = {spec.id: domain[index] for spec, domain, index in
                   zip(schema.attributes, expected_domains, indices, strict=True)}
        applicable_ids = graph_rule_ids(graph, request, schema)
        if applicable_ids:
            graph_permitted.add(indices)
        solver.push()
        solver.add(*(context.variables[aid] == context.value(aid, value)
                     for aid, value in request.items()))
        result = solver.check()
        assert result in (z3.sat, z3.unsat), (case['id'], indices, result)
        if result == z3.sat:
            smt_permitted.add(indices)
        solver.pop()
        if expected_identities:
            assert len(applicable_ids) == (case['expected_applicable_occurrences'] if indices in expected else 0)
            # Individual rule formulas preserve each occurrence, beyond a union
            # decision that would mask loss of duplicate identities.
            for compiled_rule in compiled.rules:
                individual = z3.Solver()
                individual.add(compiled.domain_constraint, compiled_rule.formula)
                individual.add(*(context.variables[aid] == context.value(aid, value)
                                 for aid, value in request.items()))
                assert (individual.check() == z3.sat) == (indices in expected)
    assert graph_permitted == expected, case['rationale']
    assert smt_permitted == expected, case['rationale']


@pytest.mark.parametrize('case', CONTROLS['rejected_xml'], ids=lambda case: case['id'])
def test_complete_source_rejects_declared_profile_violation(case):
    path = FIXTURES / case['xml']
    ET.parse(path)  # Each negative is a complete, well-formed XML document.
    schema = AttributeSchema.from_json(FIXTURES / case['schema'])
    with pytest.raises(ValueError):
        normalize_file(path, schema)


@pytest.mark.parametrize('case', CONTROLS['rejected_schema'], ids=lambda case: case['id'])
def test_schema_rejects_declared_profile_violation(case):
    with pytest.raises(ValueError):
        AttributeSchema.from_json(FIXTURES / case['schema'])
