"""Bounded source/graph/SMT and repair validation for the new generator profile.

The XML evaluator and finite truth sets below do not use the framework importer
or its predicate evaluator. They cover this generator's conjunctive grammar,
not unrestricted XACML. The framework itself is imported without modification.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, is_dataclass
from enum import Enum
import hashlib
import itertools
import json
from pathlib import Path
import sys
import time
import traceback

from defusedxml import ElementTree as ET

NS = 'urn:oasis:names:tc:xacml:3.0:core:schema:wd-17'
FN = 'urn:oasis:names:tc:xacml:1.0:function:'
DT = 'http://www.w3.org/2001/XMLSchema#'
COMPARISONS = {
    FN + 'string-equal': ('eq', 'string'),
    FN + 'integer-equal': ('eq', 'integer'),
    FN + 'integer-less-than-or-equal': ('le', 'integer'),
    FN + 'integer-greater-than-or-equal': ('ge', 'integer'),
}

def jsonable(value):
    if is_dataclass(value):
        return jsonable(asdict(value))
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [jsonable(v) for v in value]
    if isinstance(value, Path):
        return str(value)
    return value

def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(json.dumps(jsonable(value), indent=2, sort_keys=True) + '\n')
    temporary.replace(path)

def load(path):
    return json.loads(Path(path).read_text())

def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def require(condition, message):
    if not condition:
        raise AssertionError(message)

def holds(op, actual, value):
    if op == 'eq': return actual == value
    if op == 'le': return actual <= value
    if op == 'ge': return actual >= value
    if op == 'lt': return actual < value
    if op == 'gt': return actual > value
    raise ValueError(f'unsupported comparison: {op}')

class FiniteSpace:
    def __init__(self, schema):
        self.specs = {s['id']: s for s in schema['attributes']}
        self.ids = tuple(self.specs)
        self.domains = {k: tuple(s['domain']) for k, s in self.specs.items()}
        self.positions = {k: {v: i for i, v in enumerate(d)} for k, d in self.domains.items()}
        require(all(d for d in self.domains.values()), 'empty domain')
        require(all(len(d) == len(set(d)) for d in self.domains.values()), 'duplicate domain value')
        self.strides = {}
        self.size = 1
        for k in reversed(self.ids):
            self.strides[k] = self.size
            self.size *= len(self.domains[k])

    def region(self, atoms=()):
        region = {k: set(d) for k, d in self.domains.items()}
        for atom in atoms:
            k = atom['attribute_id']
            region[k] = {v for v in region[k] if holds(atom['op'], v, atom['value'])}
        return {k: frozenset(v) for k, v in region.items()}

    def members(self, region):
        choices = [[self.positions[k][v] * self.strides[k] for v in self.domains[k] if v in region[k]] for k in self.ids]
        return frozenset(sum(values) for values in itertools.product(*choices))

    def index(self, request):
        require(set(request) == set(self.ids), 'decision input must provide every declared attribute exactly once')
        return sum(self.positions[k][request[k]] * self.strides[k] for k in self.ids)

    def decode(self, index):
        return {k: self.domains[k][index // self.strides[k] % len(self.domains[k])] for k in self.ids}

    def formula(self, region, context, z3):
        # This encoding is built from the separately parsed finite source region.
        return z3.And(*(z3.Or(*(context.variables[k] == context.value(k, v) for v in self.domains[k] if v in region[k]))
                        for k in self.ids if region[k] != frozenset(self.domains[k])))

def tag(node):
    require(node.tag.startswith('{' + NS + '}'), 'wrong XML namespace')
    return node.tag.split('}', 1)[1]

def source_regions(xml, space):
    """Separate strict evaluator for the generator's conjunctive XML grammar."""
    root = ET.parse(xml).getroot()
    result = {}

    def operand(node, extraction=False):
        name = tag(node)
        if name == 'Apply' and extraction:
            children = list(node)
            require(len(children) == 1, 'bad one-and-only arity')
            kind, value, datatype = operand(children[0])
            require(kind == 'attribute' and node.get('FunctionId') == FN + datatype + '-one-and-only', 'bad extraction')
            return kind, value, datatype
        require(not list(node), 'non-leaf operand')
        datatype = node.get('DataType')
        require(datatype in (DT + 'integer', DT + 'string'), 'unsupported source datatype')
        datatype = datatype[len(DT):]
        if name == 'AttributeValue':
            text = node.text or ''
            return 'literal', int(text) if datatype == 'integer' else text, datatype
        require(name == 'AttributeDesignator', 'unexpected operand')
        k = node.get('AttributeId'); require(k in space.specs, 'undeclared attribute')
        side = space.specs[k]['side']
        category = {'user': 'urn:oasis:names:tc:xacml:1.0:subject-category:access-subject',
                    'object': 'urn:oasis:names:tc:xacml:3.0:attribute-category:resource',
                    'action': 'urn:oasis:names:tc:xacml:3.0:attribute-category:action',
                    'environment': 'urn:oasis:names:tc:xacml:3.0:attribute-category:environment'}[side]
        require(node.get('Category') == category and node.get('MustBePresent') == 'true', 'wrong designator profile')
        require(datatype == ('integer' if space.specs[k]['kind'] == 'integer' else 'string'), 'datatype mismatch')
        return 'attribute', k, datatype

    def atom(node):
        identifier = node.get('MatchId') if tag(node) == 'Match' else node.get('FunctionId')
        require(identifier in COMPARISONS, 'unsupported source function')
        op, datatype = COMPARISONS[identifier]
        children = list(node); require(len(children) == 2, 'comparison arity')
        a, b = (operand(child, extraction=True) for child in children)
        require(a[2] == b[2] == datatype, 'comparison datatype mismatch')
        if tag(node) == 'Match': require(a[0] == 'literal' and b[0] == 'attribute', 'Match order')
        require({a[0], b[0]} == {'literal', 'attribute'}, 'attribute/literal comparison required')
        if a[0] == 'literal':
            op = {'eq': 'eq', 'le': 'ge', 'ge': 'le'}[op]
            a, b = b, a
        return {'attribute_id': a[1], 'op': op, 'value': b[1]}

    def target(node):
        if node is None: return []
        children = list(node)
        if not children: return []
        require(len(children) == 1 and tag(children[0]) == 'AnyOf', 'profile needs one conjunctive target branch')
        alternatives = list(children[0]); require(len(alternatives) == 1 and tag(alternatives[0]) == 'AllOf', 'profile AllOf structure')
        return [atom(n) for n in alternatives[0]]

    def condition(node):
        if node is None: return []
        if tag(node) == 'Condition':
            require(len(node) == 1, 'Condition arity'); return condition(node[0])
        require(tag(node) == 'Apply', 'Condition expression')
        if node.get('FunctionId') == FN + 'and':
            require(len(node) >= 2, 'AND arity')
            return [a for child in node for a in condition(child)]
        return [atom(node)]

    def walk(node, ancestors):
        name = tag(node)
        require(name in ('PolicySet', 'Policy'), 'bad policy container')
        combine = node.get('PolicyCombiningAlgId') if name == 'PolicySet' else node.get('RuleCombiningAlgId')
        suffix = 'policy' if name == 'PolicySet' else 'rule'
        require(combine == 'urn:oasis:names:tc:xacml:1.0:' + suffix + '-combining-algorithm:permit-overrides', 'combining mismatch')
        own_targets = [c for c in node if tag(c) == 'Target']; require(len(own_targets) == 1, 'container Target count')
        inherited = ancestors + target(own_targets[0])
        for child in node:
            kind = tag(child)
            if kind in ('PolicySet', 'Policy'): walk(child, inherited)
            elif kind == 'Rule':
                rid = child.get('RuleId'); require(rid and rid not in result, 'duplicate source rule identity')
                require(child.get('Effect') == 'Permit', 'non-Permit source rule')
                targets = [c for c in child if tag(c) == 'Target']; conditions = [c for c in child if tag(c) == 'Condition']
                require(len(targets) == 1 and len(conditions) <= 1, 'rule container counts')
                require(all(tag(c) in ('Target', 'Condition', 'Description') for c in child), 'unsupported rule element')
                atoms = inherited + target(targets[0]) + condition(conditions[0] if conditions else None)
                result[rid] = space.region(atoms)
            else: require(kind in ('Target', 'Description'), 'unsupported container element')
    walk(root, [])
    return result

def model_regions(model, space):
    return {r['source_rule_id']: space.region([
        {'attribute_id': 'subject', 'op': 'eq', 'value': r['subject']},
        {'attribute_id': 'resource', 'op': 'eq', 'value': r['resource']},
        {'attribute_id': 'action', 'op': 'eq', 'value': r['action']}, *r['atoms']]) for r in model['rules']}

def graph_regions(graph, space):
    conditions = {n.id: n.predicate for n in graph.conditions}
    gates = {n.id: n for n in graph.gates}
    result = {}
    for edge in graph.rules:
        atoms = [{'attribute_id': 'action', 'op': 'eq', 'value': edge.permission}]
        for gate_id in (edge.user_gate_id, edge.object_gate_id, edge.environment_gate_id):
            for condition_id in gates[gate_id].condition_ids:
                p = conditions[condition_id]
                atoms.append({'attribute_id': p.attribute_id, 'op': p.op.value, 'value': p.value})
        result[edge.id] = space.region(atoms)
    return result

def motif_checks(model, regions, space):
    receipts = []
    for motif in model['motifs']:
        if motif['type'] == 'duplicate':
            a, b = motif['anchor'], motif['copy']
            require(regions[a] == regions[b], 'duplicate differs')
            receipts.append({'type': 'duplicate', 'ids': [a, b], 'equal': True})
        elif motif['type'] == 'subset':
            a, b = motif['anchor'], motif['child']
            require(all(regions[b][k] <= regions[a][k] for k in space.ids), 'subset not contained')
            require(any(regions[b][k] < regions[a][k] for k in space.ids), 'subset not strict')
            receipts.append({'type': 'subset', 'ids': [a, b], 'strict': True})
        else:
            a, b = motif['peers']; c = motif['child']
            left, right, candidate = (space.members(regions[x]) for x in (a, b, c))
            require(candidate <= left | right and not candidate <= left and not candidate <= right, 'union-only coverage missing')
            require(left - candidate - right and right - candidate - left, 'covering peers lack private witnesses')
            receipts.append({'type': 'union', 'ids': [a, b, c], 'union_only': True,
                             'level_truth_table': {str(v): [v in regions[x]['level'] for x in (a, b, c)] for v in space.domains['level']}})
    return receipts

def check_unsat(z3, formula, timeout):
    solver = z3.Solver(); solver.set(timeout=timeout); solver.add(formula)
    verdict = solver.check()
    if verdict != z3.unsat:
        detail = solver.reason_unknown() if verdict == z3.unknown else solver.model()
        raise AssertionError(f'expected unsat, got {verdict}: {detail}')
    return str(verdict)

def pattern_matches(pattern, request):
    return request['action'] == pattern['action'] and all(holds(a['op'], request[a['attribute_id']], a['value']) for a in pattern['predicates'])

def worker(dataset, framework_root, timeout_ms=5000, results_dir=None):
    sys.path.insert(0, str(framework_root / 'src'))
    import z3
    from abac_filter_verify.schema import AttributeSchema
    from abac_filter_verify.normalize import normalize_file, NormalizedPolicy, Predicate, PredicateOp
    from abac_filter_verify.graph import build_graph
    from abac_filter_verify.smt import compile_graph, SMTContext
    from abac_filter_verify.containment import candidate_ids
    from abac_filter_verify.verify import verify_independent, verify_sequential
    from abac_filter_verify.evaluate import policy_permits
    from abac_filter_verify.monitor import SafetyTemplate, TemplateFamily, EventPattern, compile_template
    from abac_filter_verify.participants import analyze_participants
    from abac_filter_verify.pipeline import run_repair_pipeline
    # Covers native final-equivalence solvers, which do not set a local timeout.
    z3.set_param('timeout', timeout_ms)
    # Execution evidence is kept outside the generated input tree when a runner
    # supplies results_dir. The fallback retains compatibility with old callers.
    results_dir = Path(results_dir) if results_dir is not None else dataset / 'results'
    results_dir.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter(); phases = {}
    def progress(phase):
        print(f'{dataset.name}: {phase}', flush=True)
        save(results_dir / 'progress.json', {'phase': phase, 'elapsed_seconds': time.perf_counter() - started})
    def timed(name, callback):
        progress(name); t = time.perf_counter(); value = callback(); phases[name] = time.perf_counter() - t; return value

    manifest = load(dataset / 'manifest.json')
    for name, digest in manifest['hashes'].items(): require(sha(dataset / name) == digest, f'input hash mismatch: {name}')
    raw_schema = load(dataset / 'schema.json'); space = FiniteSpace(raw_schema)
    model = load(dataset / 'semantic-model.json')
    source = source_regions(dataset / 'policy.xml', space)
    expected = model_regions(model, space)
    n = manifest['source_rule_count']
    require(len(source) == len(model['rules']) == n, 'source count mismatch')
    require(source == expected, 'generated XML differs from declared semantic construction')
    require(all(all(values for values in region.values()) for region in source.values()), 'infeasible scalar source rule')
    save(results_dir / 'motif-controls.json', motif_checks(model, source, space))
    truth = {rid: space.members(region) for rid, region in source.items()}
    before_truth = frozenset().union(*truth.values())
    multiplicities = Counter(i for members in truth.values() for i in members)
    independent_ids = {rid for rid, members in truth.items() if all(multiplicities[i] > 1 for i in members)}
    require(independent_ids == set(model['expected_independently_redundant_source_ids']), 'accidental or missing redundancy')
    save(results_dir / 'finite-source-oracle.json', {'finite_product_size': space.size, 'permit_count': len(before_truth),
         'independently_redundant_source_ids': sorted(independent_ids), 'source_rule_permit_counts': {rid: len(v) for rid, v in truth.items()}})
    schema = AttributeSchema.from_json(dataset / 'schema.json')
    policy = timed('native-import', lambda: normalize_file(dataset / 'policy.xml', schema))
    require(len(policy.rules) == n, 'initial DNF/action expansion must be one occurrence per source rule')
    by_source = {r.source_rule_id: r for r in policy.rules}; require(set(by_source) == set(source), 'source identities lost')
    graph = build_graph(policy); graph_source = graph_regions(graph, space)
    require(all(graph_source[r.id] == source[r.source_rule_id] for r in policy.rules), 'graph/source firing regions differ')
    compiled = compile_graph(graph, schema); context = SMTContext(schema)
    formulas = {r.id: r.formula for r in compiled.rules}
    def source_smt_checks():
        rows = []
        for r in policy.rules:
            formula = space.formula(source[r.source_rule_id], context, z3)
            check_unsat(z3, z3.And(compiled.domain_constraint, z3.Xor(formula, formulas[r.id])), timeout_ms)
            solver = z3.Solver(); solver.set(timeout=timeout_ms); solver.add(compiled.domain_constraint, formulas[r.id])
            verdict = solver.check(); require(verdict == z3.sat, f'feasibility unresolved: {r.source_rule_id}, {verdict}')
            rows.append({'source_rule_id': r.source_rule_id, 'occurrence_id': r.id, 'correspondence': 'unsat', 'feasibility': str(verdict)})
        return rows
    save(results_dir / 'source-smt-checks.json', timed('source-smt-correspondence-and-feasibility', source_smt_checks))
    for witness in load(dataset / 'rule-witnesses.json'):
        q = witness['request']; require(space.index(q) in truth[witness['source_rule_id']], 'witness fails independent source rule')
        single = NormalizedPolicy(policy.id, (by_source[witness['source_rule_id']],))
        require(policy_permits(single, q, schema), 'witness fails native occurrence')
    save(results_dir / 'source-to-occurrence-map.json', {r.id: r.source_rule_id for r in policy.rules})
    nominees = timed('native-graph-nominations', lambda: candidate_ids(graph, schema))
    nomination_sources = {r.source_rule_id for r in policy.rules if r.id in set(nominees)}
    require(nomination_sources <= independent_ids, 'false graph nomination')
    oracle = timed('fresh-smt-independent-redundancy', lambda: verify_independent(compiled, timeout_ms=timeout_ms))
    require(all(r.status in ('sat', 'unsat') for r in oracle), 'inconclusive independent redundancy result')
    smt_independent = {r.source_rule_id for r in policy.rules if r.id in {row.member_id for row in oracle if row.redundant}}
    require(smt_independent == independent_ids, 'SMT/finite-source redundancy disagreement')
    save(results_dir / 'independent-redundancy.json', oracle)
    filtered = timed('graph-nominated-sequential-deletion', lambda: verify_sequential(compiled, nominees, timeout_ms=timeout_ms))
    exact = timed('exact-all-sequential-deletion', lambda: verify_sequential(compiled, timeout_ms=timeout_ms))
    for name, result in (('graph-sequential', filtered), ('exact-all-sequential', exact)):
        require(result.final_equivalent and all(r.status in ('sat', 'unsat') for r in result.results), f'{name} incomplete')
        remaining = frozenset().union(*(truth[r.source_rule_id] for r in policy.rules if r.id in set(result.retained_ids)))
        require(remaining == before_truth, f'{name} finite equivalence failure')
        save(results_dir / (name + '.json'), result)
    config = manifest['config']
    require(len(filtered.removed_ids) == config['duplicate_copies'] + config['subset_rules'], 'unexpected pairwise deletion count')
    require(len(exact.removed_ids) == config['duplicate_copies'] + config['subset_rules'] + config['union_rules'], 'unexpected exact-all deletion count')
    retained_union = [r['source_rule_id'] for r in model['rules'] if r['role'] == 'union-child']
    require(not set(retained_union) & nomination_sources, 'union-only candidate incorrectly nominated')
    summary = {'dataset': dataset.name, 'status': 'PASS', 'source_rules': n, 'feasible_source_rules': n,
        'excluded_source_rules': 0, 'initial_occurrences': len(policy.rules), 'finite_product_size': space.size,
        'planted_duplicate_copies': config['duplicate_copies'], 'planted_subset_rules': config['subset_rules'],
        'planted_union_rules': config['union_rules'], 'independently_redundant_rules': len(independent_ids),
        'graph_candidates': len(nominees), 'graph_nomination_precision': 1.0 if nominees else None,
        'graph_nomination_recall': len(nomination_sources) / len(independent_ids) if independent_ids else None,
        'graph_removed': len(filtered.removed_ids), 'graph_retained': len(filtered.retained_ids),
        'exact_all_removed': len(exact.removed_ids), 'exact_all_retained': len(exact.retained_ids),
        'graph_final_equivalent': filtered.final_equivalent, 'exact_all_final_equivalent': exact.final_equivalent,
        'inconclusive': 0, 'permit_count_before': len(before_truth), 'union_only_rules_missed': retained_union}

    scenario_file = dataset / 'scenario.json'
    if scenario_file.exists():
        scenario = load(scenario_file)
        require(scenario['exact'] and not scenario['requires_system_state'], 'outside supported monitor profile')
        def event(pattern):
            return EventPattern(pattern['action'], tuple(Predicate(a['attribute_id'], schema.get(a['attribute_id']).side,
                schema.get(a['attribute_id']).kind, PredicateOp(a['op']), a['value']) for a in pattern['predicates']))
        monitor = compile_template(SafetyTemplate(id=scenario['id'], family=TemplateFamily(scenario['family']),
            prerequisite=event(scenario['prerequisite']), terminal=event(scenario['terminal']),
            history_attribute_id=scenario['history_attribute_id'], binding_attribute_ids=tuple(scenario['binding_attribute_ids']),
            observable_attribute_ids=tuple(scenario['observable_attribute_ids']), exact=True, requires_system_state=False), schema)
        state = monitor.initial_state; independent_state = 'cold'; trace_receipts = []
        for q in scenario['authorized_bad_trace']:
            require(q['history'] == monitor.history_value(state), 'trace history projection inconsistent')
            require(space.index(q) in before_truth and policy_permits(policy,q,schema), 'bad trace step unauthorized')
            if independent_state == 'armed' and pattern_matches(scenario['terminal'],q): independent_state = 'bad'
            elif pattern_matches(scenario['prerequisite'],q): independent_state = 'armed'
            state = monitor.transition(state,q,schema)
            trace_receipts.append({'request': q, 'native_state': state.value, 'independent_state': independent_state})
        require(independent_state == 'bad' and state.value == 'bad', 'trace does not reach bad state')
        save(results_dir / 'pre-repair-bad-trace.json', trace_receipts)
        pipeline = timed('native-normalize-repair-renormalize-complete-safety',
                         lambda: run_repair_pipeline(policy,schema,monitor,timeout_ms=timeout_ms))
        require(pipeline.certificate.status.value in ('CERTIFIED_SAFE','CERTIFIED_SAFE_PARTIAL_NORMALIZATION'), 'pipeline did not certify safety')
        require(pipeline.initial_normalization.final_equivalent and pipeline.final_normalization.final_equivalent, 'pipeline cleanup equivalence')
        require(pipeline.rewrites and all(r.faithful and r.verification_status == 'unsat' for r in pipeline.rewrites), 'rewrite fidelity missing')
        current = pipeline.normalized_policy
        exact_participants = timed('fresh-exact-all-participants-after-normalization', lambda: analyze_participants(current,monitor.guard,schema,use_graph_filter=False,timeout_ms=timeout_ms))
        filtered_participants = pipeline.participants
        require(all(r.status.value != 'inconclusive' for r in (*exact_participants,*filtered_participants)), 'inconclusive participant')
        exact_set = {r.rule_id for r in exact_participants if r.status.value == 'confirmed'}
        filtered_set = {r.rule_id for r in filtered_participants if r.status.value == 'confirmed'}
        require(exact_set == filtered_set, 'participant disagreement')
        declared_terminal_ids = scenario.get('terminal_source_ids', [scenario['terminal_source_id']])
        active_ids = {r.id for r in current.rules}
        expected_terminal_ids = {by_source[sid].id for sid in declared_terminal_ids} & active_ids
        require(exact_set == expected_terminal_ids, 'unexpected terminal participants')
        save(results_dir / 'participants-exact.json',exact_participants); save(results_dir / 'participants-filtered.json',filtered_participants)
        guard_atoms = [{'attribute_id':'action','op':'eq','value':scenario['terminal']['action']},
                       *scenario['terminal']['predicates'], {'attribute_id':'history','op':'eq','value':True}]
        guard = space.region(guard_atoms); expected_repaired_truth = before_truth - space.members(guard)
        final_graph = build_graph(pipeline.final_policy); final_regions = graph_regions(final_graph,space)
        actual_repaired_truth = frozenset().union(*(space.members(r) for r in final_regions.values()))
        require(actual_repaired_truth == expected_repaired_truth, 'complete finite repaired truth table disagreement')
        final_compiled = compile_graph(final_graph,schema)
        expected_source_formula = z3.Or(*(space.formula(r,context,z3) for r in source.values()))
        factored = z3.And(context.domain_constraint,expected_source_formula,z3.Not(space.formula(guard,context,z3)))
        check_unsat(z3,z3.Xor(factored,final_compiled.formula()),timeout_ms)
        # Complete independent reachability: COLD/ARMED/BAD with permitted events.
        prereq_mask = space.members(space.region([{'attribute_id':'action','op':'eq','value':scenario['prerequisite']['action']},*scenario['prerequisite']['predicates']]))
        terminal_mask = space.members(space.region([{'attribute_id':'action','op':'eq','value':scenario['terminal']['action']},*scenario['terminal']['predicates']]))
        cold_mask = space.members(space.region([{'attribute_id':'history','op':'eq','value':False}]))
        armed_mask = space.members(space.region([{'attribute_id':'history','op':'eq','value':True}]))
        can_arm = bool(actual_repaired_truth & prereq_mask & cold_mask)
        independent_safe = not(can_arm and actual_repaired_truth & terminal_mask & armed_mask)
        require(independent_safe, 'independent complete product finds residual bad prefix')
        must_allow = []
        for q in scenario['must_allow_decision_inputs']:
            require(space.index(q) in before_truth and space.index(q) in actual_repaired_truth, 'must-allow loss')
            require(policy_permits(policy,q,schema) and policy_permits(pipeline.final_policy,q,schema), 'native must-allow loss')
            must_allow.append({'request':q,'before_permit':True,'after_permit':True})
        save(results_dir / 'must-allow.json',must_allow)
        save(results_dir / 'pipeline.json',pipeline)
        save(results_dir / 'final-normalized-policy.json',pipeline.final_policy)
        save(results_dir / 'repair-truth.json', {'full_finite_product_size':space.size, 'before_permit_count':len(before_truth),
            'after_permit_count':len(actual_repaired_truth), 'lost_indices':sorted(before_truth-actual_repaired_truth),
            'lost_inputs':[space.decode(i) for i in sorted(before_truth-actual_repaired_truth)],
            'new_permits':len(actual_repaired_truth-before_truth),'independent_complete_safe':independent_safe,'factored_smt_equivalent':'unsat'})
        summary.update({'family':scenario['family'],'initial_safety':'UNSAFE','final_safety':pipeline.safety.status.value,
            'independent_complete_safe':independent_safe,'participants_agree':True,'participants':len(exact_set),
            'participant_exact_queries':len(exact_participants), 'participant_filtered_queries':sum(r.solver_status != 'not-run' for r in filtered_participants),
            'normalized_before_repair':len(current.rules),'after_rewrite':len(pipeline.repaired_policy.rules),
            'final_occurrences':len(pipeline.final_policy.rules),'rewrite_receipts':len(pipeline.rewrites),
            'must_allow_count':len(must_allow),'must_allow_lost':0,'permit_count_after':len(actual_repaired_truth),
            'authorization_loss_count':len(before_truth-actual_repaired_truth),
            'authorization_loss_fraction':len(before_truth-actual_repaired_truth)/len(before_truth),
            'new_authorizations':0,'residual_witnesses':0})
    summary['phase_wall_seconds'] = phases; summary['worker_wall_seconds'] = time.perf_counter()-started
    summary['timing_interpretation'] = 'One local sequential diagnostic run; no warmup, randomized order, confidence interval, or speedup claim.'
    save(results_dir/'summary.json',summary)
    progress('complete')
    print(json.dumps(summary),flush=True)
    return summary

def main():
    p=argparse.ArgumentParser();p.add_argument('--dataset',type=Path,required=True);p.add_argument('--framework-root',type=Path,required=True)
    p.add_argument('--timeout-ms',type=int,default=5000);p.add_argument('--output',type=Path)
    args=p.parse_args()
    require(args.timeout_ms > 0,'positive timeout required')
    dataset=args.dataset.resolve()
    results_dir=args.output.resolve() if args.output else dataset/'results'
    if results_dir.exists():
        p.error('results directory already exists; choose a fresh output path')
    results_dir.mkdir(parents=True)
    try:
        worker(dataset,args.framework_root.resolve(),args.timeout_ms,results_dir)
    except Exception as exc:
        save(results_dir/'summary.json',{'dataset':dataset.name,'status':'FAIL','error':str(exc),'traceback':traceback.format_exc()})
        traceback.print_exc();return 1
    return 0

if __name__=='__main__':
    raise SystemExit(main())
