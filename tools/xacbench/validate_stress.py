"""Validation worker for the round-3 stress datasets (generateStress in the generator).

One invocation runs one *spec*: an ordered tuple of the dataset's declared constraints
("pair", "res", "sub"). It reuses the separate XML/finite evaluator of validate.py, which
does not use the framework importer, and adds:

* a participant study for the first constraint of the spec: exact-all, graph-typed
  screening (the artifact's default), an action-index-then-SMT baseline, and incremental
  exact-all; rejections are classified by deciding attribute against the finite regions;
* the artifact pipeline (single or sequential multi-constraint entry point);
* a complete finite-domain audit of the final policy against the factored repair
  F_P and not G_1 ... and not G_k, an independent joint-product reachability check of
  the original and the final policy, full-domain and reachable loss, and must-allow;
* for multi-constraint specs, a probe of the per-monitor check before each later step:
  the artifact's per-monitor verdict is compared with the independent joint product.

The schema is reduced to the history attributes of the spec, so unused history bits do
not multiply the decision-input counts.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import statistics
import sys
import time
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validate import FiniteSpace, check_unsat, load, model_regions, motif_checks, pattern_matches, require, save, sha, \
    source_regions, graph_regions  # noqa: E402

KINDS = ('pair', 'res', 'sub')


def digest_indices(indices):
    return hashlib.sha256(','.join(map(str, sorted(indices))).encode()).hexdigest()


def worker(dataset, framework_root, spec, timeout_ms, results_dir, repetitions):
    sys.path.insert(0, str(framework_root / 'src'))
    import z3
    from abac_filter_verify.schema import AttributeSchema
    from abac_filter_verify.normalize import normalize_file, Predicate, PredicateOp, NormalizedPolicy
    from abac_filter_verify.graph import build_graph
    from abac_filter_verify.smt import compile_graph, SMTContext
    from abac_filter_verify.monitor import SafetyTemplate, TemplateFamily, EventPattern, compile_template
    from abac_filter_verify.participants import analyze_participants, analyze_participants_incremental, ParticipantStatus
    from abac_filter_verify.pipeline import run_repair_pipeline, run_multi_repair_pipeline
    from abac_filter_verify.safety import check_safety
    from abac_filter_verify.certificates import CertificationStatus
    z3.set_param('timeout', timeout_ms)
    results_dir.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    phases = {}

    def timed(name, callback):
        t = time.perf_counter(); value = callback(); phases[name] = phases.get(name, 0.0) + time.perf_counter() - t; return value

    manifest = load(dataset / 'manifest.json')
    for name, value in manifest['hashes'].items():
        require(sha(dataset / name) == value, f'input hash mismatch: {name}')
    scenarios = {k: load(dataset / f'scenario-{k}.json') for k in KINDS}
    require(all(k in KINDS for k in spec) and len(set(spec)) == len(spec), 'bad spec')
    full_schema = load(dataset / 'schema.json')
    keep = {scenarios[k]['history_attribute_id'] for k in spec}
    reduced = {'action_id': full_schema['action_id'],
               'attributes': [a for a in full_schema['attributes'] if not a['id'].startswith('history_') or a['id'] in keep]}
    schema_path = results_dir / 'schema-reduced.json'
    schema_path.write_text(json.dumps(reduced) + '\n')
    space = FiniteSpace(reduced)
    model = load(dataset / 'semantic-model.json')

    # Independent source side (no framework importer).
    source = source_regions(dataset / 'policy.xml', space)
    require(source == model_regions(model, space), 'generated XML differs from declared semantic construction')
    motif_checks(model, source, space)
    truth = {rid: space.members(region) for rid, region in source.items()}
    before = frozenset().union(*truth.values())
    multiplicities = Counter(i for members in truth.values() for i in members)
    independent_ids = {rid for rid, members in truth.items() if all(multiplicities[i] > 1 for i in members)}
    require(independent_ids == set(model['expected_independently_redundant_source_ids']), 'accidental or missing redundancy')

    schema = AttributeSchema.from_json(schema_path)
    policy = timed('import', lambda: normalize_file(dataset / 'policy.xml', schema))
    require(len(policy.rules) == len(source), 'one occurrence per source rule expected')
    by_source = {r.source_rule_id: r for r in policy.rules}
    src_of = {r.id: r.source_rule_id for r in policy.rules}
    graph = build_graph(policy)
    graph_source = graph_regions(graph, space)
    require(all(graph_source[r.id] == source[r.source_rule_id] for r in policy.rules), 'graph/source firing regions differ')
    context = SMTContext(schema)

    def event(pattern):
        return EventPattern(pattern['action'], tuple(Predicate(a['attribute_id'], schema.get(a['attribute_id']).side,
                            schema.get(a['attribute_id']).kind, PredicateOp(a['op']), a['value']) for a in pattern['predicates']))

    monitors = []
    for k in spec:
        s = scenarios[k]
        monitors.append(compile_template(SafetyTemplate(id=s['id'], family=TemplateFamily(s['family']),
            prerequisite=event(s['prerequisite']), terminal=event(s['terminal']), history_attribute_id=s['history_attribute_id'],
            binding_attribute_ids=tuple(s['binding_attribute_ids']), observable_attribute_ids=tuple(s['observable_attribute_ids']),
            exact=True, requires_system_state=False), schema))

    def guard_region(k):
        s = scenarios[k]
        return space.region([{'attribute_id': 'action', 'op': 'eq', 'value': s['terminal']['action']}, *s['terminal']['predicates'],
                             {'attribute_id': s['history_attribute_id'], 'op': 'eq', 'value': True}])

    # ---- Participant study on the imported policy, first constraint of the spec.
    first = spec[0]; guard = monitors[0].guard; g_region = guard_region(first)
    finite_participants = {r.id for r in policy.rules if all(source[r.source_rule_id][a] & g_region[a] for a in space.ids)}
    declared = {by_source[sid].id for sid in scenarios[first]['terminal_source_ids']}
    require(finite_participants == declared, 'declared terminal authorizers differ from finite participants')
    same_action = NormalizedPolicy(policy.id, tuple(r for r in policy.rules if r.permission == guard.permission))
    strategies = {
        'exact-all': lambda: analyze_participants(policy, guard, schema, use_graph_filter=False, timeout_ms=timeout_ms),
        'graph-typed': lambda: analyze_participants(policy, guard, schema, timeout_ms=timeout_ms),
        'action-index': lambda: analyze_participants(same_action, guard, schema, use_graph_filter=False, timeout_ms=timeout_ms),
        'incremental-exact-all': lambda: analyze_participants_incremental(policy, guard, schema, timeout_ms=timeout_ms),
    }
    order = list(strategies)
    times = {name: [] for name in order}
    outputs = {}
    for rep in range(repetitions + 1):  # first round is a warmup
        sequence = order if rep % 2 == 0 else list(reversed(order))
        for name in sequence:
            t = time.perf_counter(); out = strategies[name](); elapsed = time.perf_counter() - t
            if rep:
                times[name].append(elapsed)
            outputs[name] = out
    participant_rows = {}
    for name, out in outputs.items():
        require(all(r.status is not ParticipantStatus.INCONCLUSIVE for r in out), f'{name}: inconclusive participant')
        confirmed = {r.rule_id for r in out if r.status is ParticipantStatus.CONFIRMED}
        require(confirmed == finite_participants, f'{name}: participant set differs from finite truth')
        participant_rows[name] = {'smt_queries': sum(r.solver_status != 'not-run' for r in out),
                                  'confirmed': len(confirmed), 'median_seconds': statistics.median(times[name]),
                                  'min_seconds': min(times[name]), 'max_seconds': max(times[name])}
    participant_rows['action-index']['index_rejected'] = len(policy.rules) - len(same_action.rules)
    first_attr, all_attrs = Counter(), Counter()
    for r in outputs['graph-typed']:
        if r.status is ParticipantStatus.GRAPH_REJECTED:
            first_attr[r.rejection_attribute] += 1
            region = source[src_of[r.rule_id]]
            empty = tuple(sorted(a for a in space.ids if not (region[a] & g_region[a])))
            require(empty, 'graph rejected an occurrence whose finite region meets the guard')
            require(r.rejection_attribute in empty, 'reported rejection attribute is not a deciding attribute')
            all_attrs['+'.join(empty)] += 1
    non_action_rejections = sum(v for k, v in first_attr.items() if k != 'action')

    # ---- Original joint reachability (independent: pattern matching on finite inputs).
    hist_ids = [scenarios[k]['history_attribute_id'] for k in spec]
    base_ids = [a for a in space.ids if a not in hist_ids]

    def joint(perm_set):
        """BFS over the product of the spec's monitors; returns (reachable states, bad reachable)."""
        requests = {}
        for i in perm_set:
            q = space.decode(i)
            key = tuple(q[a] for a in base_ids)
            requests.setdefault(key, {a: q[a] for a in base_ids})
        start = tuple('cold' for _ in spec)
        seen = {start}; pending = [start]; bad = False
        while pending:
            state = pending.pop()
            hist = {h: s != 'cold' for h, s in zip(hist_ids, state)}
            for q in requests.values():
                full = dict(q, **hist)
                if space.index(full) not in perm_set:
                    continue
                nxt = []
                for k, s in zip(spec, state):
                    sc = scenarios[k]
                    if s == 'bad': nxt.append('bad')
                    elif s == 'armed' and pattern_matches(sc['terminal'], full): nxt.append('bad')
                    elif pattern_matches(sc['prerequisite'], full): nxt.append('armed')
                    else: nxt.append(s)
                nxt = tuple(nxt)
                if 'bad' in nxt: bad = True
                if nxt not in seen:
                    seen.add(nxt); pending.append(nxt)
        return seen, bad

    original_states, original_bad = timed('joint-original', lambda: joint(before))
    require(original_bad, 'original policy is not jointly unsafe for the spec')
    reachable_hist = {tuple(s != 'cold' for s in state) for state in original_states}

    # ---- Per-monitor probes before each later step (spurious-UNSAFE detection).
    probes = []

    # ---- Pipeline.
    if len(spec) == 1:
        result = timed('pipeline', lambda: run_repair_pipeline(policy, schema, monitors[0], timeout_ms=timeout_ms))
        steps = (result,); final = result.final_policy; status = result.certificate.status.value
    else:
        result = timed('pipeline', lambda: run_multi_repair_pipeline(policy, schema, tuple(monitors), timeout_ms=timeout_ms))
        steps = result.steps; final = result.final_policy; status = result.certificate.status.value
        current = steps[0].final_policy
        for j in range(1, len(spec)):
            per_monitor = check_safety(current, schema, monitors[j]).status.value
            cur_truth = frozenset().union(*(space.members(r) for r in graph_regions(build_graph(current), space).values()))
            # Joint product of the constraints processed so far plus constraint j.
            sub_spec = tuple(spec[: j + 1])
            bad_last = joint_for(space, scenarios, sub_spec, [scenarios[k]['history_attribute_id'] for k in sub_spec],
                                 base_ids, cur_truth, spec)
            bad = bad_last
            probes.append({'before_step': j + 1, 'constraint': spec[j], 'per_monitor_verdict': per_monitor,
                           'joint_product_constraint_bad_reachable': bad,
                           'spurious_unsafe': per_monitor == 'UNSAFE' and not bad,
                           'step_participants': len(steps[j].certificate.participant_ids) if j < len(steps) else None})
            if j < len(steps):
                current = steps[j].final_policy
    require(status in ('CERTIFIED_SAFE', 'CERTIFIED_SAFE_PARTIAL_NORMALIZATION'), f'pipeline status {status}')
    for step in steps:
        require(all(r.faithful and r.verification_status == 'unsat' for r in step.rewrites), 'rewrite fidelity missing')

    # ---- Complete finite-domain audit.
    final_regions = graph_regions(build_graph(final), space)
    after = frozenset().union(*(space.members(r) for r in final_regions.values())) if final_regions else frozenset()
    guards = frozenset().union(*(space.members(guard_region(k)) for k in spec))
    expected_after = before - guards
    require(after == expected_after, 'final truth table differs from the factored repair')
    final_compiled = compile_graph(build_graph(final), schema)
    factored = z3.And(context.domain_constraint, z3.Or(*(space.formula(r, context, z3) for r in source.values())),
                      *(z3.Not(space.formula(guard_region(k), context, z3)) for k in spec))
    check_unsat(z3, z3.Xor(factored, final_compiled.formula()), timeout_ms)
    final_states, final_bad = timed('joint-final', lambda: joint(after))
    require(not final_bad, 'independent joint product finds a residual bad prefix')
    lost = before - after
    hist_pos = [space.ids.index(h) for h in hist_ids]

    def hist_of(i):
        q = space.decode(i); return tuple(q[h] for h in hist_ids)
    reachable_lost = {i for i in lost if hist_of(i) in reachable_hist}
    must_allow = []
    for k in spec:
        for q in scenarios[k]['must_allow_decision_inputs']:
            qq = {a: q[a] for a in space.ids if a in q}
            for h in hist_ids:
                qq.setdefault(h, False)
            i = space.index(qq)
            must_allow.append({'constraint': k, 'request': qq, 'before': i in before, 'after': i in after,
                               'inside_some_guard': i in guards})
    occ_rewritten = [len(s.repaired_policy.rules) for s in steps]
    summary = {
        'dataset': dataset.name, 'spec': list(spec), 'status': 'PASS', 'certificate': status,
        'stress': manifest['stress'], 'source_rules': len(source), 'finite_decision_inputs': space.size,
        'participants_first_constraint': len(finite_participants),
        'participant_study': participant_rows,
        'graph_rejections_by_first_attribute': dict(first_attr),
        'graph_rejections_by_deciding_attribute_set': dict(all_attrs),
        'graph_rejections_not_by_action': non_action_rejections,
        'steps': [{'constraint': k, 'participants': len(s.certificate.participant_ids) if s.certificate.participant_ids else
                   sum(r.status is ParticipantStatus.CONFIRMED for r in s.participants),
                   'occurrences_before_repair': len(s.normalized_policy.rules), 'occurrences_after_rewrite': len(s.repaired_policy.rules),
                   'occurrences_final': len(s.final_policy.rules),
                   'initial_cleanup_removed': len(s.initial_normalization.removed_ids) if s.initial_normalization else 0,
                   'final_cleanup_removed': len(s.final_normalization.removed_ids),
                   'generated_branches': sum(len(r.generated_rule_ids) for r in s.rewrites),
                   'superseded_occurrences': sum(1 for r in s.rewrites if r.affected),
                   'rewrites': len(s.rewrites)} for k, s in zip(spec, steps)],
        'final_occurrences': len(final.rules),
        'per_monitor_probes': probes,
        'permit_before': len(before), 'permit_after': len(after), 'new_permits': len(after - before),
        'full_domain_loss': len(lost), 'reachable_loss': len(reachable_lost),
        'reachable_history_vectors_original': sorted([list(h) for h in reachable_hist]),
        'final_truth_sha256': digest_indices(after),
        'must_allow': must_allow,
        'must_allow_outside_guards_lost': sum(1 for m in must_allow if m['before'] and not m['inside_some_guard'] and not m['after']),
        'independent_joint_safe': not final_bad, 'factored_smt_equivalent': 'unsat',
    }
    summary['phase_wall_seconds'] = phases
    summary['worker_wall_seconds'] = time.perf_counter() - started
    save(results_dir / 'summary.json', summary)
    print(json.dumps({k: summary[k] for k in ('dataset', 'spec', 'certificate', 'full_domain_loss', 'reachable_loss', 'worker_wall_seconds')}), flush=True)
    return summary


def base_ids_for(space, scenarios, spec):
    hist = {scenarios[k]['history_attribute_id'] for k in spec}
    return [a for a in space.ids if a not in hist]


def joint_for(space, scenarios, sub_spec, hist_ids, base_ids, perm_set, full_spec):
    """Joint BFS over the monitors of sub_spec; history bits of other constraints in full_spec stay false."""
    other = [scenarios[k]['history_attribute_id'] for k in full_spec if k not in sub_spec]
    requests = {}
    for i in perm_set:
        q = space.decode(i)
        key = tuple(q[a] for a in base_ids)
        requests.setdefault(key, {a: q[a] for a in base_ids})
    start = tuple('cold' for _ in sub_spec)
    seen = {start}; pending = [start]; bad = False
    while pending:
        state = pending.pop()
        hist = {h: s != 'cold' for h, s in zip(hist_ids, state)}
        hist.update({h: False for h in other})
        for q in requests.values():
            full = dict(q, **hist)
            if space.index(full) not in perm_set:
                continue
            nxt = []
            for k, s in zip(sub_spec, state):
                sc = scenarios[k]
                if s == 'bad': nxt.append('bad')
                elif s == 'armed' and pattern_matches(sc['terminal'], full): nxt.append('bad')
                elif pattern_matches(sc['prerequisite'], full): nxt.append('armed')
                else: nxt.append(s)
            nxt = tuple(nxt)
            if nxt[-1] == 'bad': bad = True
            if nxt not in seen:
                seen.add(nxt); pending.append(nxt)
    return bad


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--dataset', type=Path, required=True); p.add_argument('--framework-root', type=Path, required=True)
    p.add_argument('--spec', required=True, help='comma-separated constraint kinds, e.g. res or pair,res')
    p.add_argument('--timeout-ms', type=int, default=5000); p.add_argument('--repetitions', type=int, default=5)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    out = args.output.resolve()
    if out.exists():
        p.error('results directory already exists; choose a fresh output path')
    out.mkdir(parents=True)
    try:
        worker(args.dataset.resolve(), args.framework_root.resolve(), tuple(args.spec.split(',')), args.timeout_ms, out, args.repetitions)
    except Exception as exc:
        save(out / 'summary.json', {'dataset': args.dataset.name, 'spec': args.spec, 'status': 'FAIL', 'error': str(exc),
                                     'traceback': traceback.format_exc()})
        traceback.print_exc(); return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
