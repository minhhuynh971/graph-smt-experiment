"""Independent validation of multi-constraint (|C| >= 2) repair on generator datasets.

The dataset is produced by the paper-profile generator with ``multi_constraint_families``.
Native repair uses the framework's ``run_multi_repair_pipeline`` without modification.
The independent checks reuse the strict XML evaluator and finite truth sets of
``validate.py`` and add:

* a joint reachability search over the product of all k monitors (states cold/armed/bad),
  performed on the finite truth set of the final policy, independently of the native
  per-monitor safety checker;
* equality of the final truth set with the factored repair  P and not G_1 and ... and not G_k,
  both by finite enumeration and by an SMT equivalence query;
* exact-all versus graph-filtered participant agreement for every repair step;
* must-allow inputs of every constraint, and full-domain and reachable loss per guard.
"""
from __future__ import annotations

import argparse
import itertools
import json
from pathlib import Path
import sys
import time
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parent))
import validate as V  # noqa: E402  (reuse the independent evaluator; validate.py is unchanged)

require, save, load, sha = V.require, V.save, V.load, V.sha


def worker(dataset, framework_root, timeout_ms=5000, results_dir=None):
    sys.path.insert(0, str(framework_root / 'src'))
    import z3
    from abac_filter_verify.schema import AttributeSchema
    from abac_filter_verify.normalize import normalize_file, Predicate, PredicateOp
    from abac_filter_verify.graph import build_graph
    from abac_filter_verify.smt import compile_graph, SMTContext
    from abac_filter_verify.evaluate import policy_permits
    from abac_filter_verify.monitor import SafetyTemplate, TemplateFamily, EventPattern, compile_template
    from abac_filter_verify.participants import analyze_participants
    from abac_filter_verify.pipeline import run_multi_repair_pipeline
    z3.set_param('timeout', timeout_ms)
    results_dir = Path(results_dir); results_dir.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter(); phases = {}

    def timed(name, callback):
        print(f'{dataset.name}: {name}', flush=True)
        t = time.perf_counter(); value = callback(); phases[name] = time.perf_counter() - t; return value

    manifest = load(dataset / 'manifest.json')
    for name, digest in manifest['hashes'].items():
        require(sha(dataset / name) == digest, f'input hash mismatch: {name}')
    multi = manifest['multi_constraint']
    raw_schema = load(dataset / 'schema.json'); space = V.FiniteSpace(raw_schema)
    model = load(dataset / 'semantic-model.json')
    source = V.source_regions(dataset / 'policy.xml', space)
    require(source == V.model_regions(model, space), 'generated XML differs from declared semantic construction')
    n = manifest['source_rule_count']; require(len(source) == n, 'source count mismatch')
    truth = {rid: space.members(region) for rid, region in source.items()}
    before_truth = frozenset().union(*truth.values())
    schema = AttributeSchema.from_json(dataset / 'schema.json')
    policy = timed('native-import', lambda: normalize_file(dataset / 'policy.xml', schema))
    require(len(policy.rules) == n, 'one occurrence per source rule expected')
    by_source = {r.source_rule_id: r for r in policy.rules}
    graph = build_graph(policy); graph_source = V.graph_regions(graph, space)
    require(all(graph_source[r.id] == source[r.source_rule_id] for r in policy.rules), 'graph/source firing regions differ')

    scenarios = [load(dataset / f) for f in multi['scenario_files']]
    k = len(scenarios); require(k >= 2, 'multi-constraint dataset needs k >= 2')
    hist_ids = [s['history_attribute_id'] for s in scenarios]

    def event(pattern):
        return EventPattern(pattern['action'], tuple(Predicate(a['attribute_id'], schema.get(a['attribute_id']).side,
            schema.get(a['attribute_id']).kind, PredicateOp(a['op']), a['value']) for a in pattern['predicates']))
    monitors = tuple(compile_template(SafetyTemplate(id=s['id'], family=TemplateFamily(s['family']),
        prerequisite=event(s['prerequisite']), terminal=event(s['terminal']),
        history_attribute_id=s['history_attribute_id'], binding_attribute_ids=tuple(s['binding_attribute_ids']),
        observable_attribute_ids=tuple(s['observable_attribute_ids']), exact=True, requires_system_state=False), schema)
        for s in scenarios)

    def pattern_region(pattern):
        return space.region([{'attribute_id': 'action', 'op': 'eq', 'value': pattern['action']}, *pattern['predicates']])
    pre_masks = [space.members(pattern_region(s['prerequisite'])) for s in scenarios]
    term_masks = [space.members(pattern_region(s['terminal'])) for s in scenarios]
    guards = [space.region([{'attribute_id': 'action', 'op': 'eq', 'value': s['terminal']['action']},
                            *s['terminal']['predicates'], {'attribute_id': h, 'op': 'eq', 'value': True}])
              for s, h in zip(scenarios, hist_ids)]
    guard_masks = [space.members(g) for g in guards]

    # Pre-repair: every planted bad trace is authorized and drives its own monitor to bad.
    for s, monitor, h in zip(scenarios, monitors, hist_ids):
        state = monitor.initial_state
        for q in s['authorized_bad_trace']:
            require(q[h] == monitor.history_value(state), 'trace history projection inconsistent')
            require(space.index(q) in before_truth and policy_permits(policy, q, schema), 'bad trace step unauthorized')
            state = monitor.transition(state, q, schema)
        require(state.value == 'bad', f'trace of {s["id"]} does not reach bad state')

    # Independent joint reachability over the product of all k monitors.
    union_events = frozenset().union(*pre_masks, *term_masks)

    def joint_search(permitted):
        relevant = [(i, tuple(space.decode(i)[h] for h in hist_ids)) for i in sorted(permitted & union_events)]
        start = ('cold',) * k; seen = {start}; pending = [start]; bad = set()
        while pending:
            state = pending.pop()
            projection = tuple(x != 'cold' for x in state)
            for i, hv in relevant:
                if hv != projection:
                    continue
                nxt = []
                for j, x in enumerate(state):
                    if x == 'armed' and i in term_masks[j]: nxt.append('bad')
                    elif x == 'cold' and i in pre_masks[j]: nxt.append('armed')
                    else: nxt.append(x)
                nxt = tuple(nxt)
                if 'bad' in nxt: bad.add(nxt)
                if nxt not in seen:
                    seen.add(nxt); pending.append(nxt)
        return seen, bad
    before_states, before_bad = timed('independent-joint-reachability-before', lambda: joint_search(before_truth))
    initially_bad = [any(st[j] == 'bad' for st in before_bad) for j in range(k)]
    require(all(initially_bad), 'every planted constraint must be violated before repair')

    # Native multi-constraint repair (the framework's sequential multi-template pipeline).
    t0 = time.perf_counter()
    result = run_multi_repair_pipeline(policy, schema, monitors, timeout_ms=timeout_ms)
    pipeline_seconds = time.perf_counter() - t0
    phases['native-multi-pipeline'] = pipeline_seconds
    require(result.certificate.status.value == 'CERTIFIED_SAFE', f'multi pipeline status {result.certificate.status.value}')
    require(len(result.steps) == k, 'every constraint must be processed')
    require(all(item.status.value == 'CERTIFIED_SAFE' for _, item in result.final_safety), 'native per-monitor final safety')

    steps = []
    for j, (step, monitor, s) in enumerate(zip(result.steps, monitors, scenarios)):
        require(step.final_normalization.final_equivalent, f'step {j} final cleanup equivalence')
        require(step.initial_normalization is None or step.initial_normalization.final_equivalent, f'step {j} initial cleanup')
        require(step.rewrites and all(r.faithful and r.verification_status == 'unsat' for r in step.rewrites), f'step {j} rewrite fidelity')
        current = step.normalized_policy
        exact = timed(f'exact-all-participants-step-{j}',
                      lambda: analyze_participants(current, monitor.guard, schema, use_graph_filter=False, timeout_ms=timeout_ms))
        require(all(r.status.value != 'inconclusive' for r in (*exact, *step.participants)), 'inconclusive participant')
        exact_set = {r.rule_id for r in exact if r.status.value == 'confirmed'}
        filtered_set = {r.rule_id for r in step.participants if r.status.value == 'confirmed'}
        require(exact_set == filtered_set, f'participant disagreement at step {j}')
        active = {r.id for r in current.rules}
        expected = {by_source[sid].id for sid in s['terminal_source_ids']} & active
        require(exact_set == expected, f'unexpected terminal participants at step {j}')
        rejected = [r for r in step.participants if r.solver_status == 'not-run']
        steps.append({'constraint': s['id'], 'participants': len(exact_set),
                      'participant_exact_queries': len(exact),
                      'participant_filtered_queries': sum(r.solver_status != 'not-run' for r in step.participants),
                      'graph_rejected': len(rejected),
                      'initial_removed': len(step.initial_normalization.removed_ids) if step.initial_normalization else 0,
                      'final_removed': len(step.final_normalization.removed_ids),
                      'occurrences_before_repair': len(current.rules),
                      'occurrences_after_rewrite': len(step.repaired_policy.rules),
                      'occurrences_after_step': len(step.final_policy.rules)})

    final_graph = build_graph(result.final_policy)
    final_regions = V.graph_regions(final_graph, space)
    actual = frozenset().union(*(space.members(r) for r in final_regions.values()))
    expected_truth = before_truth - frozenset().union(*guard_masks)
    require(actual == expected_truth, 'final truth set differs from factored multi-guard repair')
    context = SMTContext(schema); final_compiled = compile_graph(final_graph, schema)
    src = z3.Or(*(space.formula(r, context, z3) for r in source.values()))
    factored = z3.And(context.domain_constraint, src, *(z3.Not(space.formula(g, context, z3)) for g in guards))
    timed('smt-factored-equivalence', lambda: V.check_unsat(z3, z3.Xor(factored, final_compiled.formula()), timeout_ms))

    after_states, after_bad = timed('independent-joint-reachability-after', lambda: joint_search(actual))
    require(not after_bad, 'independent joint product reaches a bad state after repair')

    # Negative control: repairing only the first k-1 constraints must leave the last one violated,
    # and the independent joint search must find it (the checker is not vacuous).
    partial = timed('negative-control-partial-repair', lambda: run_multi_repair_pipeline(policy, schema, monitors[:-1], timeout_ms=timeout_ms))
    partial_truth = frozenset().union(*(space.members(r) for r in V.graph_regions(build_graph(partial.final_policy), space).values()))
    _, partial_bad = timed('negative-control-joint-reachability', lambda: joint_search(partial_truth))
    partial_bad_constraints = sorted({j for st in partial_bad for j, x in enumerate(st) if x == 'bad'})
    require(partial_bad_constraints == [k - 1], f'negative control expected only constraint {k-1} bad, got {partial_bad_constraints}')

    must_allow = []
    for s in scenarios:
        for q in s['must_allow_decision_inputs']:
            require(space.index(q) in before_truth and space.index(q) in actual, f'must-allow loss in {s["id"]}')
            require(policy_permits(policy, q, schema) and policy_permits(result.final_policy, q, schema), 'native must-allow loss')
            must_allow.append({'constraint': s['id'], 'request': q})

    lost = before_truth - actual
    reachable_projections = {tuple(x != 'cold' for x in st) for st in before_states}
    def projection(i):
        d = space.decode(i); return tuple(d[h] for h in hist_ids)
    reachable_lost = sum(projection(i) in reachable_projections for i in lost)
    per_guard = [{'constraint': s['id'], 'guard_inputs_permitted_before': len(before_truth & gm),
                  'lost_inside_guard': len(lost & gm)} for s, gm in zip(scenarios, guard_masks)]
    summary = {'dataset': dataset.name, 'status': 'PASS', 'source_rules': n, 'constraints': k,
               'families': multi['families'], 'context': multi['context'], 'finite_product_size': space.size,
               'permit_count_before': len(before_truth), 'permit_count_after': len(actual),
               'authorization_loss_count': len(lost), 'reachable_loss_count': reachable_lost,
               'loss_outside_all_guards': len(lost - frozenset().union(*guard_masks)), 'new_authorizations': len(actual - before_truth),
               'per_guard': per_guard, 'must_allow_count': len(must_allow), 'must_allow_lost': 0,
               'joint_states_reachable_before': len(before_states), 'joint_bad_states_before': len(before_bad),
               'joint_states_reachable_after': len(after_states), 'joint_bad_states_after': 0,
               'negative_control_bad_constraints': partial_bad_constraints,
               'native_status': result.certificate.status.value, 'native_final_safety': {m: r.status.value for m, r in result.final_safety},
               'final_occurrences': len(result.final_policy.rules), 'steps': steps,
               'pipeline_seconds': pipeline_seconds, 'phase_wall_seconds': phases,
               'worker_wall_seconds': time.perf_counter() - started,
               'timing_interpretation': 'One sequential execution per dataset; diagnostic, not a paired timing study.'}
    save(results_dir / 'must-allow.json', must_allow)
    save(results_dir / 'summary.json', summary)
    print(json.dumps(summary), flush=True)
    return summary


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--dataset', type=Path, required=True); p.add_argument('--framework-root', type=Path, required=True)
    p.add_argument('--timeout-ms', type=int, default=5000); p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    out = args.output.resolve()
    if out.exists(): p.error('results directory already exists; choose a fresh output path')
    out.mkdir(parents=True)
    try:
        worker(args.dataset.resolve(), args.framework_root.resolve(), args.timeout_ms, out)
    except Exception as exc:
        save(out / 'summary.json', {'dataset': args.dataset.name, 'status': 'FAIL', 'error': str(exc), 'traceback': traceback.format_exc()})
        traceback.print_exc(); return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
