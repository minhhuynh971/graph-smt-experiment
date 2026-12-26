"""Round-3 re-runs with the current artifact: repair baselines/ablations and conservative-binding loss.

Subcommands
  run      generate inputs with tools/xacbench/build/paper-profile.jar and execute every arm in a fresh worker
  worker   (internal) one arm on one dataset

Ablation arms (single-constraint xacBench safety variants, constructed 100/1000 and scaling 5000 corpora):
  full         initial cleanup, participants, guard-local rewrite, final cleanup, complete safety
  no-initial   as full, initial cleanup skipped
  no-final     as full, final cleanup skipped
  neither      both cleanups skipped
  whole-rule   initial cleanup, participants, every participant deleted, final cleanup, complete safety
Every arm is audited on the complete finite decision domain with the separate XML evaluator of validate.py.

Binding arms (conservative aggregation, Corollary 2), on singleton safety variants and on the multi-constraint
three-ID corpora: a group of gamma ground bindings is repaired once exactly (one history bit per binding) and once
conservatively (one shared history bit); loss is counted in the exact decision-input space, full-domain and
restricted to history vectors reachable under the original policy.
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
XACBENCH = ROOT / 'tools' / 'xacbench'
JAR = XACBENCH / 'build' / 'paper-profile.jar'
sys.path.insert(0, str(XACBENCH))
sys.path.insert(0, str(ROOT / 'src'))
import validate as V  # noqa: E402

ARMS = ('full', 'no-initial', 'no-final', 'neither', 'whole-rule')
FAMILIES = ('insert-delete', 'forbidden-transitive', 'protected-state-modification')


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def tree_hashes(root):
    return {str(p.relative_to(root)): digest(p) for p in sorted(Path(root).rglob('*')) if p.is_file()}


def config_text(n, seed, layout, subjects, resources, extra=()):
    values = [f'source_rules={n}', f'duplicate_copies={n * 4 // 100}', f'subset_rules={n * 2 // 100}', f'union_rules={n * 2 // 100}',
              f'safety_instances_per_family={1}', f'seed={seed}', f'duplicate_layout={layout}',
              'subject.values=' + ','.join(f's{i:02d}' for i in range(subjects)),
              'resource.values=' + ','.join(f'o{i:0{2 if resources <= 64 else 3}d}' for i in range(resources)), 'level.values=-1,0,1,2,3', *extra]
    return '\n'.join(values) + '\n'


# --------------------------------------------------------------------------------------------- shared helpers

def load_dataset(dataset, schema_override=None):
    from abac_filter_verify.schema import AttributeSchema
    from abac_filter_verify.normalize import normalize_file
    raw = V.load(schema_override or dataset / 'schema.json')
    space = V.FiniteSpace(raw)
    model = V.load(dataset / 'semantic-model.json')
    source = V.source_regions(dataset / 'policy.xml', space)
    V.require(source == V.model_regions(model, space), 'generated XML differs from declared semantic construction')
    schema = AttributeSchema.from_json(schema_override or dataset / 'schema.json')
    policy = normalize_file(dataset / 'policy.xml', schema)
    return raw, space, model, source, schema, policy


def truth_of(policy, space):
    from abac_filter_verify.graph import build_graph
    regions = V.graph_regions(build_graph(policy), space)
    return frozenset().union(*(space.members(r) for r in regions.values())) if regions else frozenset()


def event(pattern, schema):
    from abac_filter_verify.normalize import Predicate, PredicateOp
    from abac_filter_verify.monitor import EventPattern
    return EventPattern(pattern['action'], tuple(Predicate(a['attribute_id'], schema.get(a['attribute_id']).side,
                        schema.get(a['attribute_id']).kind, PredicateOp(a['op']), a['value']) for a in pattern['predicates']))


def compile_monitor(scenario, schema, history=None, exact=True, template_id=None):
    from abac_filter_verify.monitor import SafetyTemplate, TemplateFamily, compile_template
    return compile_template(SafetyTemplate(id=template_id or scenario['id'], family=TemplateFamily(scenario['family']),
        prerequisite=event(scenario['prerequisite'], schema), terminal=event(scenario['terminal'], schema),
        history_attribute_id=history or scenario['history_attribute_id'],
        binding_attribute_ids=tuple(scenario['binding_attribute_ids']) if exact else (),
        observable_attribute_ids=tuple(scenario['observable_attribute_ids']), exact=exact,
        conservative_loss_approval='' if exact else 'round3-loss-measurement (synthetic; not an owner approval)',
        requires_system_state=False), schema)


def pattern_mask(space, pattern, extra=()):
    return space.members(space.region([{'attribute_id': 'action', 'op': 'eq', 'value': pattern['action']}, *pattern['predicates'], *extra]))


# --------------------------------------------------------------------------------------------- ablation worker

def ablation_worker(dataset, arm, timeout_ms):
    import z3
    from abac_filter_verify.pipeline import run_repair_pipeline, _normalize
    from abac_filter_verify.participants import analyze_participants, ParticipantStatus
    from abac_filter_verify.rewrite import rewrite_policy
    from abac_filter_verify.safety import check_safety
    from abac_filter_verify.normalize import NormalizedPolicy
    from abac_filter_verify.smt import SMTContext, compile_graph
    from abac_filter_verify.graph import build_graph
    z3.set_param('timeout', timeout_ms)
    manifest = V.load(dataset / 'manifest.json')
    for name, value in manifest['hashes'].items():
        V.require(V.sha(dataset / name) == value, f'input hash mismatch: {name}')
    scenario = V.load(dataset / 'scenario.json')
    raw, space, model, source, schema, policy = load_dataset(dataset)
    monitor = compile_monitor(scenario, schema)
    before = frozenset().union(*(space.members(r) for r in source.values()))
    phases = {}

    def timed(name, cb):
        t = time.perf_counter(); value = cb(); phases[name] = time.perf_counter() - t; return value
    started = time.perf_counter()
    if arm in ('full', 'no-initial'):
        result = timed('pipeline', lambda: run_repair_pipeline(policy, schema, monitor, timeout_ms=timeout_ms,
                                                                   initial_cleanup=(arm == 'full')))
        status = result.certificate.status.value
        normalized, final = result.normalized_policy, result.final_policy
        participants = set(result.certificate.participant_ids)
        initial_removed = len(result.initial_normalization.removed_ids) if result.initial_normalization else 0
        final_removed = len(result.final_normalization.removed_ids)
        after_rewrite = len(result.repaired_policy.rules)
        rewrites_ok = all(r.faithful and r.verification_status == 'unsat' for r in result.rewrites)
    else:
        if arm in ('no-final', 'whole-rule'):
            normalized, initial = timed('initial-cleanup', lambda: _normalize(policy, schema, timeout_ms))
            initial_removed = len(initial.removed_ids)
        else:
            normalized, initial_removed = policy, 0
        found = timed('participants', lambda: analyze_participants(normalized, monitor.guard, schema, timeout_ms=timeout_ms))
        V.require(all(r.status is not ParticipantStatus.INCONCLUSIVE for r in found), 'inconclusive participant')
        participants = {r.rule_id for r in found if r.status is ParticipantStatus.CONFIRMED}
        if arm == 'whole-rule':
            repaired = NormalizedPolicy(normalized.id, tuple(r for r in normalized.rules if r.id not in participants))
            rewrites_ok = True
            final, fin = timed('final-cleanup', lambda: _normalize(repaired, schema, timeout_ms))
            final_removed = len(fin.removed_ids)
        else:
            repaired, rewrites = timed('rewrite-fidelity', lambda: rewrite_policy(normalized, participants, monitor.guard, schema,
                                                                                   timeout_ms=timeout_ms))
            rewrites_ok = all(r.faithful and r.verification_status == 'unsat' for r in rewrites)
            final, final_removed = repaired, 0
        after_rewrite = len(repaired.rules)
        safety = timed('final-safety', lambda: check_safety(final, schema, monitor))
        status = safety.status.value
    pipeline_seconds = time.perf_counter() - started
    # Complete finite-domain audit.
    after = truth_of(final, space)
    guard = space.members(space.region([{'attribute_id': 'action', 'op': 'eq', 'value': scenario['terminal']['action']},
                                        *scenario['terminal']['predicates'], {'attribute_id': 'history', 'op': 'eq', 'value': True}]))
    cold = space.members(space.region([{'attribute_id': 'history', 'op': 'eq', 'value': False}]))
    armed = space.members(space.region([{'attribute_id': 'history', 'op': 'eq', 'value': True}]))
    independent_safe = not (bool(after & pattern_mask(space, scenario['prerequisite']) & cold)
                            and bool(after & pattern_mask(space, scenario['terminal']) & armed))
    can_arm_original = bool(before & pattern_mask(space, scenario['prerequisite']) & cold)
    lost = before - after
    reachable_lost = lost if can_arm_original else lost & cold
    must_allow = [space.index(q) for q in scenario['must_allow_decision_inputs']]
    terminal_ids = {r.id for r in normalized.rules if r.source_rule_id in set(scenario.get('terminal_source_ids', [scenario['terminal_source_id']]))}
    context = SMTContext(schema)
    equivalent_to_factored = (after == before - guard)
    if equivalent_to_factored:
        formula = z3.And(context.domain_constraint, z3.Or(*(space.formula(r, context, z3) for r in source.values())),
                         z3.Not(space.formula(space.region([{'attribute_id': 'action', 'op': 'eq', 'value': scenario['terminal']['action']},
                                *scenario['terminal']['predicates'], {'attribute_id': 'history', 'op': 'eq', 'value': True}]), context, z3)))
        V.check_unsat(z3, z3.Xor(formula, compile_graph(build_graph(final), schema).formula()), timeout_ms)
    return {'status': 'PASS', 'dataset': dataset.name, 'family': scenario['family'], 'arm': arm, 'certificate': status,
            'independent_complete_safe': independent_safe, 'source_rules': len(policy.rules),
            'occurrences_before_repair': len(normalized.rules), 'occurrences_after_rewrite': after_rewrite,
            'final_occurrences': len(final.rules), 'initial_removed': initial_removed, 'final_removed': final_removed,
            'participants': len(participants), 'participants_match_declared': participants == terminal_ids,
            'rewrites_faithful': rewrites_ok, 'permit_before': len(before), 'permit_after': len(after),
            'new_authorizations': len(after - before), 'full_domain_loss': len(lost), 'reachable_loss': len(reachable_lost),
            'guarded_inputs': len(before & guard), 'loss_outside_guard': len(lost - guard),
            'final_equals_factored_repair': equivalent_to_factored,
            'must_allow_count': len(must_allow), 'must_allow_lost': sum(1 for i in must_allow if i in before and i not in after),
            'pipeline_seconds': pipeline_seconds, 'phase_seconds': phases,
            'final_decision_sha256': hashlib.sha256(','.join(map(str, sorted(after))).encode()).hexdigest()}


# --------------------------------------------------------------------------------------------- binding worker

def binding_worker(dataset, gamma, timeout_ms, results_dir):
    """Exact versus conservative binding for a group of gamma ground bindings of one family."""
    import z3
    from abac_filter_verify.pipeline import run_multi_repair_pipeline
    z3.set_param('timeout', timeout_ms)
    manifest = V.load(dataset / 'manifest.json')
    for name, value in manifest['hashes'].items():
        V.require(V.sha(dataset / name) == value, f'input hash mismatch: {name}')
    raw = V.load(dataset / 'schema.json')
    model = V.load(dataset / 'semantic-model.json')
    if (dataset / 'scenario.json').exists():
        planted = [V.load(dataset / 'scenario.json')]
        kind = 'singleton'
    else:
        planted = [V.load(dataset / f) for f in manifest['multi_constraint']['scenario_files']]
        kind = 'multi'
    V.require(len({s['family'] for s in planted}) == 1, 'binding groups need one family')
    base = planted[0]
    # Group members: the planted bindings first, then background contexts that carry no event rule.
    used = {(r['subject'], r['resource']) for r in model['rules'] if r['role'] != 'background'}
    background = []
    for r in model['rules']:
        ctx = (r['subject'], r['resource'])
        if r['role'] == 'background' and ctx not in used and ctx not in background:
            background.append(ctx)
    members = []
    for s in planted[:gamma]:
        b = {a['attribute_id']: a['value'] for a in s['prerequisite']['predicates'] if a['attribute_id'] in ('subject', 'resource')}
        members.append((b['subject'], b['resource']))
    members += background[: gamma - len(members)]
    V.require(len(members) == gamma, 'not enough group members')

    def scenario_for(subject, resource, history, index):
        def rebind(pattern):
            preds = [dict(a, value=subject) if a['attribute_id'] == 'subject' else dict(a, value=resource) if a['attribute_id'] == 'resource'
                     else a for a in pattern['predicates']]
            return {'action': pattern['action'], 'predicates': preds}
        return dict(base, id=f'{base["family"]}-g{index}', prerequisite=rebind(base['prerequisite']), terminal=rebind(base['terminal']),
                    history_attribute_id=history)
    others = [a for a in raw['attributes'] if not a['id'].startswith('history')]
    exact_hist = [f'history_e{i}' for i in range(gamma)]
    exact_raw = {'action_id': raw['action_id'], 'attributes': others + [{'id': h, 'side': 'environment', 'kind': 'boolean', 'domain': [False, True]} for h in exact_hist]}
    cons_raw = {'action_id': raw['action_id'], 'attributes': others + [{'id': 'history_g', 'side': 'environment', 'kind': 'boolean', 'domain': [False, True]}]}
    (results_dir / 'schema-exact.json').write_text(json.dumps(exact_raw) + '\n')
    (results_dir / 'schema-conservative.json').write_text(json.dumps(cons_raw) + '\n')
    _, e_space, _, e_source, e_schema, e_policy = load_dataset(dataset, results_dir / 'schema-exact.json')
    _, c_space, _, c_source, c_schema, c_policy = load_dataset(dataset, results_dir / 'schema-conservative.json')
    e_scen = [scenario_for(s, r, exact_hist[i], i) for i, (s, r) in enumerate(members)]
    c_scen = [scenario_for(s, r, 'history_g', i) for i, (s, r) in enumerate(members)]
    e_mon = tuple(compile_monitor(sc, e_schema) for sc in e_scen)
    c_mon = tuple(compile_monitor(sc, c_schema, exact=False, template_id=sc['id'] + '-cons') for sc in c_scen)
    t = time.perf_counter(); e_res = run_multi_repair_pipeline(e_policy, e_schema, e_mon, timeout_ms=timeout_ms); e_sec = time.perf_counter() - t
    t = time.perf_counter(); c_res = run_multi_repair_pipeline(c_policy, c_schema, c_mon, timeout_ms=timeout_ms); c_sec = time.perf_counter() - t
    ok = ('CERTIFIED_SAFE', 'CERTIFIED_SAFE_PARTIAL_NORMALIZATION')
    V.require(e_res.certificate.status.value in ok and c_res.certificate.status.value in ok, 'repair not certified')
    e_before = frozenset().union(*(e_space.members(r) for r in e_source.values()))
    c_before = frozenset().union(*(c_space.members(r) for r in c_source.values()))
    e_after, c_after = truth_of(e_res.final_policy, e_space), truth_of(c_res.final_policy, c_space)
    e_guard = frozenset().union(*(pattern_mask(e_space, sc['terminal'], [{'attribute_id': sc['history_attribute_id'], 'op': 'eq', 'value': True}]) for sc in e_scen))
    c_guard = frozenset().union(*(pattern_mask(c_space, sc['terminal'], [{'attribute_id': 'history_g', 'op': 'eq', 'value': True}]) for sc in c_scen))
    V.require(e_after == e_before - e_guard, 'exact repair differs from factored repair')
    V.require(c_after == c_before - c_guard, 'conservative repair differs from aggregated factored repair')
    # Independent aggregated-monitor safety: any group prerequisite arms h_g; any group terminal with h_g is bad.
    c_cold = c_space.members(c_space.region([{'attribute_id': 'history_g', 'op': 'eq', 'value': False}]))
    c_hot = c_space.members(c_space.region([{'attribute_id': 'history_g', 'op': 'eq', 'value': True}]))
    can_arm = any(c_after & pattern_mask(c_space, sc['prerequisite']) & c_cold for sc in c_scen)
    c_safe = not (can_arm and any(c_after & pattern_mask(c_space, sc['terminal']) & c_hot for sc in c_scen))
    V.require(c_safe, 'aggregated monitor reaches bad state after conservative repair')
    # Projection of exact inputs onto the conservative space: h_g = OR of the exact bits.
    e_ids, c_ids = e_space.ids, c_space.ids
    base_ids = [a for a in e_ids if a not in exact_hist]

    def project(i):
        q = e_space.decode(i)
        return c_space.index({**{a: q[a] for a in base_ids}, 'history_g': any(q[h] for h in exact_hist)})
    # Original joint reachability over the exact product (pattern matching on finite inputs).
    requests = {}
    for i in e_before:
        q = e_space.decode(i); requests.setdefault(tuple(q[a] for a in base_ids), {a: q[a] for a in base_ids})
    start = tuple(False for _ in exact_hist); seen = {start}; pending = [start]
    while pending:
        hist = pending.pop()
        for q in requests.values():
            full = dict(q, **dict(zip(exact_hist, hist)))
            if e_space.index(full) not in e_before:
                continue
            nxt = tuple(h or V.pattern_matches(sc['prerequisite'], full) for h, sc in zip(hist, e_scen))
            if nxt not in seen:
                seen.add(nxt); pending.append(nxt)
    reachable_hist = seen
    affected = e_before & frozenset().union(*(pattern_mask(e_space, sc['terminal']) for sc in e_scen))
    excess = [i for i in affected if i in e_after and project(i) not in c_after]
    reverse = [i for i in affected if i not in e_after and project(i) in c_after]
    V.require(not reverse, 'conservative repair permits an exactly denied input')
    def hist_of(i):
        q = e_space.decode(i); return tuple(q[h] for h in exact_hist)
    excess_reachable = [i for i in excess if hist_of(i) in reachable_hist]
    exact_loss = len(e_before - e_after)
    exact_reach = sum(1 for i in e_before - e_after if hist_of(i) in reachable_hist)
    armable = [bool(e_before & pattern_mask(e_space, sc['prerequisite'])) for sc in e_scen]
    terminals_permitted = [len(e_before & pattern_mask(e_space, sc['terminal'], [{'attribute_id': h, 'op': 'eq', 'value': False} for h in exact_hist])) for sc in e_scen]
    return {'status': 'PASS', 'dataset': dataset.name, 'kind': kind, 'family': base['family'], 'gamma': gamma,
            'members': [list(m) for m in members], 'planted_members': min(gamma, len(planted)),
            'armable_members': sum(armable), 'terminal_requests_per_member': terminals_permitted,
            'exact_certificate': e_res.certificate.status.value, 'conservative_certificate': c_res.certificate.status.value,
            'conservative_independent_safe': c_safe,
            'exact_full_domain_loss': exact_loss, 'exact_reachable_loss': exact_reach,
            'excess_full_domain_loss': len(excess), 'excess_reachable_loss': len(excess_reachable),
            'exact_decision_inputs_evaluated': len(affected), 'reachable_history_vectors': len(reachable_hist),
            'history_vectors': 2 ** gamma, 'exact_seconds': e_sec, 'conservative_seconds': c_sec,
            'exact_final_occurrences': len(e_res.final_policy.rules), 'conservative_final_occurrences': len(c_res.final_policy.rules)}


# --------------------------------------------------------------------------------------------- controller

def run(args):
    out = args.out.resolve()
    if out.exists():
        raise SystemExit('output directory exists; choose a fresh path')
    for d in ('configs', 'inputs', 'validation', 'results'):
        (out / d).mkdir(parents=True)
    import z3
    java = subprocess.run(['java', '-version'], capture_output=True, text=True).stderr.splitlines()[:1]
    corpora = [('constructed-100', 100, 'distributed', 16, 64, ()), ('constructed-1000', 1000, 'distributed', 16, 64, ()),
               ('scaling-5000-distributed', 5000, 'distributed', 96, 96, ()),
               ('scaling-5000-terminal-cluster', 5000, 'terminal-cluster', 96, 96, ())]
    multi = [(f'multi3id-{n}-seed{seed}', n, 'distributed', 96, 96,
              ('multi_constraint_families=insert-delete,insert-delete,insert-delete', 'multi_constraint_context=disjoint'))
             for n in (1000, 5000) for seed in (20261117, 20261118, 20261119)]
    protocol = {'study': 'round-3 ablations and conservative binding', 'arms': ARMS, 'corpora': [c[0] for c in corpora],
                'binding_corpora': [c[0] for c in multi], 'gammas_singleton': [2, 4, 8], 'gammas_multi': [2, 3],
                'timeout_ms_per_query': args.timeout_ms, 'generator_jar_sha256': digest(JAR),
                'generator_source_sha256': digest(XACBENCH / 'src' / 'PaperDatasetGenerator.java'),
                'script_sha256': digest(Path(__file__)), 'base_validator_sha256': digest(XACBENCH / 'validate.py'),
                'environment': {'python_version': sys.version, 'z3': z3.get_version_string(), 'platform': platform.platform(),
                                'machine': platform.machine(), 'cpu_count': os.cpu_count(), 'java': java},
                'started_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
    (out / 'results' / 'protocol.json').write_text(json.dumps(protocol, indent=2) + '\n')
    ledger = out / 'results' / 'observations.jsonl'
    jobs = []
    for name, n, layout, s, r, extra in corpora + multi:
        seed = int(name.split('seed')[1]) if 'seed' in name else 20261117
        cfg = out / 'configs' / f'{name}.properties'
        cfg.write_text(config_text(n, seed, layout, s, r, extra).replace('safety_instances_per_family=1', 'safety_instances_per_family=0') if extra
                       else config_text(n, seed, layout, s, r))
        subprocess.run(['java', '-jar', str(JAR), '--config', str(cfg), '--output', str(out / 'inputs' / name)], check=True,
                       capture_output=True, text=True)
        for d in sorted((out / 'inputs' / name).iterdir()):
            if not d.is_dir() or 'baseline' in d.name:
                continue
            if extra:
                jobs += [('binding', name, d, str(g)) for g in (2, 3)]
            else:
                jobs += [('ablation', name, d, arm) for arm in ARMS]
                if 'insert-delete' in d.name and layout == 'distributed':
                    jobs += [('binding', name, d, str(g)) for g in ((2, 4, 8) if n <= 1000 else (2, 4))]
    for mode, corpus, d, param in jobs:
        before = tree_hashes(d)
        vdir = out / 'validation' / corpus / f'{d.name}--{mode}-{param}'
        if vdir.exists():
            raise SystemExit(f'validation path collision: {vdir}')
        started = time.perf_counter()
        proc = subprocess.run([sys.executable, str(Path(__file__)), 'worker', '--mode', mode, '--dataset', str(d), '--param', param,
                               '--timeout-ms', str(args.timeout_ms), '--output', str(vdir)], capture_output=True, text=True,
                              timeout=args.worker_timeout_s)
        summary = json.loads((vdir / 'summary.json').read_text()) if (vdir / 'summary.json').exists() else {'status': 'FAIL', 'stderr': proc.stderr[-2000:]}
        record = {'mode': mode, 'corpus': corpus, 'dataset': d.name, 'param': param, 'returncode': proc.returncode,
                  'process_wall_seconds': time.perf_counter() - started, 'inputs_unchanged': tree_hashes(d) == before, 'summary': summary}
        with ledger.open('a') as fh:
            fh.write(json.dumps(record) + '\n')
        print(f"{d.name} {mode} {param}: {summary.get('status')} {summary.get('certificate', summary.get('error', ''))}", flush=True)
    (out / 'results' / 'finished_utc.txt').write_text(time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()) + '\n')


def worker(args):
    out = args.output.resolve(); out.mkdir(parents=True)
    try:
        if args.mode == 'ablation':
            summary = ablation_worker(args.dataset.resolve(), args.param, args.timeout_ms)
        else:
            summary = binding_worker(args.dataset.resolve(), int(args.param), args.timeout_ms, out)
    except Exception as exc:
        summary = {'status': 'FAIL', 'error': str(exc), 'traceback': traceback.format_exc()}
    V.save(out / 'summary.json', summary)
    return 0 if summary['status'] == 'PASS' else 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='command', required=True)
    r = sub.add_parser('run'); r.add_argument('--out', type=Path, required=True)
    r.add_argument('--timeout-ms', type=int, default=5000); r.add_argument('--worker-timeout-s', type=int, default=7200)
    w = sub.add_parser('worker'); w.add_argument('--mode', choices=('ablation', 'binding'), required=True)
    w.add_argument('--dataset', type=Path, required=True); w.add_argument('--param', required=True)
    w.add_argument('--timeout-ms', type=int, default=5000); w.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    if args.command == 'run':
        run(args)
    else:
        raise SystemExit(worker(args))


if __name__ == '__main__':
    main()
