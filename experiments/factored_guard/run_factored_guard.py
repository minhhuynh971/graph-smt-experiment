"""Occurrence-local repair vs factored-guard enforcement of the same safety repair.

Usage:
  python run_factored_guard.py --out OUTDIR            # runs every instance, each in a fresh worker process
  python run_factored_guard.py --worker KEY --out OUTDIR  (internal)

Instances (seed 20261117 only):
  constructed n1000 (regenerated into OUTDIR/inputs by the frozen paper-profile.jar),
  constructed n5000 (reused from output/paper-studies/opt-n5000-3seeds),
  stress n1000/n5000 m in {1,16,96}, b=3, v=2 (level-bounded guard), f=0, constraint 'res'
  (reused from output/paper-studies/round3-stress-20261212, schema reduced to history_res as in validate_stress.py).
No file of the package or the paper is modified.
"""
from __future__ import annotations

import argparse
from dataclasses import replace
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'src'), str(ROOT / 'experiments'), str(ROOT)]
SEED = 20261117
FAMILIES = {'ID': 'insert-delete', 'FT': 'forbidden-transitive', 'PM': 'protected-state-modification'}
STRESS = ROOT / 'output/paper-studies/round3-stress-20261212/inputs'
N5000 = ROOT / 'output/paper-studies/opt-n5000-3seeds/results/inputs'


def instances(out):
    items = []
    for n, base in ((1000, out / 'inputs'), (5000, N5000)):
        for layout in ('distributed', 'terminal-cluster'):
            for short, fam in FAMILIES.items():
                d = base / f'n{n}-{layout}-seed{SEED}' / f'n{n}-{fam}-0'
                items.append({'key': f'constructed-n{n}-{layout}-{short}', 'kind': 'constructed', 'n': n,
                              'layout': layout, 'family': short, 'dataset': str(d), 'scenario': str(d / 'scenario.json')})
    for n in (1000, 5000):
        for m in (1, 16, 96):
            g = f'n{n}-m{m}-x{m-1}-b3-v2-f0-seed{SEED}'
            d = STRESS / g / f'n{n}-stress-m{m}-x{m-1}-b3-v2-f0'
            items.append({'key': f'stress-n{n}-m{m}-b3-v2-f0-res', 'kind': 'stress', 'n': n, 'm': m,
                          'layout': 'distributed', 'family': 'ID(res)', 'dataset': str(d),
                          'scenario': str(d / 'scenario-res.json')})
    return items


# ---------------------------------------------------------------- helpers
def atoms(rule):
    return len(rule.predicates) + 1  # +1: the action equality that every rule carries


def size(policy):
    return {'rules': len(policy.rules), 'atoms': sum(atoms(r) for r in policy.rules)}


def permitted_set(policy, schema, hist):
    from abac_filter_verify.safety import _permitted_requests_for_state
    out = set()
    for h in (False, True):
        for r in _permitted_requests_for_state(policy, schema, hist, h):
            out.add(tuple(sorted((k, str(v)) for k, v in r.items())))
    return out


def factored_safety(policy, schema, monitor):
    """check_safety on the factored decision function F_policy AND NOT G (same BFS, guard filter added)."""
    from abac_filter_verify.safety import _permitted_requests_for_state
    from abac_filter_verify.monitor import MonitorState
    guard = monitor.guard
    reachable = {monitor.initial_state}
    pending = [monitor.initial_state]
    while pending:
        state = pending.pop(0)
        for request in _permitted_requests_for_state(policy, schema, monitor.template.history_attribute_id,
                                                     monitor.history_value(state)):
            if guard.matches(request, schema):
                continue  # the single factored guard denies it
            succ = monitor.transition(state, request, schema)
            if succ is MonitorState.BAD:
                return 'UNSAFE'
            if succ not in reachable:
                reachable.add(succ); pending.append(succ)
    return 'CERTIFIED_SAFE'


def guard_atoms(guard, schema):
    from abac_filter_verify.containment import admitted_values
    deny = len(guard.predicates) + 1
    complement = sum(len(schema.get(p.attribute_id).domain) - len(admitted_values(p, schema) & frozenset(schema.get(p.attribute_id).domain))
                     for p in guard.predicates)
    complement += len(schema.get(schema.action_id).domain) - 1
    return deny, complement


def timed(f):
    t = time.perf_counter(); v = f(); return v, time.perf_counter() - t


# ---------------------------------------------------------------- worker
def worker(item, out, reps, timeout_ms):
    import z3
    from abac_filter_verify.schema import AttributeSchema
    from abac_filter_verify.normalize import normalize_file, NormalizedPolicy
    from abac_filter_verify.pipeline import run_repair_pipeline, _normalize
    from abac_filter_verify.participants import analyze_participants, ParticipantStatus
    from abac_filter_verify.rewrite import rewrite_policy, strengthen_rule, _guard_formula
    from abac_filter_verify.safety import check_safety
    from abac_filter_verify.graph import build_graph
    from abac_filter_verify.smt import compile_graph, SMTContext
    from run_corpus_scaling import compile_scenario
    z3.set_param('timeout', timeout_ms)
    d = Path(item['dataset'])
    scenario = json.loads(Path(item['scenario']).read_text())
    schema_path = d / 'schema.json'
    if item['kind'] == 'stress':
        full = json.loads(schema_path.read_text())
        red = {'action_id': full['action_id'], 'attributes': [a for a in full['attributes']
               if not a['id'].startswith('history_') or a['id'] == scenario['history_attribute_id']]}
        schema_path = out / 'work' / f"{item['key']}-schema-reduced.json"
        schema_path.parent.mkdir(parents=True, exist_ok=True)
        schema_path.write_text(json.dumps(red) + '\n')
    schema = AttributeSchema.from_json(schema_path)
    P = normalize_file(d / 'policy.xml', schema)
    monitor = compile_scenario(scenario, schema)
    guard = monitor.guard
    hist = monitor.template.history_attribute_id
    rec = {'instance': item, 'source_rules': len(P.rules)}

    # ---- timings: occurrence-local (full pipeline with phase breakdown) and factored, warmup + reps
    ol_runs, fac_runs = [], []
    for rep in range(reps + 1):
        phases = {}
        def obs(name, el):
            if el is not None:
                phases[name] = phases.get(name, 0.0) + el
        res, t_full = timed(lambda: run_repair_pipeline(P, schema, monitor, timeout_ms=timeout_ms,
                                                       initial_cleanup=True, phase_observer=obs))
        sumph = lambda pre: sum(v for k, v in phases.items() if k.startswith(pre))
        ol = {'full_pipeline_s': t_full, 'initial_cleanup_s': sumph('initial-cleanup'),
              'initial_safety_s': phases.get('initial-safety', 0.0), 'identity_cert_s': phases.get('identity-certificate', 0.0),
              'participants_s': phases.get('participants', 0.0), 'rewrite_fidelity_s': phases.get('rewrite-fidelity', 0.0),
              'final_cleanup_s': sumph('final-cleanup'), 'final_safety_s': phases.get('final-safety', 0.0)}
        ol['repair_step_s'] = ol['participants_s'] + ol['rewrite_fidelity_s']
        ol['repair_plus_certification_s'] = ol['repair_step_s'] + ol['final_cleanup_s'] + ol['final_safety_s']
        N = res.normalized_policy
        # factored: construct guard (trivial), certify by the same complete reachability on F_P AND NOT G
        _, t_con = timed(lambda: {'deny_rule': (guard.permission, guard.predicates)})
        fs_raw, t_safe_raw = timed(lambda: factored_safety(P, schema, monitor))
        fs_N, t_safe_N = timed(lambda: factored_safety(N, schema, monitor))
        # SMT equivalence: (F_P AND NOT G) XOR F_final unsat (audit; needs the OL result)
        def smt_eq():
            ctx = SMTContext(schema)
            cp = compile_graph(build_graph(P), schema); cf = compile_graph(build_graph(res.final_policy), schema)
            s = z3.Solver(); s.set(timeout=timeout_ms)
            s.add(z3.Xor(z3.And(cp.formula(), z3.Not(_guard_formula(guard, ctx))), cf.formula()))
            return str(s.check())
        eq, t_eq = timed(smt_eq)
        fac = {'construct_s': t_con, 'reachability_on_source_P_s': t_safe_raw, 'reachability_on_cleaned_N_s': t_safe_N,
               'smt_equivalence_vs_OL_final_s': t_eq, 'safety_P': fs_raw, 'safety_N': fs_N, 'smt_equivalence': eq}
        fac['factored_total_s'] = t_con + t_safe_raw
        if rep > 0:
            ol_runs.append(ol); fac_runs.append(fac)
    med = lambda runs, k: statistics.median(r[k] for r in runs)
    rec['occurrence_local_runs'] = ol_runs; rec['factored_runs'] = fac_runs
    rec['occurrence_local_median'] = {k: med(ol_runs, k) for k in ol_runs[0]}
    rec['factored_median'] = {k: med(fac_runs, k) for k in fac_runs[0] if k.endswith('_s')}
    rec['certificate'] = res.certificate.status.value
    rec['factored_safety'] = {'P': fac_runs[0]['safety_P'], 'N': fac_runs[0]['safety_N']}
    rec['smt_equivalence_factored_vs_OL'] = fac_runs[0]['smt_equivalence']  # 'unsat' = identical

    N, R, F = res.normalized_policy, res.repaired_policy, res.final_policy
    parts = [p.rule_id for p in res.participants if p.status is ParticipantStatus.CONFIRMED]
    byid = {r.id: r for r in N.rules}
    rec['participants'] = len(parts)
    rec['participant_status_counts'] = {s.value: sum(1 for p in res.participants if p.status is s) for s in ParticipantStatus}
    rec['generated_rules'] = sum(len(w.generated_rule_ids) for w in res.rewrites)

    # ---- finite-enumeration decision equality
    (S_final, S_fac), t_enum = timed(lambda: (permitted_set(F, schema, hist),
        {q for q in permitted_set(P, schema, hist) if not guard.matches(_req(q, schema), schema)}))
    rec['finite_equality'] = {'identical': S_final == S_fac, 'permitted_final': len(S_final), 'permitted_factored': len(S_fac),
                              'decision_domain_size': _domain(schema), 'seconds': t_enum}

    # ---- sizes
    gd, gc = guard_atoms(guard, schema)
    flat = NormalizedPolicy(N.id + '#flat', tuple(b for r in N.rules for b in strengthen_rule(r, guard, schema)))
    rec['size'] = {
        'source_P': size(P), 'after_initial_cleanup_N': size(N),
        'occurrence_local_repaired_before_final_cleanup': size(R), 'occurrence_local_final': size(F),
        'factored_deny_rule_on_P': {'rules': len(P.rules) + 1, 'atoms': size(P)['atoms'] + gd, 'guard_atoms': gd},
        'factored_deny_rule_on_N': {'rules': len(N.rules) + 1, 'atoms': size(N)['atoms'] + gd, 'guard_atoms': gd},
        'factored_permit_only_target_on_N': {'rules': len(N.rules), 'atoms': size(N)['atoms'] + gc, 'target_atoms_complement_matches': gc},
        'factored_flattened_into_every_rule_on_N': size(flat)}
    if item['n'] <= 1000:
        (flat_clean, rcpt), t_fc = timed(lambda: _normalize(flat, schema, timeout_ms))
        rec['size']['factored_flattened_then_phase3_cleanup'] = {**size(flat_clean), 'seconds': t_fc,
                                                                 'final_equivalent': rcpt.final_equivalent}

    # ---- maintenance (a): later edit adds a permit rule inside G
    p0 = byid[parts[0]]
    edits = {'copy_of_participant': replace(p0, id=p0.id + '#edit-copy'),
             'broadened_participant_no_user_preds': replace(p0, id=p0.id + '#edit-broad', user=())}
    rec['maintenance_add'] = {}
    for name, new in edits.items():
        Fe = NormalizedPolicy(F.id + '#edit', F.rules + (new,))
        before, t_det = timed(lambda: check_safety(Fe, schema, monitor).status.value)
        pr, t_p = timed(lambda: analyze_participants(NormalizedPolicy('new', (new,)), guard, schema, timeout_ms=timeout_ms))
        ids = {x.rule_id for x in pr if x.status is ParticipantStatus.CONFIRMED}
        (Fr, _), t_rw = timed(lambda: rewrite_policy(Fe, ids, guard, schema, timeout_ms=timeout_ms))
        after, t_re = timed(lambda: check_safety(Fr, schema, monitor).status.value)
        (Fc, _), t_cl = timed(lambda: _normalize(Fr, schema, timeout_ms))
        Ne = NormalizedPolicy(N.id + '#edit', N.rules + (new,))
        fac_after, t_fs = timed(lambda: factored_safety(Ne, schema, monitor))
        rec['maintenance_add'][name] = {
            'OL_safety_after_edit_before_rescreen': before, 'OL_detect_reachability_s': t_det,
            'OL_new_rule_is_participant': bool(ids), 'OL_participant_query_s': t_p, 'OL_rewrite_fidelity_s': t_rw,
            'OL_reachability_s': t_re, 'OL_recert_s': t_p + t_rw + t_re, 'OL_optional_final_cleanup_s': t_cl,
            'OL_safety_after_rescreen': after, 'OL_rules_after_rescreen_and_cleanup': len(Fc.rules),
            'factored_safety_after_edit_no_analysis': fac_after, 'factored_optional_reverification_s': t_fs}

    # ---- maintenance (b): what an edit to the restriction re-permits inside G (finite enumeration)
    def inside_G(policy):
        return sum(1 for q in permitted_set(policy, schema, hist) if guard.matches(_req(q, schema), schema))
    rec['maintenance_remove'] = {'factored_guard_removed_repermitted_in_G': inside_G(N)}
    per = []
    for pid in parts:
        per.append(inside_G(NormalizedPolicy('one', (byid[pid],))))
    rec['maintenance_remove']['OL_one_rule_reverted_repermitted_in_G'] = {
        'min': min(per), 'median': statistics.median(per), 'max': max(per), 'sum': sum(per)}
    rec['maintenance_remove']['OL_delete_one_generated_branch_repermitted_in_G'] = 0  # deletion only removes permits
    # verify the 0 claim for one branch
    gen_ids = {g for w in res.rewrites for g in w.generated_rule_ids}
    any_gen = next((r.id for r in F.rules if r.id in gen_ids), None)
    if any_gen:
        rec['maintenance_remove']['OL_delete_one_generated_branch_checked'] = inside_G(
            NormalizedPolicy('d', tuple(r for r in F.rules if r.id != any_gen)))
    rec['review'] = {'factored_rules_to_read': 1, 'OL_rules_carrying_restriction_before_cleanup': rec['generated_rules'],
                     'OL_source_rules_touched': len(parts),
                     'OL_generated_rules_surviving_final_cleanup': sum(1 for r in F.rules if r.id in gen_ids)}
    return rec


def _req(q, schema):
    out = {}
    for k, v in q:
        dom = schema.get(k).domain
        out[k] = next(x for x in dom if str(x) == v)
    return out


def _domain(schema):
    n = 1
    for a in schema.attributes:
        n *= len(a.domain)
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--worker')
    ap.add_argument('--reps', type=int, default=3)
    ap.add_argument('--timeout-ms', type=int, default=5000)
    ap.add_argument('--only', default='')
    a = ap.parse_args()
    out = a.out.resolve()
    items = {i['key']: i for i in instances(out)}
    if a.worker:
        rec = worker(items[a.worker], out, a.reps, a.timeout_ms)
        (out / 'raw').mkdir(exist_ok=True, parents=True)
        (out / 'raw' / f'{a.worker}.json').write_text(json.dumps(rec, indent=2, default=str) + '\n')
        return
    import z3
    env = {'host': platform.node(), 'platform': platform.platform(), 'machine': platform.machine(), 'cpu_count': os.cpu_count(),
           'python': sys.version, 'python_executable': sys.executable, 'z3': z3.get_version_string(),
           'started_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'reps': a.reps, 'warmups': 1,
           'timeout_ms': a.timeout_ms, 'argv': sys.argv}
    (out / 'environment.json').write_text(json.dumps(env, indent=2) + '\n')
    for key in items:
        if a.only and a.only not in key:
            continue
        t = time.perf_counter()
        p = subprocess.run([sys.executable, __file__, '--out', str(out), '--worker', key, '--reps', str(a.reps),
                            '--timeout-ms', str(a.timeout_ms)], capture_output=True, text=True)
        print(key, 'rc', p.returncode, f'{time.perf_counter()-t:.1f}s', p.stderr[-800:] if p.returncode else '', flush=True)


if __name__ == '__main__':
    main()
