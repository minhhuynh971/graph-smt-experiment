"""Aggregate the round-3 stress and ablation/binding observations into the values used by the manuscript."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import statistics


def load(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


def rng(values):
    values = list(values)
    return (min(values), max(values)) if values else (None, None)


def stress(rows):
    out = {}
    fails = [r for r in rows if r['summary'].get('status') != 'PASS' or not r['inputs_unchanged']]
    out['runs'] = len(rows); out['failures'] = [(r['key'], r['spec'], r['summary'].get('error')) for r in fails]
    good = [r for r in rows if r['summary'].get('status') == 'PASS']
    out['certificates'] = dict(Counter(r['summary']['certificate'] for r in good))
    first = good and min(r['seed'] for r in good)
    single = [r for r in good if ',' not in r['spec']]
    multi = [r for r in good if ',' in r['spec']]
    out['distinct_single_configurations'] = len({(r['n'], r['m'], r['b'], r['v'], r['f'], r['spec']) for r in single})
    out['distinct_multi_configurations'] = len({(r['n'], r['m'], r['b'], r['v'], r['f'], r['spec']) for r in multi})
    # --- typed screening (first seed, single constraint, n=1000)
    screen = defaultdict(list)
    for r in single:
        if r['seed'] != first:
            continue
        s = r['summary']; ps = s['participant_study']
        screen[(r['n'], r['spec'], r['f'])].append({
            'participants': s['participants_first_constraint'],
            'exact': ps['exact-all']['smt_queries'], 'action': ps['action-index']['smt_queries'], 'graph': ps['graph-typed']['smt_queries'],
            'rej': s['graph_rejections_by_first_attribute'], 'sets': s['graph_rejections_by_deciding_attribute_set'],
            't_exact': ps['exact-all']['median_seconds'], 't_incr': ps['incremental-exact-all']['median_seconds'],
            't_action': ps['action-index']['median_seconds'], 't_graph': ps['graph-typed']['median_seconds']})
    table = {}
    for key, items in sorted(screen.items()):
        rej = Counter()
        for it in items:
            rej.update(it['rej'])
        table['|'.join(map(str, key))] = {
            'configs': len(items), 'participants': rng(it['participants'] for it in items),
            'smt_exact': rng(it['exact'] for it in items), 'smt_action_index': rng(it['action'] for it in items),
            'smt_graph': rng(it['graph'] for it in items),
            'rejections_by_first_attribute_total': dict(rej),
            'non_action_rejections_per_config': rng(sum(v for k, v in it['rej'].items() if k != 'action') for it in items),
            'ms_exact': [round(1000 * x, 1) for x in rng(it['t_exact'] for it in items)],
            'ms_incremental': [round(1000 * x, 1) for x in rng(it['t_incr'] for it in items)],
            'ms_action_index': [round(1000 * x, 1) for x in rng(it['t_action'] for it in items)],
            'ms_graph': [round(1000 * x, 1) for x in rng(it['t_graph'] for it in items)],
            'ratio_action_over_graph_median': round(statistics.median(it['t_action'] / it['t_graph'] for it in items), 2),
            'ratio_incr_over_graph_median': round(statistics.median(it['t_incr'] / it['t_graph'] for it in items), 2)}
    out['typed_screening'] = table
    # deciding-attribute sets overall
    sets = Counter()
    for r in single:
        if r['seed'] == first:
            sets.update(r['summary']['graph_rejections_by_deciding_attribute_set'])
    out['deciding_attribute_sets_total'] = dict(sets)
    # timing stability across seeds (spec res)
    seeds = defaultdict(list)
    for r in single:
        if r['spec'] == 'res':
            ps = r['summary']['participant_study']
            seeds[(r['n'], r['m'], r['b'], r['v'], r['f'])].append(ps['action-index']['median_seconds'] / ps['graph-typed']['median_seconds'])
    spread = [max(v) / min(v) for v in seeds.values() if len(v) > 1]
    out['res_action_over_graph_seed_spread_max'] = round(max(spread), 3) if spread else None
    # --- non-isolated distributions (single constraint, first seed)
    dist = defaultdict(list)
    for r in single:
        if r['seed'] != first:
            continue
        s = r['summary']; st = s['steps'][0]
        dist[r['n']].append({'participants': st['participants'], 'branches': st['generated_branches'],
                             'after_rewrite': st['occurrences_after_rewrite'], 'before_repair': st['occurrences_before_repair'],
                             'final_removed': st['final_cleanup_removed'], 'loss': s['full_domain_loss'], 'reach': s['reachable_loss'],
                             'growth': st['occurrences_after_rewrite'] - st['occurrences_before_repair'],
                             'pipeline_s': s['phase_wall_seconds']['pipeline'], 'multi_branch': st['generated_branches'] > st['participants'],
                             'must_allow_lost': s['must_allow_outside_guards_lost'], 'key': r['key'], 'spec': r['spec']})
    nd = {}
    for n, items in dist.items():
        def q(field):
            vals = sorted(it[field] for it in items)
            return {'min': vals[0], 'median': statistics.median(vals), 'max': vals[-1]}
        nd[n] = {f: q(f) for f in ('participants', 'branches', 'growth', 'final_removed', 'loss', 'reach', 'pipeline_s')}
        nd[n]['configs'] = len(items)
        nd[n]['multi_branch_configs'] = sum(it['multi_branch'] for it in items)
        nd[n]['must_allow_lost'] = sum(it['must_allow_lost'] for it in items)
        nd[n]['participant_histogram'] = dict(sorted(Counter(it['participants'] for it in items).items()))
        nd[n]['final_removed_nonzero'] = [(it['key'], it['spec'], it['final_removed']) for it in items if it['final_removed']]
    out['non_isolated'] = nd
    # --- interacting constraints
    inter = defaultdict(dict)
    for r in multi:
        if r['seed'] != first:
            continue
        s = r['summary']
        inter[(r['n'], r['m'], r['b'], r['v'], r['f'])][r['spec']] = {
            'truth': s['final_truth_sha256'], 'final_occ': s['final_occurrences'],
            'after_rewrite': [st['occurrences_after_rewrite'] for st in s['steps']],
            'participants': [st['participants'] for st in s['steps']],
            'branches': [st['generated_branches'] for st in s['steps']],
            'loss': s['full_domain_loss'], 'reach': s['reachable_loss'],
            'spurious': [p['spurious_unsafe'] for p in s['per_monitor_probes']],
            'probe_verdicts': [p['per_monitor_verdict'] for p in s['per_monitor_probes']],
            'pipeline_s': s['phase_wall_seconds']['pipeline']}
    orders = []
    for key, specs in inter.items():
        if 'res,sub' in specs and 'sub,res' in specs:
            a, b = specs['res,sub'], specs['sub,res']
            orders.append({'config': key, 'same_decision_function': a['truth'] == b['truth'], 'final_occ': (a['final_occ'], b['final_occ']),
                           'branches': (a['branches'], b['branches']), 'participants': (a['participants'], b['participants']),
                           'loss': (a['loss'], b['loss']), 'reach': (a['reach'], b['reach']), 'time': (a['pipeline_s'], b['pipeline_s'])})
    out['order_pairs'] = len(orders)
    out['order_same_decision'] = sum(o['same_decision_function'] for o in orders)
    out['order_different_final_occ'] = [o for o in orders if o['final_occ'][0] != o['final_occ'][1]]
    out['order_shared_participant_configs'] = len(orders)
    out['order_branch_difference'] = [o for o in orders if sum(o['branches'][0]) != sum(o['branches'][1])]
    out['order_examples'] = orders[:3]
    probes = Counter(); spurious_configs = []
    for key, specs in inter.items():
        for spec, v in specs.items():
            for verdict, sp in zip(v['probe_verdicts'], v['spurious']):
                probes[(spec, verdict, sp)] += 1
                if sp:
                    spurious_configs.append((key, spec))
    out['probe_outcomes'] = {f'{a}|{b}|{c}': n for (a, b, c), n in probes.items()}
    out['spurious_configs_m'] = {str(k): v for k, v in Counter(k[1] for k, _ in spurious_configs).items()}
    out['spurious_config_list'] = [str(k) + ' ' + s for k, s in spurious_configs]
    out['spurious_total'] = len(spurious_configs)
    loss_gap = []
    for key, specs in inter.items():
        for spec, v in specs.items():
            loss_gap.append((spec, v['loss'] - v['reach']))
    out['multi_loss_minus_reach'] = {f'{a}|{b}': n for (a, b), n in Counter(loss_gap).items()}
    return out


def ablation(rows):
    out = {'runs': len(rows), 'failures': [(r['dataset'], r['mode'], r['param'], r['summary'].get('error')) for r in rows
                                           if r['summary'].get('status') != 'PASS' or not r['inputs_unchanged']]}
    ab = defaultdict(dict)
    for r in rows:
        if r['mode'] != 'ablation' or r['summary'].get('status') != 'PASS':
            continue
        s = r['summary']
        ab[(r['corpus'], s['family'])][s['arm']] = {k: s[k] for k in ('certificate', 'independent_complete_safe', 'occurrences_before_repair',
            'occurrences_after_rewrite', 'final_occurrences', 'initial_removed', 'final_removed', 'participants', 'full_domain_loss',
            'reachable_loss', 'loss_outside_guard', 'guarded_inputs', 'must_allow_lost', 'must_allow_count', 'new_authorizations',
            'final_equals_factored_repair', 'pipeline_seconds', 'participants_match_declared', 'rewrites_faithful')}
    out['ablation'] = {f'{c}|{f}': v for (c, f), v in sorted(ab.items())}
    bd = []
    for r in rows:
        if r['mode'] != 'binding' or r['summary'].get('status') != 'PASS':
            continue
        s = r['summary']
        bd.append({k: s[k] for k in ('dataset', 'kind', 'family', 'gamma', 'planted_members', 'armable_members', 'exact_full_domain_loss',
                   'exact_reachable_loss', 'excess_full_domain_loss', 'excess_reachable_loss', 'history_vectors', 'reachable_history_vectors',
                   'exact_certificate', 'conservative_certificate', 'conservative_independent_safe', 'exact_seconds', 'conservative_seconds',
                   'terminal_requests_per_member')} | {'corpus': r['corpus']})
    out['binding'] = bd
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--stress', type=Path, required=True)
    ap.add_argument('--ablation', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    result = {'stress': stress(load(args.stress / 'results' / 'observations.jsonl')),
              'ablation_binding': ablation(load(args.ablation / 'results' / 'observations.jsonl'))}
    args.out.write_text(json.dumps(result, indent=1, default=str) + '\n')
    print(json.dumps(result, indent=1, default=str)[:6000])


if __name__ == '__main__':
    main()
