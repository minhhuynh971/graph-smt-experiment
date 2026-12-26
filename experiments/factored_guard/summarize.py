"""Collect raw/*.json into summary.json and summary.md."""
import json
import sys
from pathlib import Path

out = Path(sys.argv[1]).resolve()
recs = [json.loads(p.read_text()) for p in sorted((out / 'raw').glob('*.json'))]
env = json.loads((out / 'environment.json').read_text())
ms = lambda s: f'{1000 * s:.1f}'
rows = []
for r in recs:
    ol, fa, sz, ma = r['occurrence_local_median'], r['factored_median'], r['size'], r['maintenance_add']
    rows.append({
        'key': r['instance']['key'], 'participants': r['participants'], 'generated_rules': r['generated_rules'],
        'OL_repair_ms': ms(ol['repair_step_s']), 'OL_repair_plus_cert_ms': ms(ol['repair_plus_certification_s']),
        'OL_full_pipeline_ms': ms(ol['full_pipeline_s']), 'OL_initial_cleanup_ms': ms(ol['initial_cleanup_s']),
        'FAC_total_ms': ms(fa['factored_total_s']), 'FAC_smt_eq_ms': ms(fa['smt_equivalence_vs_OL_final_s']),
        'OL_rules_atoms_pre': f"{sz['occurrence_local_repaired_before_final_cleanup']['rules']}/{sz['occurrence_local_repaired_before_final_cleanup']['atoms']}",
        'OL_rules_atoms_final': f"{sz['occurrence_local_final']['rules']}/{sz['occurrence_local_final']['atoms']}",
        'FAC_deny_on_P': f"{sz['factored_deny_rule_on_P']['rules']}/{sz['factored_deny_rule_on_P']['atoms']}",
        'FAC_deny_on_N': f"{sz['factored_deny_rule_on_N']['rules']}/{sz['factored_deny_rule_on_N']['atoms']}",
        'FAC_target_on_N': f"{sz['factored_permit_only_target_on_N']['rules']}/{sz['factored_permit_only_target_on_N']['atoms']} (+{sz['factored_permit_only_target_on_N']['target_atoms_complement_matches']})",
        'add_copy_OL_recert_ms': ms(ma['copy_of_participant']['OL_recert_s']),
        'add_copy_states': f"{ma['copy_of_participant']['OL_safety_after_edit_before_rescreen']}->{ma['copy_of_participant']['OL_safety_after_rescreen']}; FAC {ma['copy_of_participant']['factored_safety_after_edit_no_analysis']}",
        'add_broad_OL_recert_ms': ms(ma['broadened_participant_no_user_preds']['OL_recert_s']),
        'add_broad_states': f"{ma['broadened_participant_no_user_preds']['OL_safety_after_edit_before_rescreen']}->{ma['broadened_participant_no_user_preds']['OL_safety_after_rescreen']}; FAC {ma['broadened_participant_no_user_preds']['factored_safety_after_edit_no_analysis']}",
        'repermit_guard_removed': r['maintenance_remove']['factored_guard_removed_repermitted_in_G'],
        'repermit_one_OL_rule_reverted': r['maintenance_remove']['OL_one_rule_reverted_repermitted_in_G'],
        'smt_eq': r['smt_equivalence_factored_vs_OL'], 'finite_eq': r['finite_equality']['identical'],
        'certificate': r['certificate'],
        'flat_cleanup': sz.get('factored_flattened_then_phase3_cleanup'),
        'flat': sz['factored_flattened_into_every_rule_on_N'],
    })
(out / 'summary.json').write_text(json.dumps({'environment': env, 'rows': rows}, indent=2) + '\n')
L = ['# Factored guard vs occurrence-local repair', '', f"Host {env['host']} ({env['platform']}, {env['cpu_count']} CPUs), Python {env['python'].split()[0]}, z3 {env['z3']}; "
     f"seed 20261117; {env['reps']} timed reps + {env['warmups']} warmup per instance, medians; per-query timeout {env['timeout_ms']} ms.", '',
     '| instance | part. | OL repair ms | OL repair+cert ms | OL full ms | FAC total ms | FAC SMT-eq ms | OL rules/atoms pre | OL final | FAC deny on P | FAC deny on N | FAC permit target on N | add-copy OL recert ms | add-broad OL recert ms | re-permitted in G: guard removed / one OL rule reverted (median) | SMT eq | finite eq |',
     '|' + '---|' * 17]
for x in rows:
    L.append(f"| {x['key']} | {x['participants']} | {x['OL_repair_ms']} | {x['OL_repair_plus_cert_ms']} | {x['OL_full_pipeline_ms']} | {x['FAC_total_ms']} | {x['FAC_smt_eq_ms']} | "
             f"{x['OL_rules_atoms_pre']} | {x['OL_rules_atoms_final']} | {x['FAC_deny_on_P']} | {x['FAC_deny_on_N']} | {x['FAC_target_on_N']} | "
             f"{x['add_copy_OL_recert_ms']} | {x['add_broad_OL_recert_ms']} | {x['repermit_guard_removed']} / {x['repermit_one_OL_rule_reverted']['median']} | {x['smt_eq']} | {x['finite_eq']} |")
L += ['', 'Maintenance state transitions (OL before->after re-screen; factored without analysis):', '']
L += [f"- {x['key']}: copy {x['add_copy_states']}; broadened {x['add_broad_states']}; flattened factored {x['flat']} cleanup {x['flat_cleanup']}" for x in rows]
(out / 'summary.md').write_text('\n'.join(L) + '\n')
print('\n'.join(L))
