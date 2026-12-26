"""Audit and consolidate a finished source-frozen corpus-scaling execution.

Reads experiment inputs/results; writes only a new analysis directory. It never
changes policy XML, source snapshots, raw measurements or the manuscript.
"""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path
import statistics
import shutil


def load(path):
    return json.loads(path.read_text())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit_ledger(ledger, raw, allow_open=False):
    starts, finishes = {}, {}
    for event in ledger:
        target = starts if event['event'] == 'start' else finishes
        assert event['task_id'] not in target, 'Duplicate ledger event: ' + event['task_id']
        target[event['task_id']] = event
    assert set(finishes) <= set(starts), 'A finish has no recorded start'
    for task, finish in finishes.items():
        start = starts[task]
        assert all(start[key] == finish[key] for key in ('sequence', 'kind', 'command', 'started_at_utc')), task
        assert finish['process_wall_seconds'] >= 0
    open_tasks = sorted(set(starts) - set(finishes))
    assert allow_open or not open_tasks, 'Unclosed ledger tasks: ' + ', '.join(open_tasks)
    observations = {row['task_id']: row for row in raw}
    assert len(observations) == len(raw), 'Duplicate raw observation'
    pipeline_tasks = {task for task, event in finishes.items() if event['kind'] == 'pipeline'}
    assert set(observations) == pipeline_tasks, 'Pipeline ledger/raw observation mismatch'
    for task in pipeline_tasks:
        assert observations[task]['status'] == finishes[task]['status'], task
        assert math.isclose(observations[task]['process_wall_seconds'], finishes[task]['process_wall_seconds'], rel_tol=1e-12), task
    return {'recorded_starts': len(starts), 'recorded_finishes': len(finishes),
            'open_tasks': open_tasks, 'pipeline_observations_matched': len(pipeline_tasks),
            'command_status_elapsed_correspondence_verified': True}


def consolidate(run):
    run = run.resolve()
    results = run / 'results'
    execution, summary = load(run / 'execution.json'), load(results / 'summary.json')
    if execution['status'] == 'RUNNING':
        raise RuntimeError('Wait for the study executor to finish before consolidation')
    analysis = run / 'analysis'
    analysis.mkdir(exist_ok=False)
    protocol = load(results / 'protocol.json')
    datasets = load(results / 'generated-datasets.json')
    ledger = [json.loads(line) for line in (results / 'run-ledger.jsonl').read_text().splitlines()]
    raw = [json.loads(line) for line in (results / 'raw-observations.jsonl').read_text().splitlines()]
    ledger_audit = audit_ledger(ledger, raw)
    completed_generation = [r['command'] for r in ledger if r['event'] == 'finish' and r['kind'] == 'generation' and r['status'] == 'PASS']
    from defusedxml import ElementTree
    dataset_checks = []
    for entry in datasets:
        group = f"n{entry['size']}-{entry['layout']}-seed{entry['seed']}"
        suffix = '' if entry['family'] == 'baseline' else '-0'
        directory = results / 'inputs' / group / f"n{entry['size']}-{entry['family']}{suffix}"
        manifest = load(directory / 'manifest.json')
        assert sha(directory / 'manifest.json') == entry['manifest_sha256']
        assert entry['generator_command'] in completed_generation
        for name, digest in manifest['hashes'].items():
            assert sha(directory / name) == digest, (directory, name)
        rules = [element for element in ElementTree.parse(directory / 'policy.xml').getroot().iter() if element.tag.split('}')[-1] == 'Rule']
        assert len(rules) == entry['size'] == manifest['source_rule_count']
        assert len({r.attrib['RuleId'] for r in rules}) == len(rules)
        assert all(r.attrib['Effect'] == 'Permit' for r in rules)
        dataset_checks.append({k: entry[k] for k in ('size', 'seed', 'layout', 'family')})
    assert load(results / 'input-integrity-result.json')['all_inputs_unchanged']
    preservation = load(results / 'manuscript-preservation.json')
    manuscript_guard_enabled = preservation.get('guard_enabled', bool(preservation.get('path')))
    if manuscript_guard_enabled:
        assert preservation.get('unchanged') is True, 'Manuscript byte preservation did not pass'
    else:
        assert preservation.get('unchanged') is None, 'An unconfigured manuscript guard must not claim verification'
    source_root = run / 'source-snapshot/draft_v2_graph_smt'
    for name, digest in protocol['source_hashes'].items():
        assert sha(source_root / name) == digest, 'Frozen source changed: ' + name
    pairs = defaultdict(dict)
    for row in raw:
        if row['stage'] != 'measured':
            continue
        key = tuple(row[k] for k in ('size', 'layout', 'family', 'seed', 'repetition'))
        assert row['arm'] not in pairs[key], 'Duplicate measurement arm'
        pairs[key][row['arm']] = row
    replay = []
    for size, layout, family, seed in sorted({key[:4] for key in pairs}):
        valid = [rows for key, rows in pairs.items() if key[:4] == (size, layout, family, seed)
                 and set(rows) == {'cleanup-first', 'direct-repair'}
                 and all(r['status'] == 'PASS' and summary['audits'].get(r['key']) == 'PASS' for r in rows.values())]
        if not valid:
            continue
        assert all(p['cleanup-first']['final_decision_mask_sha256'] == p['direct-repair']['final_decision_mask_sha256'] for p in valid)
        replay.append({'size': size, 'layout': layout, 'family': family, 'seed': seed, 'complete_pairs': len(valid),
            'median_paired_cleanup_over_direct_ratio': statistics.median(p['cleanup-first']['timed_workflow_seconds'] / p['direct-repair']['timed_workflow_seconds'] for p in valid),
            **{arm: {'median_seconds': statistics.median(p[arm]['timed_workflow_seconds'] for p in valid)} for arm in ('cleanup-first', 'direct-repair')}})
    reported = load(results / 'seed-summaries.json')
    assert len(reported) == len(replay)
    for actual in replay:
        expected = next(s for s in reported if all(s[k] == actual[k] for k in ('size', 'layout', 'family', 'seed')))
        assert expected['complete_pairs'] == actual['complete_pairs']
        assert math.isclose(expected['median_paired_cleanup_over_direct_ratio'], actual['median_paired_cleanup_over_direct_ratio'], rel_tol=1e-12)
        for arm in ('cleanup-first', 'direct-repair'):
            assert math.isclose(expected[arm]['median_seconds'], actual[arm]['median_seconds'], rel_tol=1e-12)
    audit = {'dataset_count_verified': len(dataset_checks), 'source_rule_count_verified': sum(d['size'] for d in dataset_checks),
             'dataset_count_by_size': dict(Counter(d['size'] for d in dataset_checks)),
             'generator_commands_matched_to_successful_executions': True,
             'all_xml_counts_unique_ids_and_permit_effects_verified': True, 'all_input_hashes_verified': True,
             'frozen_source_hashes_verified': True,
             'manuscript_guard_enabled': manuscript_guard_enabled,
             'manuscript_byte_preservation_verified': manuscript_guard_enabled and preservation.get('unchanged') is True,
             'paired_statistics_replayed': True, 'replayed_seed_summary_count': len(replay),
             'complete_measured_pairs': sum(s['complete_pairs'] for s in replay),
             'run_ledger_audit': ledger_audit,
             'input_hashes': {name: sha(results / name) for name in ('protocol.json', 'summary.json', 'raw-observations.jsonl', 'seed-summaries.json', 'generated-datasets.json')}}
    (analysis / 'consolidation-audit.json').write_text(json.dumps(audit, indent=2) + '\n')
    (analysis / 'replayed-paired-statistics.json').write_text(json.dumps(replay, indent=2) + '\n')
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    from matplotlib.ticker import LogLocator, LogFormatterSciNotation, NullFormatter
    colors = ['#1769aa', '#c34c25', '#4f8b35', '#9b51a5']
    curves = [(layout, arm) for layout in ('distributed', 'terminal-cluster') for arm in ('cleanup-first', 'direct-repair')]
    plot_files = []
    for metric, unit, stem in [('median_seconds', 'Workflow time (seconds)', 'workflow-time'),
                               ('median_peak_rss_bytes', 'Process peak RSS at workflow end (MiB)', 'peak-memory')]:
        fig, axes = plt.subplots(1, 3, figsize=(12, 4.2), layout='constrained')
        for ax, family in zip(axes, ('insert-delete', 'forbidden-transitive', 'protected-state-modification')):
            present = False
            plotted_values = []
            for color, (layout, arm) in zip(colors, curves):
                samples = [s for s in reported if s['family'] == family and s['layout'] == layout]
                x, y, low, high = [], [], [], []
                for size in protocol['sizes']:
                    values = [s[arm][metric] for s in samples if s['size'] == size]
                    if not values:
                        continue
                    scale = 1024 ** 2 if metric == 'median_peak_rss_bytes' else 1
                    values = [v / scale for v in values]
                    plotted_values.extend(values)
                    middle = statistics.median(values)
                    x.append(size); y.append(middle); low.append(middle - min(values)); high.append(max(values) - middle)
                if x:
                    present = True
                    ax.errorbar(x, y, yerr=[low, high], fmt='o', capsize=3, color=color, label=f'{layout}, {arm}')
            if not present:
                ax.text(.5, .5, 'No complete validated\nmeasured pairs', ha='center', va='center', transform=ax.transAxes)
            ax.set(xscale='log', yscale='log', xlabel='Source rules', title=family.replace('-', ' '))
            if plotted_values:
                lower = math.floor(math.log10(min(plotted_values)))
                upper = max(lower + 1, math.ceil(math.log10(max(plotted_values))))
                ax.set_ylim(10 ** lower, 10 ** upper)
            ax.yaxis.set_major_locator(LogLocator(base=10))
            ax.yaxis.set_major_formatter(LogFormatterSciNotation(base=10))
            ax.yaxis.set_minor_formatter(NullFormatter())
            ax.set_xticks(protocol['sizes'], [f'{n:,}' for n in protocol['sizes']])
            ax.grid(True, alpha=.2)
        axes[0].set_ylabel(unit)
        handles, labels = next(((ax.get_legend_handles_labels()) for ax in axes if ax.get_legend_handles_labels()[0]), ([], []))
        if handles:
            fig.legend(handles, labels, loc='outside lower center', ncol=2, fontsize=8)
        fig.suptitle('Validated measured pairs: points summarize seed medians; bars show their range', fontsize=10)
        for extension in ('png', 'pdf'):
            filename = f'{stem}.{extension}'; fig.savefig(analysis / filename, dpi=180); plot_files.append(filename)
        plt.close(fig)
    (analysis / 'plot-receipt.json').write_text(json.dumps({'renderer': 'matplotlib', 'version': matplotlib.__version__,
        'plots': {name: sha(analysis / name) for name in plot_files}, 'data': 'seed-summaries.json, replay-checked against raw measured pairs',
        'missing_values': 'Not imputed; pilot and warmup observations excluded', 'uncertainty': 'Descriptive range of available seed medians, not confidence intervals'}, indent=2) + '\n')
    shutil.copy2(Path(__file__).resolve(), analysis / 'consolidate_corpus_scaling.py')
    decisions = load(run / 'checks/implementation-decisions.json') if (run / 'checks/implementation-decisions.json').exists() else []
    text = ['# Consolidated implementation and experiment results', '', '**Experiment status: ' + summary['status'] + '**', '',
            f"Verified {len(dataset_checks)} generator-produced policy files containing {audit['source_rule_count_verified']:,} source rules. Input and frozen-source hashes passed.",
            ('The configured manuscript byte-preservation check passed.' if manuscript_guard_enabled else 'No manuscript guard was configured; no manuscript byte-preservation claim is made.'), '',
            f"The recorded study executed {summary['pipeline_arm_executions']} pipeline arms and retained {audit['complete_measured_pairs']} complete validated measured pairs. Elapsed study time: {summary['elapsed_seconds']/3600:.2f} hours; configured cap: {summary['budget_hours']} hours.", '',
            'The detailed completion matrix, seed medians, diagnostic baseline checks and limitations are in [the study report](../results/report.md). Pilot values and warmups are retained in the ledger but excluded from these paired summaries.', '',
            '## Decisions recorded during implementation and execution', '']
    text += ['- ' + d['decision'] for d in decisions]
    text += ['', 'The full automatic decision log is [decisions.md](../results/decisions.md). Actual generator, audit and timing commands and outcomes are in [run-ledger.csv](../results/run-ledger.csv).', '',
             'Operator decisions and their reasons are retained separately in [operator-decisions.jsonl](../checks/operator-decisions.jsonl). The [generator provenance inventory](../checks/generator-provenance-inventory.csv) maps each policy to its actual generation command, source count and hashes.', '',
             'The [portable replay guide](../checks/portable-replay-guide.md) records the observed dependency versions and replay commands. It documents reproducibility instructions; no second-host replay is claimed.', '',
             '## Exported figures', '', '![Workflow time](workflow-time.png)', '', '![Peak process memory](peak-memory.png)', '',
             'Figures use complete validated measured pairs. Missing or incomplete cells are not zero; descriptive seed ranges are not confidence intervals.', '',
             '## Verification and reproducibility', '',
             '- Implementation controls: 44 tests and 8 subtests passed; the separate 25-rule end-to-end smoke passed. Those controls are not pooled with the requested-size experiment.',
             '- `consolidation-audit.json` verifies generator provenance, XML counts, unique rule identities, Permit effects, input/source preservation and replayed paired statistics.',
             '- `../source-snapshot/draft_v2_graph_smt` and the per-dataset configurations retain the exact executing source. Replaying the snapshot driver directly permits a new output directory without requiring the original manuscript path.',
             '- These are deliberately constructed finite one-monitor layouts on one host. No asymptotic rate, general XACML conformance, operational effectiveness or deployment superiority follows.', '']
    acceptance_path = run / 'checks/native-source-acceptance/summary.json'
    text += ['## Native source acceptance', '']
    if acceptance_path.exists():
        acceptance = load(acceptance_path)
        text += [f"The separate post-study native source acceptance is **{acceptance['status']}**: {acceptance['passed_inputs']}/{acceptance['generated_inputs']} policies passed, with {acceptance['source_rule_witnesses_checked']:,} own-rule witnesses checked through the frozen importer.", '']
        text += ['[Acceptance receipts and fresh-worker ledger](../checks/native-source-acceptance/summary.json) preserve the complete per-input outcomes. These checks are outside pipeline timing and do not replace incomplete pipeline repetitions or full exact-all redundancy audits.', '']
    else:
        text += ['The all-input native source acceptance receipts are absent. XML/model/witness construction checks and completed pipeline postchecks do not by themselves establish native witness acceptance for every unexecuted input.', '']
    pilot_path = run / 'checks/pilot-rewrite-growth-control.json'
    if pilot_path.exists():
        pilot = load(pilot_path)
        pilot_rows = []
        for arm in ('cleanup-first', 'direct-repair'):
            recorded = pilot['observations'][arm]
            actual = next(row for row in raw if row['task_id'] == recorded['task_id'])
            assert actual['stage'] == 'pilot' and actual['status'] == 'PASS' and actual['arm'] == arm
            assert all(actual[name] == value for name, value in recorded.items()), 'Pilot mechanism receipt differs from retained observation'
            pilot_rows.append(actual)
        a, b = pilot_rows
        assert all(a[name] == b[name] for name in ('size', 'layout', 'family', 'seed', 'final_decision_mask_sha256'))
        text += ['## Separately retained pilot mechanism control', '',
                 f"The {a['source_rules']:,}-rule {a['layout']} {a['family']} pilot (seed {a['seed']}) illustrates the rewrite mechanism: cleanup first rewrote {a['occurrences_before_repair']:,} occurrences into {a['occurrences_after_rewrite']:,}; direct repair rewrote {b['occurrences_before_repair']:,} into {b['occurrences_after_rewrite']:,}. Final occurrence counts were {a['final_occurrences']:,}/{b['final_occurrences']:,}, with identical final decision masks. Participants were {a['participants']}/{b['participants']} and SMT-query counts were {a['pipeline_smt_query_count']}/{b['pipeline_smt_query_count']}, with cleanup-first/direct-repair workflow times of {a['timed_workflow_seconds']:.3f}/{b['timed_workflow_seconds']:.3f} seconds.", '',
                 '[Raw-field mapping and verification](../checks/pilot-rewrite-growth-control.json) bind these numbers to the retained pilot results. This single-seed pilot is excluded from measured summaries; its representation and query reductions do not establish repeatable total-runtime superiority.', '']
    (analysis / 'consolidated-report.md').write_text('\n'.join(text))
    return analysis


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=Path, required=True)
    print(consolidate(parser.parse_args().run))
