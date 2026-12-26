"""Correctness and reporting controls for the generated scaling study."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'src')]
from experiments.run_corpus_scaling import configuration, finite_construction, compile_scenario, arm_order, Controller
from abac_filter_verify.schema import AttributeSchema
from abac_filter_verify.normalize import normalize_file
from abac_filter_verify.pipeline import run_repair_pipeline


@pytest.fixture(scope='module')
def jar():
    subprocess.run(['sh', str(ROOT / 'tools/xacbench/build.sh')], check=True, capture_output=True)
    return ROOT / 'tools/xacbench/build/paper-profile.jar'

def generate(jar, folder, layout, n=100):
    folder.mkdir()
    config = folder / 'config.properties'
    config.write_text(configuration(n, 20261117, layout, domain_size=10))
    subprocess.run(['java', '-jar', str(jar), '--config', str(config), '--output', str(folder / 'inputs')],
                   check=True, capture_output=True)
    return folder / 'inputs'


@pytest.mark.parametrize('layout,independent', [('distributed', 12), ('terminal-cluster', 9)])
def test_generator_witnesses_counts_and_motif_oracle(jar, tmp_path, layout, independent):
    inputs = generate(jar, tmp_path / 'one', layout)
    second = generate(jar, tmp_path / 'two', layout)
    corpus = json.loads((inputs / 'corpus.json').read_text())
    assert len(corpus['datasets']) == 4
    for entry in corpus['datasets']:
        dataset = inputs / entry['directory']
        *_, model, source, truth, before, motifs = finite_construction(dataset)
        assert len(source) == 100
        assert len(model['expected_independently_redundant_source_ids']) == independent
        assert (dataset / 'policy.xml').read_bytes() == (second / entry['directory'] / 'policy.xml').read_bytes()
        if entry['family'] != 'baseline':
            scenario = json.loads((dataset / 'scenario.json').read_text())
            assert len(scenario['terminal_source_ids']) == (5 if layout == 'terminal-cluster' else 1)


@pytest.mark.parametrize('family', ['insert-delete', 'forbidden-transitive', 'protected-state-modification'])
def test_cleanup_ablation_reduces_cluster_participants_and_preserves_decisions(jar, tmp_path, family):
    inputs = generate(jar, tmp_path / 'generated', 'terminal-cluster')
    dataset = inputs / ('n100-' + family + '-0')
    schema = AttributeSchema.from_json(dataset / 'schema.json')
    policy = normalize_file(dataset / 'policy.xml', schema)
    monitor = compile_scenario(json.loads((dataset / 'scenario.json').read_text()), schema)
    phases = []
    cleaned = run_repair_pipeline(policy, schema, monitor, timeout_ms=5000, phase_observer=lambda name, elapsed: phases.append((name, elapsed)))
    direct = run_repair_pipeline(policy, schema, monitor, timeout_ms=5000, initial_cleanup=False)
    assert cleaned.initial_normalization is not None
    assert direct.initial_normalization is None
    assert len(cleaned.certificate.participant_ids) == 1
    assert len(direct.certificate.participant_ids) == 5
    assert cleaned.certificate.status.value == direct.certificate.status.value == 'CERTIFIED_SAFE'
    assert any(name == 'initial-cleanup.screen' for name, _ in phases)
    assert any(name == 'final-safety' for name, _ in phases)
    v, _, _, space, _, _, _, before, _ = finite_construction(dataset)
    from abac_filter_verify.graph import build_graph
    truths = []
    for result in [cleaned, direct]:
        regions = v.graph_regions(build_graph(result.final_policy), space)
        truths.append(frozenset().union(*(space.members(r) for r in regions.values())))
    assert truths[0] == truths[1]
    assert truths[0] < before


def test_insufficient_domain_capacity_is_rejected(jar, tmp_path):
    config = tmp_path / 'too-small.properties'
    config.write_text(configuration(10000, 20261117, 'distributed', domain_size=16))
    result = subprocess.run(['java', '-jar', str(jar), '--config', str(config), '--output', str(tmp_path / 'bad')], capture_output=True, text=True)
    assert result.returncode != 0
    assert 'domain capacity' in result.stderr
    assert not (tmp_path / 'bad').exists()


def test_first_arm_alternates_without_random_environment_confounding():
    assert arm_order(0, 0) == arm_order(1, 1)
    assert arm_order(0, 0) == arm_order(0, 1)[::-1]


def test_wall_timeout_and_budget_exhaustion_are_not_success(tmp_path):
    from argparse import Namespace
    controller = Controller(tmp_path, Namespace(budget_hours=0.01))
    row = controller.execute([sys.executable, '-c', 'import time; time.sleep(10)'], 'timeout-control', 'control', 0.05)
    assert row['status'] == 'TIMEOUT'
    assert row['executed'] is True
    controller.deadline = 0
    row = controller.execute([sys.executable, '-c', 'raise RuntimeError()'], 'budget-control', 'control', 1)
    assert row['status'] == 'NOT_RUN_BUDGET'
    assert row['executed'] is False


def test_failed_pilot_is_not_reexecuted_inside_audit(tmp_path, monkeypatch):
    from argparse import Namespace
    controller = Controller(tmp_path, Namespace(budget_hours=1, warmups=1, repeats=3))
    controller.datasets = [dict(key=f'case-{family}', size=100, seed=1, layout='distributed', family=family, path=tmp_path)
                           for family in ['baseline', 'insert-delete']]
    monkeypatch.setattr(controller, 'generate', lambda sizes, seeds: True)
    calls = []
    def worker(kind, entry, *args):
        calls.append((kind, entry['family']))
        return {'status': 'PASS'}
    monkeypatch.setattr(controller, 'worker', worker)
    monkeypatch.setattr(controller, 'pair', lambda *args: False)
    monkeypatch.setattr(controller, 'finalize', lambda *args: None)
    controller.run([100], [1])
    assert ('audit', 'baseline') in calls
    assert ('audit', 'insert-delete') not in calls
    assert controller.audits['case-insert-delete'] == 'NOT_RUN_PILOT_FAILURE'


def test_warmups_and_unpaired_measurements_do_not_enter_effect_summary(tmp_path):
    from argparse import Namespace
    controller = Controller(tmp_path, Namespace(budget_hours=1, repeats=1))
    controller.decision('Synthetic reporting control, not an experimental observation')
    controller.audits['sample'] = 'PASS'
    def row(arm, stage, repeat, seconds):
        return {'key': 'sample', 'size': 100, 'layout': 'distributed', 'family': 'insert-delete',
                'seed': 1, 'stage': stage, 'repetition': repeat, 'arm': arm, 'status': 'PASS',
                'executed': True, 'timed_workflow_seconds': seconds, 'phase_seconds': {'participants': seconds},
                'process_peak_rss_bytes_at_workflow_end': 100, 'participants': 1, 'pipeline_smt_query_count': 1,
                'final_decision_mask_sha256': 'equal'}
    controller.observations = [row('cleanup-first', 'measured', 0, 2), row('direct-repair', 'measured', 0, 1),
                               row('cleanup-first', 'warmup', 0, 1000), row('direct-repair', 'warmup', 0, 1000),
                               row('cleanup-first', 'measured', 1, 1000)]
    controller.finalize([100], [1])
    summaries = json.loads((tmp_path / 'seed-summaries.json').read_text())
    assert len(summaries) == 1
    assert summaries[0]['complete_pairs'] == 1
    assert summaries[0]['cleanup-first']['median_seconds'] == 2
    assert summaries[0]['median_paired_cleanup_over_direct_ratio'] == 2
