"""Round-3 stress study: typed screening, non-isolated participants, interacting constraints.

For every grid point this script
1. writes a generator configuration with the stress keys (tools/xacbench/src/PaperDatasetGenerator.java),
2. generates the inputs with tools/xacbench/build/paper-profile.jar,
3. runs tools/xacbench/validate_stress.py in a fresh worker process for each constraint spec, and
4. re-hashes the inputs and appends the worker summary to results/observations.jsonl.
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

ROOT = Path(__file__).resolve().parents[1]
XACBENCH = ROOT / 'tools' / 'xacbench'
JAR = XACBENCH / 'build' / 'paper-profile.jar'
SUBJECTS = ','.join(f's{i:02d}' for i in range(96))
RESOURCES = ','.join(f'o{i:03d}' for i in range(96))
FULL_SPECS = ['pair', 'res', 'sub', 'res,sub', 'sub,res', 'pair,res', 'pair,res,sub']


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def tree_hashes(root):
    return {str(p.relative_to(root)): digest(p) for p in sorted(Path(root).rglob('*')) if p.is_file()}


def grid(args):
    points = []
    for n, m, b, v, f in itertools.product([1000], [1, 4, 16, 64, 96], [1, 3], [None, 2], [0, 50]):
        points.append((n, m, b, v, f, args.seeds[0], FULL_SPECS))
        for seed in args.seeds[1:]:
            points.append((n, m, b, v, f, seed, ['res']))
    if args.large:
        for m, f in itertools.product([1, 16, 96], [0, 50]):
            points.append((5000, m, 3, 2, f, args.seeds[0], ['res', 'res,sub', 'sub,res']))
    return points


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--seeds', default='20261117,20261118,20261119')
    ap.add_argument('--repetitions', type=int, default=5)
    ap.add_argument('--timeout-ms', type=int, default=5000)
    ap.add_argument('--worker-timeout-s', type=int, default=3600)
    ap.add_argument('--large', action='store_true', help='add the n=5000 grid points')
    args = ap.parse_args()
    args.seeds = [int(s) for s in args.seeds.split(',')]
    out = args.out.resolve()
    if out.exists():
        ap.error('output directory exists; choose a fresh path')
    for d in ('configs', 'inputs', 'validation', 'results'):
        (out / d).mkdir(parents=True)
    import z3
    java = subprocess.run(['java', '-version'], capture_output=True, text=True).stderr.splitlines()[:1]
    points = grid(args)
    protocol = {'study': 'round-3 stress study', 'points': len(points), 'specs_full': FULL_SPECS,
                'grid': 'n=1000: m in {1,4,16,64,96}, x=m-1, b in {1,3}, v in {none,2}, f in {0,50}; first seed all specs, other seeds spec res only'
                        + ('; n=5000: m in {1,16,96}, b=3, v=2, f in {0,50}, first seed, specs res, res+sub, sub+res' if args.large else ''),
                'domain': '96 subjects x 96 resources x levels {-1,0,1,2,3}; actions read/delete/insert; motifs floor(0.04n)/floor(0.02n)/floor(0.02n)',
                'repetitions_participant_timing': args.repetitions, 'timeout_ms_per_query': args.timeout_ms,
                'worker_timeout_s': args.worker_timeout_s, 'seeds': args.seeds,
                'generator_jar_sha256': digest(JAR), 'generator_source_sha256': digest(XACBENCH / 'src' / 'PaperDatasetGenerator.java'),
                'validator_sha256': digest(XACBENCH / 'validate_stress.py'), 'base_validator_sha256': digest(XACBENCH / 'validate.py'),
                'environment': {'python_executable': sys.executable, 'python_version': sys.version, 'z3': z3.get_version_string(),
                                'platform': platform.platform(), 'machine': platform.machine(), 'cpu_count': os.cpu_count(), 'java': java},
                'started_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
    (out / 'results' / 'protocol.json').write_text(json.dumps(protocol, indent=2) + '\n')
    ledger = out / 'results' / 'observations.jsonl'
    for n, m, b, v, f, seed, specs in points:
        x = m - 1
        key = f'n{n}-m{m}-x{x}-b{b}-v{"none" if v is None else v}-f{f}-seed{seed}'
        cfg = out / 'configs' / f'{key}.properties'
        lines = [f'source_rules={n}', f'duplicate_copies={n * 4 // 100}', f'subset_rules={n * 2 // 100}',
                 f'union_rules={n * 2 // 100}', 'safety_instances_per_family=0', f'seed={seed}',
                 'duplicate_layout=distributed', f'subject.values={SUBJECTS}', f'resource.values={RESOURCES}',
                 'level.values=-1,0,1,2,3', f'stress_participant_subjects={m}', f'stress_cross_resources={x}',
                 f'stress_level_bands={b}', f'stress_shared_action_percent={f}']
        if v is not None:
            lines.append(f'stress_guard_level_min={v}')
        cfg.write_text('\n'.join(lines) + '\n')
        gen_dir = out / 'inputs' / key
        subprocess.run(['java', '-jar', str(JAR), '--config', str(cfg), '--output', str(gen_dir)], check=True,
                       capture_output=True, text=True)
        dataset = next(p for p in gen_dir.iterdir() if p.is_dir() and '-stress-' in p.name)
        before = tree_hashes(dataset)
        for spec in specs:
            vdir = out / 'validation' / f'{key}--{spec.replace(",", "+")}'
            started = time.perf_counter()
            try:
                proc = subprocess.run([sys.executable, str(XACBENCH / 'validate_stress.py'), '--dataset', str(dataset),
                                       '--framework-root', str(ROOT), '--spec', spec, '--timeout-ms', str(args.timeout_ms),
                                       '--repetitions', str(args.repetitions), '--output', str(vdir)],
                                      capture_output=True, text=True, timeout=args.worker_timeout_s)
                rc = proc.returncode
            except subprocess.TimeoutExpired:
                rc = 'timeout'
            summary_path = vdir / 'summary.json'
            summary = json.loads(summary_path.read_text()) if summary_path.exists() else {'status': 'FAIL', 'error': f'no summary (rc={rc})'}
            record = {'key': key, 'n': n, 'm': m, 'x': x, 'b': b, 'v': v, 'f': f, 'seed': seed, 'spec': spec,
                      'returncode': rc, 'process_wall_seconds': time.perf_counter() - started,
                      'inputs_unchanged': tree_hashes(dataset) == before, 'summary': summary}
            with ledger.open('a') as fh:
                fh.write(json.dumps(record) + '\n')
            print(f"{key} {spec}: {summary.get('status')} {summary.get('certificate', summary.get('error', ''))[:80]}", flush=True)
    (out / 'results' / 'finished_utc.txt').write_text(time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()) + '\n')


if __name__ == '__main__':
    main()
