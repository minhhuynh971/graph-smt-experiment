"""Multi-constraint (|C| >= 2) repair study on xacBench paper-profile policies.

For every size, seed, and constraint configuration this script
1. writes a generator configuration (same domain and motif rates as the corpus-scaling study),
2. generates the inputs with tools/xacbench/build/paper-profile.jar (multi_constraint_families),
3. runs tools/xacbench/validate_multi.py in a fresh worker process, and
4. re-hashes the inputs and appends the worker summary to results/observations.jsonl.
"""
from __future__ import annotations

import argparse
import hashlib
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
CONFIGS = [
    ('k2-disjoint', 'insert-delete,forbidden-transitive', 'disjoint'),
    ('k2-shared', 'insert-delete,forbidden-transitive', 'shared'),
    ('k3-disjoint', 'insert-delete,forbidden-transitive,protected-state-modification', 'disjoint'),
    ('k3-shared', 'insert-delete,forbidden-transitive,protected-state-modification', 'shared'),
    ('k3-same-family', 'insert-delete,insert-delete,insert-delete', 'disjoint'),
]


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def tree_hashes(root):
    return {str(p.relative_to(root)): digest(p) for p in sorted(Path(root).rglob('*')) if p.is_file()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--sizes', default='1000,5000')
    ap.add_argument('--seeds', default='20261117,20261118,20261119')
    ap.add_argument('--timeout-ms', type=int, default=5000)
    ap.add_argument('--worker-timeout-s', type=int, default=7200)
    args = ap.parse_args()
    out = args.out.resolve()
    if out.exists():
        ap.error('output directory exists; choose a fresh path')
    (out / 'configs').mkdir(parents=True); (out / 'inputs').mkdir(); (out / 'validation').mkdir(); (out / 'results').mkdir()
    java = subprocess.run(['java', '-version'], capture_output=True, text=True).stderr.splitlines()[:1]
    import z3
    protocol = {'study': 'multi-constraint repair', 'sizes': args.sizes, 'seeds': args.seeds,
                'configs': [{'name': n, 'families': f, 'context': c} for n, f, c in CONFIGS],
                'domain': '96 subjects x 96 resources x levels {-1,0,1,2,3}; motifs floor(0.04n)/floor(0.02n)/floor(0.02n); distributed layout',
                'timeout_ms_per_query': args.timeout_ms, 'worker_timeout_s': args.worker_timeout_s,
                'generator_jar_sha256': digest(JAR), 'generator_source_sha256': digest(XACBENCH / 'src' / 'PaperDatasetGenerator.java'),
                'validator_sha256': digest(XACBENCH / 'validate_multi.py'), 'base_validator_sha256': digest(XACBENCH / 'validate.py'),
                'environment': {'python_executable': sys.executable, 'python_version': sys.version, 'z3': z3.get_version_string(),
                                'platform': platform.platform(), 'machine': platform.machine(), 'cpu_count': os.cpu_count(), 'java': java},
                'started_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
    (out / 'results' / 'protocol.json').write_text(json.dumps(protocol, indent=2) + '\n')
    ledger = out / 'results' / 'observations.jsonl'
    for size in [int(x) for x in args.sizes.split(',')]:
        for seed in [int(x) for x in args.seeds.split(',')]:
            for name, families, context in CONFIGS:
                key = f'n{size}-{name}-seed{seed}'
                cfg = out / 'configs' / f'{key}.properties'
                cfg.write_text('\n'.join([
                    f'source_rules={size}', f'duplicate_copies={size * 4 // 100}', f'subset_rules={size * 2 // 100}',
                    f'union_rules={size * 2 // 100}', 'safety_instances_per_family=0', f'seed={seed}',
                    'duplicate_layout=distributed', f'subject.values={SUBJECTS}', f'resource.values={RESOURCES}',
                    'level.values=-1,0,1,2,3', f'multi_constraint_families={families}', f'multi_constraint_context={context}']) + '\n')
                gen_dir = out / 'inputs' / key
                subprocess.run(['java', '-jar', str(JAR), '--config', str(cfg), '--output', str(gen_dir)], check=True,
                               capture_output=True, text=True)
                dataset = next(p for p in gen_dir.iterdir() if p.is_dir() and '-multi-' in p.name)
                before = tree_hashes(dataset)
                result_dir = out / 'validation' / key
                t0 = time.perf_counter()
                proc = subprocess.run([sys.executable, str(XACBENCH / 'validate_multi.py'), '--dataset', str(dataset),
                                       '--framework-root', str(ROOT), '--timeout-ms', str(args.timeout_ms), '--output', str(result_dir)],
                                      capture_output=True, text=True, timeout=args.worker_timeout_s)
                wall = time.perf_counter() - t0
                (result_dir / 'worker.log').write_text(proc.stdout + '\n--- stderr ---\n' + proc.stderr)
                summary = json.loads((result_dir / 'summary.json').read_text())
                unchanged = tree_hashes(dataset) == before
                row = {'key': key, 'size': size, 'seed': seed, 'config': name, 'families': families, 'context': context,
                       'return_code': proc.returncode, 'inputs_unchanged': unchanged, 'process_wall_seconds': wall, **summary}
                with ledger.open('a') as fh:
                    fh.write(json.dumps(row) + '\n')
                print(f"{key}: {summary.get('status')} pipeline={summary.get('pipeline_seconds', float('nan')):.1f}s "
                      f"wall={wall:.1f}s unchanged={unchanged}", flush=True)
    status = [json.loads(l) for l in ledger.read_text().splitlines()]
    ok = all(r['status'] == 'PASS' and r['return_code'] == 0 and r['inputs_unchanged'] for r in status)
    (out / 'results' / 'study-status.json').write_text(json.dumps(
        {'status': 'PASS' if ok else 'FAIL', 'executions': len(status), 'passed': sum(r['status'] == 'PASS' for r in status),
         'finished_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}, indent=2) + '\n')
    print('STUDY', 'PASS' if ok else 'FAIL', flush=True)


if __name__ == '__main__':
    main()
