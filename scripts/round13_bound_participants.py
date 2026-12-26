#!/usr/bin/env python3
"""New Round 13 paired participant study: prepare, freeze, run, summarize.

Preparation generates explicit finite allowed sets without importing the system
under test. Freeze requires a separately retained source-freeze authorization.
Only run/worker import snapshotted analysis code. Existing results are untouched.
"""
from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import hashlib
import importlib.metadata
import itertools
import json
import os
from pathlib import Path
import platform
import random
import resource
import shutil
import statistics
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
PROJECT = ROOT / 'draft_v2_graph_smt'
DEFAULT_OUT = ROOT / 'journal-paper/artifacts/round-13-run'
NS = 'urn:oasis:names:tc:xacml:3.0:core:schema:wd-17'
XSD = 'http://www.w3.org/2001/XMLSchema#'
FN = 'urn:oasis:names:tc:xacml:1.0:function:'
ALGORITHM = 'urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:permit-overrides'
STRATEGIES = ('filtered', 'exact-all', 'exact-incremental')
PAIRS = {'insert-delete': ('delete', 'insert'),
         'forbidden-transitive': ('source-hop', 'target-hop'),
         'protected-state-modification': ('observe', 'modify')}
CATEGORIES = {'role': 'urn:oasis:names:tc:xacml:1.0:subject-category:access-subject',
              'resource': 'urn:oasis:names:tc:xacml:3.0:attribute-category:resource',
              'zone': 'urn:oasis:names:tc:xacml:3.0:attribute-category:environment',
              'history': 'urn:oasis:names:tc:xacml:3.0:attribute-category:environment',
              'action': 'urn:oasis:names:tc:xacml:3.0:attribute-category:action'}
LIMITS = {'solver_query_timeout_ms': 1000, 'cell_subprocess_wall_timeout_seconds': 60,
          'cell_cpu_soft_seconds': 55, 'cell_cpu_hard_seconds': 60,
          'cell_output_file_bytes': 52428800, 'cell_open_files': 256,
          'serialized_cells': True, 'parallel_workers': 1,
          'memory_hard_cap': None, 'memory_note': 'No hard memory cap; macOS ru_maxrss bytes retained.'}


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n', encoding='utf-8')


def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def command_output(command):
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    return {'command': command, 'returncode': result.returncode, 'stdout': result.stdout.strip(),
            'stderr': result.stderr.strip()}


def environment():
    import z3
    import defusedxml
    if sys.platform == 'darwin':
        dyld = ctypes.CDLL(None)
        dyld._dyld_image_count.restype = ctypes.c_uint32
        dyld._dyld_get_image_name.argtypes = [ctypes.c_uint32]
        dyld._dyld_get_image_name.restype = ctypes.c_char_p
        images = [dyld._dyld_get_image_name(i).decode() for i in range(dyld._dyld_image_count())]
        candidates = [p for p in images if Path(p).name.startswith('libz3')]
    else:
        candidates = sorted({line.split()[-1] for line in Path('/proc/self/maps').read_text().splitlines()
                             if '/libz3.' in line})
    if len(candidates) != 1:
        raise ValueError(f'Cannot establish unique loaded Z3 native library: {candidates}')
    native = str(Path(candidates[0]).resolve())
    packages = {name: importlib.metadata.version(name) for name in ('z3-solver', 'defusedxml')}
    package_bytes = {name: [{'relative_path': str(p.relative_to(Path(module.__file__).parent)),
                            'sha256': digest(p)}
                           for p in sorted(Path(module.__file__).parent.rglob('*.py'))]
                     for name, module in (('z3-solver', z3), ('defusedxml', defusedxml))}
    fields = {'captured_at_utc': now(), 'python_executable': sys.executable,
              'python_realpath': str(Path(sys.executable).resolve()), 'python_version': sys.version,
              'python_sha256': digest(Path(sys.executable).resolve()), 'platform': platform.platform(),
              'machine': platform.machine(), 'processor_python': platform.processor(),
              'logical_cpu_count': os.cpu_count(), 'packages': packages, 'z3_version': z3.get_version_string(),
              'package_python_file_identities': package_bytes,
              'z3_native_library_path': native, 'z3_native_library_sha256': digest(native),
              'cpu_affinity': 'os.sched_getaffinity unavailable; no affinity set'
                  if not hasattr(os, 'sched_getaffinity') else sorted(os.sched_getaffinity(0)),
              'virtualization': 'not independently established',
              'thread_environment': {key: os.environ.get(key) for key in
                  ('OMP_NUM_THREADS', 'OPENBLAS_NUM_THREADS', 'MKL_NUM_THREADS', 'VECLIB_MAXIMUM_THREADS')},
              'clock': vars(time.get_clock_info('perf_counter')),
              'sysctl': command_output(['sysctl', 'machdep.cpu.brand_string', 'hw.memsize',
                                         'hw.physicalcpu', 'hw.logicalcpu', 'kern.hv_vmm_present'])}
    return fields


def make_cell(family, density):
    prerequisite, terminal = PAIRS[family]
    domains = {'role': ['admin', 'analyst', 'guest'], 'resource': ['protected', 'public'],
               'zone': ['internal', 'external'], 'history': [False, True],
               'action': [prerequisite, terminal, 'read']}
    occurrences = []
    for i, role in enumerate(domains['role']):
        occurrences.append({'source_rule_id': f'terminal-{i}',
                            'allowed': {**domains, 'role': [role], 'action': [terminal],
                                        'resource': ['protected' if i < density else 'public'],
                                        'history': [True]}})
    for rid, role, obj, hist, action in (
            ('prerequisite', 'admin', 'protected', False, prerequisite),
            ('read-public', 'admin', 'public', False, 'read'),
            ('read-protected', 'analyst', 'protected', True, 'read')):
        occurrences.append({'source_rule_id': rid, 'allowed': {**domains, 'role': [role],
                            'resource': [obj], 'history': [hist], 'action': [action]}})
    guard = {**domains, 'action': [terminal], 'resource': ['protected'], 'history': [True]}
    # This oracle uses ONLY explicit input sets and Cartesian enumeration.
    # It does not parse XML, decode SMT, or call any importer/filter helper.
    keys = list(domains)
    truth = []
    for occurrence in occurrences:
        vals = []
        for row in itertools.product(*(domains[k] for k in keys)):
            request = dict(zip(keys, row))
            if all(request[k] in occurrence['allowed'][k] and request[k] in guard[k] for k in keys):
                vals.append(request)
        truth.append({'source_rule_id': occurrence['source_rule_id'], 'intersection': vals,
                      'participant': bool(vals)})
    return {'cell_id': f'{family}-p{density}', 'family': family, 'density': density,
            'domains': domains, 'occurrences': occurrences, 'guard_allowed': guard,
            'truth_sets': truth, 'finite_domain_size': 72}


def source_xml(cell):
    ET.register_namespace('', NS)
    tag = lambda name: '{' + NS + '}' + name
    root = ET.Element(tag('Policy'), PolicyId=cell['cell_id'], RuleCombiningAlgId=ALGORITHM)
    ET.SubElement(root, tag('Target'))
    for occurrence in cell['occurrences']:
        rule = ET.SubElement(root, tag('Rule'), RuleId=occurrence['source_rule_id'], Effect='Permit')
        all_of = ET.SubElement(ET.SubElement(ET.SubElement(rule, tag('Target')), tag('AnyOf')), tag('AllOf'))
        for attribute, values in occurrence['allowed'].items():
            if values == cell['domains'][attribute]:
                continue
            if len(values) != 1:
                raise ValueError('This bounded XML generator requires singleton constrained sets')
            dtype = 'boolean' if attribute == 'history' else 'string'
            match = ET.SubElement(all_of, tag('Match'), MatchId=FN + dtype + '-equal')
            literal = ET.SubElement(match, tag('AttributeValue'), DataType=XSD + dtype)
            value = values[0]
            literal.text = 'true' if value is True else 'false' if value is False else value
            ET.SubElement(match, tag('AttributeDesignator'), AttributeId=attribute,
                          Category=CATEGORIES[attribute], DataType=XSD + dtype, MustBePresent='true')
    ET.indent(root)
    return ET.tostring(root, encoding='utf-8', xml_declaration=True) + b'\n'


def prepare(out):
    if (out / 'protocol.json').exists():
        raise ValueError('Preparation already exists; do not overwrite frozen planning records')
    out.mkdir(parents=True, exist_ok=True)
    protocol = {'study_id': 'round13-bound-participants-v1', 'prepared_at_utc': now(),
        'purpose': 'New principal bounded post-normalization paired participant comparison',
        'historical_identity_recovery': False, 'cells': 9, 'occurrences_per_cell': 6,
        'measured_repetitions_per_cell': 30, 'warmup_repetitions_per_cell': 1,
        'families': list(PAIRS), 'participant_counts': [1, 2, 3], 'strategies': list(STRATEGIES),
        'order': 'All six strategy permutations repeated five times per cell, shuffled with seed 1313+cell_index; warmup order fixed',
        'order_seed': 1313, 'bootstrap_seed': 131300, 'bootstrap_resamples': 2000,
        'timed_scope': 'One complete participant analysis including context/formula construction, graph screening where enabled, SMT queries, and witness formatting; excludes XML import, initial redundancy normalization, output writes, and worker startup',
        'normalization': 'Import XML; graph compile; verify_sequential on conservative candidate_ids; retain surviving occurrences; require conclusive normalization and equality check',
        'oracle': 'Explicit per-source-occurrence allowed sets and guard sets, independently enumerated over 72 total singleton valuations; source_rule_id maps identities only after import',
        'controls': 'All result occurrence IDs and full finite rule truth sets checked against explicit allowed sets before participant timing; all measured/warmup participant sets compared to independent truth sets',
        'inconclusive': 'Retain possible participants; separately report unknown/timeouts and errors. Do not convert conservative inclusion into exact oracle agreement',
        'failure_policy': 'Record all completed observations; retain worker stderr/failure; no silent retries or replacement. Disagreements and failures remain visible',
        'summaries': 'Per-cell median strategy elapsed ms; median per-pair exact-all/filtered and exact-incremental/filtered ratios, percentile bootstrap 95% intervals; raw and per-cell pooled descriptive counts. No significance test or end-to-end payback claim',
        'limits': LIMITS, 'scope': 'Six-occurrence rectangular finite typed shape; illustrative family action labels; no full whitelist, enterprise workload, independent replication, or measured normalization-cost/net-benefit claim'}
    write_json(out / 'protocol.json', protocol)
    write_json(out / 'strategy.json', {'strategies': list(STRATEGIES), 'functions': {
        'filtered': 'analyze_participants(use_graph_filter=True)',
        'exact-all': 'analyze_participants(use_graph_filter=False)',
        'exact-incremental': 'analyze_participants_incremental'}, 'shared_policy_and_guard_per_pair': True})
    write_json(out / 'resource-limits.json', LIMITS)
    for family, density in itertools.product(PAIRS, (1, 2, 3)):
        cell = make_cell(family, density)
        folder = out / 'inputs' / cell['cell_id']
        write_json(folder / 'expected.json', cell)
        attributes = []
        for attribute, domain in cell['domains'].items():
            side = {'role': 'user', 'resource': 'object', 'action': 'action'}.get(attribute, 'environment')
            attributes.append({'id': attribute, 'side': side,
                               'kind': 'boolean' if attribute == 'history' else 'categorical', 'domain': domain})
        write_json(folder / 'schema.json', {'action_id': 'action', 'attributes': attributes})
        (folder / 'policy.xml').write_bytes(source_xml(cell))
    write_json(out / 'preparation-receipt.json', {'prepared_at_utc': now(),
        'protocol_sha256': digest(out / 'protocol.json'), 'executed': False,
        'state': 'READY_WAITING_FOR_ROOT_SOURCE_FREEZE',
        'source_imports_or_measurements_during_preparation': False})
    print(json.dumps(load(out / 'preparation-receipt.json')))


def freeze(out, authorization):
    if (out / 'freeze.json').exists():
        raise ValueError('Source freeze already exists')
    auth = load(authorization)
    if auth.get('source_frozen') is not True:
        raise ValueError('Authorization must explicitly confirm source_frozen=true')
    shutil.copy2(authorization, out / 'root-source-freeze-authorization.json')
    snapshot = out / 'source-snapshot'
    files = list((PROJECT / 'src').rglob('*.py')) + [Path(__file__).resolve(),
             PROJECT / 'pyproject.toml', PROJECT / 'requirements-lock.txt']
    sources = []
    for path in sorted(files):
        relative = path.relative_to(PROJECT)
        target = snapshot / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
        sources.append({'path': str(relative), 'sha256': digest(target), 'size': target.stat().st_size})
    write_json(out / 'source-manifest.json', {'captured_at_utc': now(), 'files': sources,
        'git_head_at_freeze': command_output(['git', '-C', str(PROJECT), 'rev-parse', 'HEAD']),
        'git_status_at_freeze': command_output(['git', '-C', str(PROJECT), 'status', '--short']),
        'identity_basis': 'Exact snapshotted file bytes; Git HEAD alone does not describe working-tree bytes'})
    write_json(out / 'environment.json', environment())
    inputs = [{'path': str(path.relative_to(out)), 'sha256': digest(path), 'size': path.stat().st_size}
              for path in sorted((out / 'inputs').rglob('*')) if path.is_file()]
    write_json(out / 'input-manifest.json', {'captured_at_utc': now(), 'files': inputs})
    names = ('protocol.json', 'strategy.json', 'resource-limits.json', 'source-manifest.json',
             'input-manifest.json', 'environment.json', 'root-source-freeze-authorization.json')
    write_json(out / 'freeze.json', {'frozen_at_utc': now(), 'executed': False,
        'identities': {name: digest(out / name) for name in names}})
    print(json.dumps(load(out / 'freeze.json')))


def check_freeze(out):
    frozen = load(out / 'freeze.json')
    for name, expected in frozen['identities'].items():
        if digest(out / name) != expected:
            raise ValueError(f'Frozen identity changed: {name}')
    for entry in load(out / 'source-manifest.json')['files']:
        if digest(out / 'source-snapshot' / entry['path']) != entry['sha256']:
            raise ValueError(f'Source snapshot changed: {entry}')
    for entry in load(out / 'input-manifest.json')['files']:
        if digest(out / entry['path']) != entry['sha256']:
            raise ValueError(f'Frozen input changed: {entry}')
    env = load(out / 'environment.json')
    current = environment()
    for key in ('python_realpath', 'python_sha256', 'python_version', 'packages', 'package_python_file_identities', 'z3_native_library_sha256', 'platform', 'machine', 'thread_environment'):
        if env[key] != current[key]:
            raise ValueError(f'Environment changed since freeze: {key}')
    return {'freeze_sha256': digest(out / 'freeze.json'), **frozen['identities']}


def worker(out, cell_id, index):
    identity = check_freeze(out)
    resource.setrlimit(resource.RLIMIT_CPU, (LIMITS['cell_cpu_soft_seconds'], LIMITS['cell_cpu_hard_seconds']))
    resource.setrlimit(resource.RLIMIT_FSIZE, (LIMITS['cell_output_file_bytes'], LIMITS['cell_output_file_bytes']))
    resource.setrlimit(resource.RLIMIT_NOFILE, (LIMITS['cell_open_files'], LIMITS['cell_open_files']))
    sys.path.insert(0, str(out / 'source-snapshot/src'))
    from abac_filter_verify.schema import AttributeSchema
    from abac_filter_verify.normalize import normalize_file, NormalizedPolicy, Predicate, PredicateOp
    from abac_filter_verify.graph import build_graph
    from abac_filter_verify.containment import candidate_ids, admitted_values
    from abac_filter_verify.smt import compile_graph, SMTContext, predicate_to_smt
    from abac_filter_verify.verify import verify_sequential
    from abac_filter_verify.monitor import TerminalGuard
    from abac_filter_verify.participants import analyze_participants, analyze_participants_incremental
    from abac_filter_verify.certificates import canonical_hash
    import z3
    folder = out / 'inputs' / cell_id
    cell = load(folder / 'expected.json')
    schema = AttributeSchema.from_json(folder / 'schema.json')
    imported = normalize_file(folder / 'policy.xml', schema, max_dnf_terms=32)
    normalization = verify_sequential(compile_graph(build_graph(imported), schema),
                                     candidate_ids(imported, schema), timeout_ms=1000)
    policy = NormalizedPolicy(imported.id, tuple(r for r in imported.rules if r.id in normalization.retained_ids))
    if not normalization.final_equivalent or any(r.status not in ('sat', 'unsat') for r in normalization.results):
        raise AssertionError('Normalization inconclusive or not equivalent')
    if len(policy.rules) != 6 or len(imported.rules) != 6:
        raise AssertionError('Unexpected occurrence growth/removal')
    source_expected = {r['source_rule_id']: r for r in cell['occurrences']}
    if {r.source_rule_id for r in policy.rules} != set(source_expected):
        raise AssertionError('Occurrence identity mapping mismatch')
    guards = []
    for attribute, allowed in cell['guard_allowed'].items():
        if attribute == 'action' or allowed == cell['domains'][attribute]:
            continue
        spec = schema.get(attribute)
        guards.append(Predicate(attribute, spec.side, spec.kind, PredicateOp.EQ, allowed[0]))
    guard = TerminalGuard(cell['guard_allowed']['action'][0], tuple(guards), cell_id, True)
    expected_ids = sorted(r.id for r in policy.rules if next(t['participant'] for t in cell['truth_sets']
                                                          if t['source_rule_id'] == r.source_rule_id))
    # Exhaustive controls compare every admitted graph AND SMT rule truth set to
    # the explicit generator sets; expected decisions never use those helpers.
    context = SMTContext(schema)
    controls = {'valuations_per_rule': 72, 'rule_graph_disagreements': 0, 'rule_smt_disagreements': 0,
                'guard_graph_disagreements': 0, 'guard_smt_disagreements': 0, 'unknown': 0}
    keys = list(cell['domains'])
    requests = [dict(zip(keys, row)) for row in itertools.product(*(cell['domains'][k] for k in keys))]
    for rule in policy.rules:
        formula = z3.And(context.variables['action'] == context.value('action', rule.permission),
                         *(predicate_to_smt(p, context) for p in rule.predicates))
        allowed = source_expected[rule.source_rule_id]['allowed']
        for request in requests:
            expected = all(request[k] in allowed[k] for k in keys)
            graph_value = request['action'] == rule.permission and all(
                request[p.attribute_id] in admitted_values(p, schema) for p in rule.predicates)
            controls['rule_graph_disagreements'] += graph_value != expected
            substitutions = [(context.variables[k], context.value(k, value)) for k, value in request.items()]
            actual = z3.simplify(z3.substitute(formula, *substitutions))
            controls['rule_smt_disagreements'] += z3.is_true(actual) != expected
            controls['unknown'] += not (z3.is_true(actual) or z3.is_false(actual))
    guard_formula = z3.And(context.variables['action'] == context.value('action', guard.permission),
                           *(predicate_to_smt(p, context) for p in guard.predicates))
    for request in requests:
        expected = all(request[k] in cell['guard_allowed'][k] for k in keys)
        controls['guard_graph_disagreements'] += guard.matches(request, schema) != expected
        actual = z3.simplify(z3.substitute(guard_formula, *[(context.variables[k], context.value(k, v))
                                                       for k, v in request.items()]))
        controls['guard_smt_disagreements'] += z3.is_true(actual) != expected
        controls['unknown'] += not (z3.is_true(actual) or z3.is_false(actual))
    setup = {'cell_id': cell_id, 'recorded_at_utc': now(), 'identity': identity,
             'source_policy_sha256': digest(folder / 'policy.xml'), 'schema_sha256': digest(folder / 'schema.json'),
             'expected_sha256': digest(folder / 'expected.json'), 'imported_policy_hash': canonical_hash(imported),
             'normalized_policy_hash': canonical_hash(policy), 'guard_hash': canonical_hash(guard),
             'expected_ids': expected_ids, 'normalization_final_equivalent': normalization.final_equivalent,
             'normalization_removed_ids': list(normalization.removed_ids), 'controls': controls,
             'actual_limits': {name: list(resource.getrlimit(getattr(resource, name)))
                              for name in ('RLIMIT_CPU', 'RLIMIT_FSIZE', 'RLIMIT_NOFILE', 'RLIMIT_AS')},
             'environment_observed': environment()}
    write_json(out / 'raw' / (cell_id + '-setup.json'), setup)
    if any(controls[k] for k in controls if k != 'valuations_per_rule'):
        raise AssertionError('Independent truth-set control failed; details retained')
    orders = list(itertools.permutations(STRATEGIES)) * 5
    random.Random(1313 + index).shuffle(orders)
    output = out / 'raw' / (cell_id + '.jsonl')
    output.parent.mkdir(exist_ok=True)
    with output.open('x', encoding='utf-8') as stream:
        for rep in range(-1, 30):
            order = STRATEGIES if rep == -1 else orders[rep]
            record = {'cell_id': cell_id, 'repetition': rep, 'phase': 'warmup' if rep == -1 else 'measured',
                      'started_at_utc': now(), 'pid': os.getpid(), 'strategy_order': list(order),
                      'identity': identity, 'cell_setup_sha256': digest(out / 'raw' / (cell_id + '-setup.json')),
                      'expected_ids': expected_ids, 'strategies': {}}
            for strategy in order:
                queries = []
                def observer(result, elapsed):
                    queries.append({'rule_id': result.rule_id, 'status': result.status.value,
                        'possible_participant': result.possible_participant, 'solver_status': result.solver_status,
                        'query_ms': elapsed, 'witness': result.witness, 'rejection_attribute': result.rejection_attribute})
                started_utc = now()
                started = time.perf_counter_ns()
                if strategy == 'exact-incremental':
                    results = analyze_participants_incremental(policy, guard, schema, timeout_ms=1000, query_observer=observer)
                else:
                    results = analyze_participants(policy, guard, schema, use_graph_filter=strategy == 'filtered',
                                                   timeout_ms=1000, query_observer=observer)
                elapsed = (time.perf_counter_ns() - started) / 1e6
                possible = sorted(r.rule_id for r in results if r.possible_participant)
                unknown = sum(r.solver_status not in ('sat', 'unsat', 'not-run') for r in results)
                record['strategies'][strategy] = {'started_at_utc': started_utc, 'finished_at_utc': now(),
                    'elapsed_ms': elapsed, 'possible_ids': possible, 'queries': queries,
                    'smt_calls': sum(r.solver_status != 'not-run' for r in results),
                    'unknown_or_timeout': unknown, 'oracle_set_equal': possible == expected_ids,
                    'exact_oracle_agreement': possible == expected_ids and unknown == 0}
            record.update({'finished_at_utc': now(), 'ru_maxrss': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                           'ru_maxrss_unit': 'bytes' if sys.platform == 'darwin' else 'KiB',
                           'process_cpu_seconds': time.process_time()})
            stream.write(json.dumps(record, sort_keys=True) + '\n')
            stream.flush()
    print(json.dumps({'cell_id': cell_id, 'paired_units': 31, 'completed_at_utc': now()}))


def run(out):
    identity = check_freeze(out)
    if (out / 'execution-start.json').exists():
        raise ValueError('An execution was already started; no silent rerun')
    write_json(out / 'execution-start.json', {'started_at_utc': now(), 'identity': identity,
        'environment_observed': environment(), 'command': sys.argv, 'chronology': 'New execution after separate freeze'})
    cells = sorted(path.name for path in (out / 'inputs').iterdir() if path.is_dir())
    driver = out / 'source-snapshot/scripts/round13_bound_participants.py'
    receipts = []
    for index, cell in enumerate(cells):
        started = now()
        command = [sys.executable, str(driver), 'worker', '--out', str(out), '--cell', cell, '--index', str(index)]
        try:
            completed = subprocess.run(command, capture_output=True, text=True, timeout=60)
            receipt = {'cell_id': cell, 'started_at_utc': started, 'finished_at_utc': now(),
                       'returncode': completed.returncode, 'stdout': completed.stdout, 'stderr': completed.stderr}
        except subprocess.TimeoutExpired as exc:
            receipt = {'cell_id': cell, 'started_at_utc': started, 'finished_at_utc': now(),
                       'returncode': None, 'status': 'wall-timeout', 'stdout': str(exc.stdout), 'stderr': str(exc.stderr)}
        receipts.append(receipt)
        write_json(out / 'worker-receipts.json', receipts)
    write_json(out / 'execution-end.json', {'finished_at_utc': now(), 'identity': identity,
        'workers': len(receipts), 'failed_workers': sum(r['returncode'] != 0 for r in receipts)})
    summarize(out)


def interval(values, seed):
    rng = random.Random(seed)
    estimates = sorted(statistics.median(rng.choices(values, k=len(values))) for _ in range(2000))
    def percentile(p):
        i = (len(estimates) - 1) * p
        low = int(i)
        return estimates[low] + (estimates[min(low + 1, len(estimates) - 1)] - estimates[low]) * (i - low)
    return [percentile(.025), percentile(.975)]


def summarize(out):
    check_freeze(out)
    rows = []
    for path in sorted((out / 'raw').glob('*.jsonl')):
        rows += [json.loads(line) for line in path.read_text().splitlines() if line]
    measured = [r for r in rows if r['phase'] == 'measured']
    cells = []
    for index, cell_id in enumerate(sorted({r['cell_id'] for r in rows})):
        subset = [r for r in measured if r['cell_id'] == cell_id]
        if not subset:
            continue
        expected = load(out / 'inputs' / cell_id / 'expected.json')
        cell = {'cell_id': cell_id, 'family': expected['family'], 'participants': expected['density'],
                'normalized_occurrences': 6, 'measured_pairs': len(subset),
                'median_elapsed_ms': {s: statistics.median(r['strategies'][s]['elapsed_ms'] for r in subset) for s in STRATEGIES},
                'smt_calls_per_pair': {s: sorted({r['strategies'][s]['smt_calls'] for r in subset}) for s in STRATEGIES}}
        for other in ('exact-all', 'exact-incremental'):
            ratios = [r['strategies'][other]['elapsed_ms'] / r['strategies']['filtered']['elapsed_ms'] for r in subset]
            cell[other + '_over_filtered'] = {'median_paired_ratio': statistics.median(ratios),
                                            'bootstrap_95_percentile_interval': interval(ratios, 131300 + index)}
        cells.append(cell)
    observations = [v for r in rows for v in r['strategies'].values()]
    report = {'created_at_utc': now(), 'new_execution': True, 'measured_pairs': len(measured),
        'warmup_pairs': len(rows) - len(measured), 'strategy_observations_including_warmup': len(observations),
        'unknown_or_timeout_query_outcomes': sum(o['unknown_or_timeout'] for o in observations),
        'oracle_set_disagreement_strategy_observations': sum(not o['oracle_set_equal'] for o in observations),
        'nonexact_oracle_agreement_strategy_observations': sum(not o['exact_oracle_agreement'] for o in observations),
        'paired_strategy_set_disagreements': sum(len({tuple(o['possible_ids']) for o in r['strategies'].values()}) != 1 for r in rows),
        'failed_workers': load(out / 'execution-end.json')['failed_workers'], 'cells': cells,
        'limits': LIMITS, 'environment': load(out / 'environment.json'),
        'chronology': {'protocol_prepared_at': load(out / 'protocol.json')['prepared_at_utc'],
                       'frozen_at': load(out / 'freeze.json')['frozen_at_utc'],
                       'execution_started_at': load(out / 'execution-start.json')['started_at_utc'],
                       'execution_finished_at': load(out / 'execution-end.json')['finished_at_utc']}}
    write_json(out / 'summary.json', report)
    manifest = [{'path': str(p.relative_to(out)), 'sha256': digest(p), 'size': p.stat().st_size}
                for p in sorted(out.rglob('*')) if p.is_file() and p.name != 'result-manifest.json'
                and '__pycache__' not in p.parts]
    write_json(out / 'result-manifest.json', {'captured_at_utc': now(), 'files': manifest})
    print(json.dumps({k: v for k, v in report.items() if k not in ('cells', 'environment')}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=('prepare', 'freeze', 'run', 'worker', 'summarize'))
    parser.add_argument('--out', type=Path, default=DEFAULT_OUT)
    parser.add_argument('--authorization', type=Path)
    parser.add_argument('--cell')
    parser.add_argument('--index', type=int, default=0)
    args = parser.parse_args()
    out = args.out.resolve()
    if args.phase == 'prepare': prepare(out)
    elif args.phase == 'freeze': freeze(out, args.authorization)
    elif args.phase == 'run': run(out)
    elif args.phase == 'worker': worker(out, args.cell, args.index)
    else: summarize(out)


if __name__ == '__main__':
    main()
