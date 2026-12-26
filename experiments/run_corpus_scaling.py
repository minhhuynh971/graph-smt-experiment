"""Source-frozen, serial corpus scaling and initial-cleanup ablation.

Generation is exclusively through PaperDatasetGenerator.java. Audits, timing,
warmups and incomplete executions are separate channels; no manuscript is edited.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
import hashlib
import importlib.util
import itertools
import json
import math
import os
from pathlib import Path
import platform
import resource
import signal
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'src'), str(ROOT)]
LAYOUTS = ('distributed', 'terminal-cluster')
FAMILIES = ('baseline', 'insert-delete', 'forbidden-transitive', 'protected-state-modification')
ARMS = ('cleanup-first', 'direct-repair')


class Inconclusive(RuntimeError):
    pass


def now():
    return datetime.now(timezone.utc).isoformat()


def load(path):
    return json.loads(Path(path).read_text())


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')
    temporary.replace(path)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def validation_module():
    name = 'scaling_source_validator'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, ROOT / 'tools/xacbench/validate.py')
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


def finite_construction(dataset):
    """Finite XML evaluator, separate from the native normalization/SMT path."""
    v = validation_module()
    manifest = load(dataset / 'manifest.json')
    for name, expected_hash in manifest['hashes'].items():
        require(sha(dataset / name) == expected_hash, 'input hash mismatch: ' + name)
    schema_data = load(dataset / 'schema.json')
    space = v.FiniteSpace(schema_data)
    model = load(dataset / 'semantic-model.json')
    source = v.source_regions(dataset / 'policy.xml', space)
    require(len(source) == len(model['rules']) == manifest['source_rule_count'], 'wrong source rule count')
    require(source == v.model_regions(model, space), 'XML differs from the generator semantic construction')
    require(all(all(values for values in region.values()) for region in source.values()), 'infeasible source rule; none may be discarded')
    motifs = v.motif_checks(model, source, space)
    truth = {rid: space.members(region) for rid, region in source.items()}
    before = frozenset().union(*truth.values())
    multiplicities = Counter(index for values in truth.values() for index in values)
    independent = {rid for rid, values in truth.items() if all(multiplicities[i] > 1 for i in values)}
    require(independent == set(model['expected_independently_redundant_source_ids']), 'unexpected independently redundant rules')
    witnesses = load(dataset / 'rule-witnesses.json')
    require(len(witnesses) == len(source) and {w['source_rule_id'] for w in witnesses} == set(source), 'missing or duplicated rule witnesses')
    for witness in witnesses:
        require(space.index(witness['request']) in truth[witness['source_rule_id']], 'source rule witness is invalid')
    return v, manifest, schema_data, space, model, source, truth, before, motifs


def prepare_worker(dataset, destination):
    v, manifest, raw, space, model, source, truth, before, motifs = finite_construction(dataset)
    if (dataset / 'scenario.json').exists():
        scenario = load(dataset / 'scenario.json')
        state = 'cold'
        for request in scenario['authorized_bad_trace']:
            require(request['history'] == (state != 'cold'), 'bad trace has an inconsistent projection')
            require(space.index(request) in before, 'bad trace event is unauthorized in the XML oracle')
            if state == 'armed' and v.pattern_matches(scenario['terminal'], request):
                state = 'bad'
            elif v.pattern_matches(scenario['prerequisite'], request):
                state = 'armed'
        require(state == 'bad', 'constructed trace does not reach the independent bad state')
    save(destination / 'motif-controls.json', motifs)
    return {'status': 'PASS', 'source_rules': len(source), 'feasible_source_rules': len(source),
            'excluded_source_rules': 0, 'finite_decision_domain_size': space.size,
            'independently_redundant_rules': len(model['expected_independently_redundant_source_ids']),
            'permit_count_before': len(before), 'generator': manifest['generator'],
            'scope': 'Separately parsed finite XML and motif oracle; not full-whitelist or external conformance certification.'}


def compile_scenario(scenario, schema):
    from abac_filter_verify.monitor import SafetyTemplate, TemplateFamily, EventPattern, compile_template
    from abac_filter_verify.normalize import Predicate, PredicateOp
    def event(pattern):
        return EventPattern(pattern['action'], tuple(Predicate(a['attribute_id'], schema.get(a['attribute_id']).side,
            schema.get(a['attribute_id']).kind, PredicateOp(a['op']), a['value']) for a in pattern['predicates']))
    return compile_template(SafetyTemplate(id=scenario['id'], family=TemplateFamily(scenario['family']),
        prerequisite=event(scenario['prerequisite']), terminal=event(scenario['terminal']),
        history_attribute_id=scenario['history_attribute_id'], binding_attribute_ids=tuple(scenario['binding_attribute_ids']),
        observable_attribute_ids=tuple(scenario['observable_attribute_ids']), exact=True, requires_system_state=False), schema)


def pipeline_worker(dataset, destination, args):
    import z3
    from abac_filter_verify.schema import AttributeSchema
    from abac_filter_verify.normalize import normalize_file, NormalizedPolicy
    from abac_filter_verify.pipeline import run_repair_pipeline
    from abac_filter_verify.graph import build_graph
    from abac_filter_verify.smt import compile_graph
    from abac_filter_verify.participants import analyze_participants
    from abac_filter_verify.evaluate import policy_permits
    z3.set_param('timeout', args.timeout_ms)
    manifest = load(dataset / 'manifest.json')
    for name, digest in manifest['hashes'].items():
        require(sha(dataset / name) == digest, 'input hash mismatch: ' + name)
    scenario = load(dataset / 'scenario.json')
    phases = {}
    def observe(name, elapsed):
        if elapsed is None:
            print(json.dumps({'phase': name, 'event': 'start', 'at_utc': now()}), flush=True)
        else:
            phases[name] = phases.get(name, 0.0) + elapsed
            print(json.dumps({'phase': name, 'event': 'end', 'seconds': elapsed}), flush=True)
    def timed(name, callback):
        observe(name, None)
        start = time.perf_counter()
        result = callback()
        observe(name, time.perf_counter() - start)
        return result
    # Imports, manifest hashing and scenario JSON reading precede the common timer.
    started = time.perf_counter()
    schema = timed('schema-load', lambda: AttributeSchema.from_json(dataset / 'schema.json'))
    policy = timed('source-normalization', lambda: normalize_file(dataset / 'policy.xml', schema))
    monitor = timed('monitor-compilation', lambda: compile_scenario(scenario, schema))
    result = run_repair_pipeline(policy, schema, monitor, timeout_ms=args.timeout_ms,
        initial_cleanup=args.arm == 'cleanup-first', phase_observer=observe)
    total_seconds = time.perf_counter() - started
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    peak_bytes = peak if sys.platform == 'darwin' else peak * 1024
    measurement = {'arm': args.arm, 'timed_workflow_seconds': total_seconds, 'phase_seconds': phases,
                   'process_peak_rss_bytes_at_workflow_end': peak_bytes,
                   'native_certificate_status': result.certificate.status.value,
                   'measurement_scope': 'Schema/XML loading through final pipeline certificate; excludes imports, hashes, scenario JSON read, independent audits and serialization.'}
    save(destination / 'measurement.json', measurement)
    print(json.dumps({'phase': 'independent-post-timing-checks', 'event': 'start'}), flush=True)
    v, manifest, raw, space, model, source, truth, before, motifs = finite_construction(dataset)
    require(len(policy.rules) == manifest['source_rule_count'], 'initial source/occurrence count differs')
    require({r.source_rule_id for r in policy.rules} == set(source), 'native source identity mismatch')
    by_source = {r.source_rule_id: r for r in policy.rules}
    for witness in load(dataset / 'rule-witnesses.json'):
        single = NormalizedPolicy(policy.id, (by_source[witness['source_rule_id']],))
        require(policy_permits(single, witness['request'], schema), 'native rule witness fails')
    if result.certificate.status.value != 'CERTIFIED_SAFE':
        if result.certificate.status.value in ('UNSAFE', 'INTERNAL_ANALYSIS_FAILURE'):
            raise AssertionError('pipeline safety/correctness failure: ' + result.certificate.status.value)
        raise Inconclusive('pipeline did not return complete CERTIFIED_SAFE: ' + result.certificate.status.value)
    for receipt in (result.initial_normalization, result.final_normalization):
        if receipt is not None and (not receipt.final_equivalent or any(q.status not in ('sat', 'unsat') for q in receipt.results)):
            raise Inconclusive('cleanup query or final equality was inconclusive')
    require((result.initial_normalization is None) == (args.arm == 'direct-repair'), 'skipped cleanup receipt is misreported')
    require(result.rewrites and all(r.faithful and r.verification_status == 'unsat' for r in result.rewrites), 'missing rewrite fidelity')
    state = monitor.initial_state
    trace = []
    for request in scenario['authorized_bad_trace']:
        require(request['history'] == monitor.history_value(state), 'native pre-repair projection mismatch')
        require(policy_permits(policy, request, schema), 'native bad trace step unauthorized')
        state = monitor.transition(state, request, schema)
        trace.append({'request': request, 'state': state.value})
    require(state.value == 'bad', 'native pre-repair bad trace missing')
    save(destination / 'pre-repair-bad-trace.json', trace)
    exact = analyze_participants(result.normalized_policy, monitor.guard, schema, use_graph_filter=False, timeout_ms=args.timeout_ms)
    if any(r.status.value == 'inconclusive' for r in (*exact, *result.participants)):
        raise Inconclusive('participant audit inconclusive')
    exact_set = {r.rule_id for r in exact if r.status.value == 'confirmed'}
    selected = {r.rule_id for r in result.participants if r.status.value == 'confirmed'}
    active = {r.id for r in result.normalized_policy.rules}
    terminal_ids = scenario.get('terminal_source_ids', [scenario['terminal_source_id']])
    expected_ids = {by_source[sid].id for sid in terminal_ids} & active
    require(exact_set == selected == expected_ids, 'participant completeness or constructed expectation mismatch')
    guard_atoms = [{'attribute_id': 'action', 'op': 'eq', 'value': scenario['terminal']['action']},
                   *scenario['terminal']['predicates'], {'attribute_id': 'history', 'op': 'eq', 'value': True}]
    guard = space.region(guard_atoms)
    expected_final = before - space.members(guard)
    final_graph = build_graph(result.final_policy)
    regions = v.graph_regions(final_graph, space)
    final = frozenset().union(*(space.members(r) for r in regions.values()))
    require(final == expected_final, 'final decision relation differs from XML-oracle guarded restriction')
    def mask(pattern):
        return space.members(space.region([{'attribute_id': 'action', 'op': 'eq', 'value': pattern['action']}, *pattern['predicates']]))
    cold = space.members(space.region([{'attribute_id': 'history', 'op': 'eq', 'value': False}]))
    armed = space.members(space.region([{'attribute_id': 'history', 'op': 'eq', 'value': True}]))
    independent_safe = not (bool(final & mask(scenario['prerequisite']) & cold) and bool(final & mask(scenario['terminal']) & armed))
    require(independent_safe, 'independent finite monitor reaches bad state')
    for request in scenario['must_allow_decision_inputs']:
        require(space.index(request) in before & final, 'must-allow authorization lost')
        require(policy_permits(result.final_policy, request, schema), 'native must-allow authorization lost')
    context = __import__('abac_filter_verify.smt', fromlist=['SMTContext']).SMTContext(schema)
    source_formula = z3.Or(*(space.formula(region, context, z3) for region in source.values()))
    expected_formula = z3.And(context.domain_constraint, source_formula, z3.Not(space.formula(guard, context, z3)))
    compiled_final = compile_graph(final_graph, schema)
    solver = z3.Solver(); solver.set(timeout=args.timeout_ms)
    solver.add(z3.Xor(expected_formula, compiled_final.formula()))
    verdict = solver.check()
    if verdict == z3.unknown:
        raise Inconclusive('independent factored SMT audit unknown: ' + solver.reason_unknown())
    require(verdict == z3.unsat, 'factored SMT decision equivalence failed')
    encoding_bytes = {}
    for name, stage_policy in [('before', policy), ('before_repair', result.normalized_policy),
                                ('after_rewrite', result.repaired_policy), ('final', result.final_policy)]:
        encoding_bytes[name] = len(compile_graph(build_graph(stage_policy), schema).formula().sexpr().encode())
    cleanup = result.initial_normalization
    counts = {'initial_deletion': len(cleanup.results) if cleanup else 0,
              'initial_cleanup_equivalence': 1 if cleanup else 0, 'identity_equivalence': 1,
              'participants': sum(r.solver_status != 'not-run' for r in result.participants),
              'rewrite_fidelity': len(result.rewrites), 'final_deletion': len(result.final_normalization.results),
              'final_cleanup_equivalence': 1}
    row = {**measurement, 'status': 'PASS', 'initial_cleanup': 'performed' if cleanup else 'SKIPPED_BY_ABLATION',
           'source_rules': len(policy.rules), 'occurrences_before_repair': len(result.normalized_policy.rules),
           'occurrences_after_rewrite': len(result.repaired_policy.rules), 'final_occurrences': len(result.final_policy.rules),
           'initial_removed': len(cleanup.removed_ids) if cleanup else 0,
           'final_removed': len(result.final_normalization.removed_ids), 'participants': len(selected),
           'graph_rejections_by_attribute': dict(Counter(r.rejection_attribute for r in result.participants if r.rejection_attribute)),
           'pipeline_smt_query_counts': counts, 'pipeline_smt_query_count': sum(counts.values()),
           'encoding_smtlib_bytes': encoding_bytes, 'encoding_measurement_scope': 'After timing; complete guarded decision formula UTF-8 SMT-LIB bytes, not solver internal size.',
           'participants_agree': True, 'rewrite_receipts': len(result.rewrites),
           'independent_complete_safe': independent_safe, 'factored_smt_equivalent': 'unsat',
           'authorization_loss_count': len(before - final), 'new_authorizations': len(final - before),
           'must_allow_count': len(scenario['must_allow_decision_inputs']), 'must_allow_lost': 0,
           'final_policy_sha256': result.certificate.policy_hash,
           'final_decision_mask_sha256': hashlib.sha256(','.join(map(str, sorted(final))).encode()).hexdigest(),
           'independent_postcheck_seconds': time.perf_counter() - started - total_seconds}
    save(destination / 'query-receipts.json', {'initial_cleanup': v.jsonable(cleanup),
        'final_cleanup': v.jsonable(result.final_normalization), 'participants': v.jsonable(result.participants),
        'rewrites': v.jsonable(result.rewrites), 'certificate': v.jsonable(result.certificate)})
    if args.stage == 'pilot':
        save(destination / 'pipeline.json', v.jsonable(result))
    return row


def worker_main(args):
    destination = args.result_dir
    destination.mkdir(parents=True, exist_ok=True)
    try:
        if args.worker == 'prepare':
            row = prepare_worker(args.dataset, destination)
        elif args.worker == 'audit':
            row = validation_module().worker(args.dataset, ROOT, args.timeout_ms, destination)
        else:
            row = pipeline_worker(args.dataset, destination, args)
        row['finished_at_utc'] = now()
        save(destination / 'result.json', row)
        return 0 if row['status'] == 'PASS' else 2
    except Exception as exc:
        message = str(exc)
        inconclusive = isinstance(exc, Inconclusive) or any(word in message.lower() for word in ('unknown', 'inconclusive', 'unresolved', 'incomplete'))
        row = {'status': 'INCONCLUSIVE' if inconclusive else 'FAIL', 'error': message, 'finished_at_utc': now()}
        if (destination / 'measurement.json').exists():
            row.update(load(destination / 'measurement.json'))
        save(destination / 'result.json', row)
        print(json.dumps(row), flush=True)
        return 2 if inconclusive else 1


def configuration(n, seed, layout, domain_size=96):
    require(n >= 25, 'study sizes must be at least 25')
    values = {'source_rules': n, 'duplicate_copies': n * 4 // 100,
              'subset_rules': n * 2 // 100, 'union_rules': n * 2 // 100,
              'safety_instances_per_family': 1, 'seed': seed, 'duplicate_layout': layout,
              'subject.values': ','.join(f's{i:02d}' for i in range(domain_size)),
              'resource.values': ','.join(f'o{i:03d}' for i in range(domain_size)), 'level.values': '-1,0,1,2,3'}
    return ''.join(f'{key}={value}\n' for key, value in values.items())


def arm_order(seed_index, repetition, layout_index=0, family_index=0):
    return ARMS if (seed_index + repetition + layout_index + family_index) % 2 == 0 else ARMS[::-1]


class Controller:
    def __init__(self, output, args):
        self.output, self.args = output, args
        self.started = time.monotonic()
        self.deadline = self.started + args.budget_hours * 3600
        self.ledger, self.observations, self.datasets = [], [], []
        self.prepare, self.audits, self.pilot, self.blocked = {}, {}, {}, set()
        self.sequence = 0
        self.input_hashes = {}
        self.manuscript_before = sha(args.protected_manuscript) if getattr(args, 'protected_manuscript', None) else None

    def append(self, name, record):
        with (self.output / name).open('a') as stream:
            stream.write(json.dumps(record, sort_keys=True) + '\n')

    def decision(self, reason, **details):
        self.append('decisions.jsonl', {'at_utc': now(), 'decision': reason, **details})

    def execute(self, command, task_id, kind, limit, result_dir=None, **metadata):
        remaining = self.deadline - time.monotonic()
        self.sequence += 1
        event = {'sequence': self.sequence, 'task_id': task_id, 'kind': kind, 'command': command,
                 'started_at_utc': now(), 'requested_wall_limit_seconds': limit,
                 'effective_wall_limit_seconds': max(0, min(limit, remaining)), **metadata}
        self.append('run-ledger.jsonl', {**event, 'event': 'start'})
        save(self.output / 'progress.json', {**event, 'status': 'RUNNING'})
        log = self.output / 'logs' / (task_id + '.log')
        log.parent.mkdir(parents=True, exist_ok=True)
        if remaining <= 0:
            row, rc, elapsed = {'status': 'NOT_RUN_BUDGET'}, None, 0.0
        else:
            start = time.monotonic()
            with log.open('w') as stream:
                process = subprocess.Popen(command, cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT, start_new_session=True)
                timed_out = False
                while process.poll() is None:
                    if time.monotonic() - start >= min(limit, remaining):
                        timed_out = True
                        os.killpg(process.pid, signal.SIGTERM)
                        try:
                            process.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            os.killpg(process.pid, signal.SIGKILL); process.wait()
                        break
                    time.sleep(0.2)
                rc, elapsed = process.returncode, time.monotonic() - start
            row_path = result_dir / 'result.json' if result_dir else None
            row = load(row_path) if row_path and row_path.exists() else {'status': 'PASS' if rc == 0 else 'FAIL'}
            if rc is not None and rc < 0 and not (row_path and row_path.exists()):
                row = {'status': 'INCOMPLETE', 'error': f'worker terminated by signal {-rc}; no complete receipt'}
            if timed_out:
                if result_dir and (result_dir / 'measurement.json').exists():
                    row.update(load(result_dir / 'measurement.json'))
                row['status'] = 'BUDGET_EXHAUSTED' if time.monotonic() >= self.deadline else 'TIMEOUT'
            elif rc != 0 and row['status'] == 'PASS':
                row['status'] = 'INCOMPLETE'
        record = {**event, 'event': 'finish', 'finished_at_utc': now(), 'return_code': rc,
                  'process_wall_seconds': elapsed, 'status': row['status'], 'log': str(log),
                  'result_directory': str(result_dir) if result_dir else None}
        self.ledger.append(record); self.append('run-ledger.jsonl', record)
        save(self.output / 'progress.json', record)
        print(json.dumps({k: record[k] for k in ('task_id', 'kind', 'status', 'process_wall_seconds')}), flush=True)
        if row['status'] != 'PASS':
            self.decision('Preserve incomplete/failed execution without an unchanged retry', task_id=task_id, status=row['status'])
        return {**metadata, **row, 'task_id': task_id, 'executed': rc is not None, 'return_code': rc, 'process_wall_seconds': elapsed,
                'result_directory': str(result_dir) if result_dir else None}

    def worker(self, kind, entry, stage='audit', arm=None, repetition=0):
        prefix = f"{entry['key']}-{stage}-{repetition}" + (f'-{arm}' if arm else f'-{kind}')
        destination = self.output / 'validation' / prefix
        command = [sys.executable, '-u', str(Path(__file__).resolve()), '--worker', kind,
                   '--dataset', str(entry['path']), '--result-dir', str(destination),
                   '--timeout-ms', str(self.args.timeout_ms), '--stage', stage]
        if arm:
            command += ['--arm', arm]
        limit = self.args.worker_wall_seconds if kind == 'pipeline' else self.args.audit_wall_seconds
        metadata = {k: entry[k] for k in ('key', 'size', 'seed', 'layout', 'family')}
        row = self.execute(command, prefix, kind, limit, destination, stage=stage, arm=arm, repetition=repetition, **metadata)
        if kind == 'pipeline':
            self.observations.append(row); self.append('raw-observations.jsonl', row)
        return row

    def pair(self, entry, stage, repetition, seed_index):
        order = arm_order(seed_index, repetition, LAYOUTS.index(entry['layout']), FAMILIES.index(entry['family']))
        rows = [self.worker('pipeline', entry, stage, arm, repetition) for arm in order]
        passed = all(row['status'] == 'PASS' for row in rows)
        if passed:
            require(rows[0]['final_decision_mask_sha256'] == rows[1]['final_decision_mask_sha256'], 'arms have different final decision relations')
        return passed

    def generate(self, sizes, seeds):
        jar = ROOT / 'tools/xacbench/build/paper-profile.jar'
        result = self.execute(['sh', str(ROOT / 'tools/xacbench/build.sh')], 'build-generator', 'build', 180)
        if result['status'] != 'PASS':
            return False
        self.decision('Freeze the built Java generator used for every dataset', jar_sha256=sha(jar))
        for seed, size, layout in itertools.product(seeds, sizes, LAYOUTS):
            group = f'n{size}-{layout}-seed{seed}'
            config = self.output / 'configs' / (group + '.properties')
            config.parent.mkdir(exist_ok=True)
            config.write_text(configuration(size, seed, layout))
            inputs = self.output / 'inputs' / group
            command = ['java', '-jar', str(jar), '--config', str(config), '--output', str(inputs)]
            result = self.execute(command, 'generate-' + group, 'generation', 180)
            if result['status'] != 'PASS':
                continue
            corpus = load(inputs / 'corpus.json')
            require(len(corpus['datasets']) == 4, 'generator returned the wrong variant count')
            for generated in corpus['datasets']:
                path = inputs / generated['directory']; manifest = load(path / 'manifest.json')
                require(manifest['source_rule_count'] == size, 'generator returned wrong source count')
                entry = {'key': group + '-' + generated['family'], 'size': size, 'seed': seed,
                         'layout': layout, 'family': generated['family'], 'path': path,
                         'manifest_sha256': sha(path / 'manifest.json'), 'generator_command': command}
                self.datasets.append(entry)
            for path in inputs.rglob('*'):
                if path.is_file():
                    self.input_hashes[str(path.relative_to(self.output))] = sha(path)
        save(self.output / 'generated-datasets.json', [{**e, 'path': str(e['path'])} for e in self.datasets])
        save(self.output / 'input-integrity-baseline.json', self.input_hashes)
        return True

    def run(self, sizes, seeds):
        if not self.generate(sizes, seeds):
            self.finalize(sizes, seeds)
            return
        pilot_entries = [e for e in self.datasets if e['seed'] == seeds[0]]
        # Source/motif gates are separated from exact-all and performance work.
        for entry in pilot_entries:
            self.prepare[entry['key']] = self.worker('prepare', entry)['status']
        for entry in pilot_entries:
            if entry['family'] == 'baseline':
                continue
            cell = (entry['size'], entry['layout'], entry['family'])
            self.pilot[cell] = self.prepare[entry['key']] == 'PASS' and self.pair(entry, 'pilot', 0, 0)
            if not self.pilot[cell]:
                self.blocked.add(cell)
        # Every pilot size/profile was attempted before repeated measurements.
        for entry in pilot_entries:
            cell = (entry['size'], entry['layout'], entry['family'])
            if entry['family'] != 'baseline' and not self.pilot.get(cell, False):
                self.audits[entry['key']] = 'NOT_RUN_PILOT_FAILURE'
                self.decision('Skip the audit that would repeat a failed/timed-out pilot pipeline', dataset=entry['key'])
            else:
                self.audits[entry['key']] = self.worker('audit', entry)['status'] if self.prepare[entry['key']] == 'PASS' else 'NOT_RUN_SOURCE_FAILURE'
        eligible = {cell for cell, passed in self.pilot.items() if passed and all(
            self.audits.get(e['key']) == 'PASS' for e in pilot_entries
            if e['size'] == cell[0] and e['layout'] == cell[1] and e['family'] in ('baseline', cell[2]))}
        self.decision('Expand only cells whose two pilot arms and baseline/case audits passed', eligible_cells=[list(c) for c in sorted(eligible)])
        for seed_index, seed in enumerate(seeds):
            entries = [e for e in self.datasets if e['seed'] == seed]
            if seed_index:
                for entry in entries:
                    if not any(c[0] == entry['size'] and c[1] == entry['layout'] and entry['family'] in ('baseline', c[2]) for c in eligible):
                        continue
                    self.prepare[entry['key']] = self.worker('prepare', entry)['status']
                    self.audits[entry['key']] = self.worker('audit', entry)['status'] if self.prepare[entry['key']] == 'PASS' else 'NOT_RUN_SOURCE_FAILURE'
            for entry in entries:
                cell = (entry['size'], entry['layout'], entry['family'])
                if cell not in eligible or cell in self.blocked:
                    continue
                baseline = next(e for e in entries if e['size'] == entry['size'] and e['layout'] == entry['layout'] and e['family'] == 'baseline')
                if self.audits.get(entry['key']) != 'PASS' or self.audits.get(baseline['key']) != 'PASS':
                    self.blocked.add(cell); continue
                okay = True
                for warmup in range(self.args.warmups):
                    if not self.pair(entry, 'warmup', warmup, seed_index):
                        okay = False; self.blocked.add(cell); break
                if okay:
                    for repetition in range(self.args.repeats):
                        if not self.pair(entry, 'measured', repetition, seed_index):
                            self.blocked.add(cell); break
        self.finalize(sizes, seeds)

    def finalize(self, sizes, seeds):
        changed = [name for name, digest in self.input_hashes.items() if not (self.output / name).exists() or sha(self.output / name) != digest]
        save(self.output / 'input-integrity-result.json', {'all_inputs_unchanged': not changed, 'changed_paths': changed})
        require(not changed, 'generated input files changed during execution')
        manuscript_guard_enabled = self.manuscript_before is not None
        manuscript_unchanged = not manuscript_guard_enabled or sha(self.args.protected_manuscript) == self.manuscript_before
        save(self.output / 'manuscript-preservation.json', {
             'guard_enabled': manuscript_guard_enabled,
             'path': str(self.args.protected_manuscript) if manuscript_guard_enabled else None,
             'before_sha256': self.manuscript_before,
             'after_sha256': sha(self.args.protected_manuscript) if manuscript_guard_enabled else None,
             'unchanged': manuscript_unchanged if manuscript_guard_enabled else None,
             'scope': 'Exact byte hash; no manuscript edits are performed by this study. Null unchanged means no guard was configured.'})
        pairs = defaultdict(dict)
        for row in self.observations:
            if row['stage'] == 'measured':
                pairs[(row['size'], row['layout'], row['family'], row['seed'], row['repetition'])][row['arm']] = row
        seed_summaries = []
        for key in sorted(pairs):
            rows = pairs[key]
            if set(rows) == set(ARMS) and all(row['status'] == 'PASS' and self.audits.get(row['key']) == 'PASS' for row in rows.values()):
                require(rows[ARMS[0]]['final_decision_mask_sha256'] == rows[ARMS[1]]['final_decision_mask_sha256'], 'paired semantic disagreement')
        for size, layout, family, seed in itertools.product(sizes, LAYOUTS, FAMILIES[1:], seeds):
            complete = [rows for key, rows in pairs.items() if key[:4] == (size, layout, family, seed)
                        and set(rows) == set(ARMS) and all(r['status'] == 'PASS' and self.audits.get(r['key']) == 'PASS' for r in rows.values())]
            if not complete:
                continue
            summary = {'size': size, 'layout': layout, 'family': family, 'seed': seed, 'complete_pairs': len(complete)}
            for arm in ARMS:
                samples = [rows[arm] for rows in complete]
                summary[arm] = {'median_seconds': statistics.median(r['timed_workflow_seconds'] for r in samples),
                    'median_peak_rss_bytes': statistics.median(r['process_peak_rss_bytes_at_workflow_end'] for r in samples),
                    'median_participants': statistics.median(r['participants'] for r in samples),
                    'median_smt_queries': statistics.median(r['pipeline_smt_query_count'] for r in samples),
                    'phase_medians_seconds': {name: statistics.median(r['phase_seconds'].get(name, 0.0) for r in samples)
                                             for name in sorted({k for r in samples for k in r['phase_seconds']})}}
            summary['median_paired_cleanup_over_direct_ratio'] = statistics.median(
                rows[ARMS[0]]['timed_workflow_seconds'] / rows[ARMS[1]]['timed_workflow_seconds'] for rows in complete)
            seed_summaries.append(summary)
        save(self.output / 'seed-summaries.json', seed_summaries)
        matrix = []
        for size, layout, family in itertools.product(sizes, LAYOUTS, FAMILIES[1:]):
            summaries = [s for s in seed_summaries if (s['size'], s['layout'], s['family']) == (size, layout, family)]
            count = sum(s['complete_pairs'] for s in summaries)
            cell = (size, layout, family)
            matrix.append({'size': size, 'layout': layout, 'family': family, 'pilot_passed': self.pilot.get(cell, False),
                'complete_measured_pairs': count, 'expected_measured_pairs': len(seeds) * self.args.repeats,
                'measured_seeds': len(summaries), 'expected_seeds': len(seeds),
                'status': 'COMPLETE' if count == len(seeds) * self.args.repeats and len(summaries) == len(seeds) else 'INCOMPLETE',
                'ratio_range_of_seed_medians': [min(s['median_paired_cleanup_over_direct_ratio'] for s in summaries),
                                               max(s['median_paired_cleanup_over_direct_ratio'] for s in summaries)] if summaries else None})
        failure = not manuscript_unchanged or any(r['status'] == 'FAIL' for r in self.ledger)
        complete = len(self.datasets) == len(sizes) * len(seeds) * 8 and all(c['status'] == 'COMPLETE' for c in matrix)
        status = 'FAIL' if failure else 'PASS' if complete else 'INCOMPLETE'
        summary = {'status': status, 'generated_dataset_count': len(self.datasets), 'expected_dataset_count': len(sizes) * len(seeds) * 8,
            'pipeline_arm_executions': sum(r['executed'] for r in self.observations),
            'pipeline_arm_requests': len(self.observations), 'run_status_counts': dict(Counter(r['status'] for r in self.ledger)),
            'complete_measured_pairs': sum(c['complete_measured_pairs'] for c in matrix), 'matrix': matrix,
            'audits': self.audits, 'elapsed_seconds': time.monotonic() - self.started,
            'budget_hours': self.args.budget_hours, 'all_inputs_unchanged': True,
            'manuscript_guard_enabled': manuscript_guard_enabled,
            'manuscript_modified': (not manuscript_unchanged) if manuscript_guard_enabled else None,
            'scope': 'New synthetic finite one-monitor layouts on one host; descriptive comparisons, not an asymptotic or deployment claim.'}
        save(self.output / 'summary.json', summary)
        audit_summaries = []
        for entry in self.datasets:
            files = self.output / 'validation' / (entry['key'] + '-audit-0-audit')
            candidate = files / 'summary.json'
            if candidate.exists():
                audit_summaries.append({**{k: entry[k] for k in ('size', 'seed', 'layout', 'family')},
                                        **load(candidate), 'audit_status': self.audits.get(entry['key'], 'NOT_RUN')})
        save(self.output / 'audit-summaries.json', audit_summaries)
        phase_rows = [{'size': s['size'], 'layout': s['layout'], 'family': s['family'], 'seed': s['seed'],
                       'arm': arm, 'phase': phase, 'median_seconds': seconds}
                      for s in seed_summaries for arm in ARMS
                      for phase, seconds in s[arm]['phase_medians_seconds'].items()]
        with (self.output / 'phase-costs.csv').open('w', newline='') as stream:
            writer = csv.DictWriter(stream, ['size', 'layout', 'family', 'seed', 'arm', 'phase', 'median_seconds'])
            writer.writeheader(); writer.writerows(phase_rows)
        columns = ['sequence', 'task_id', 'kind', 'stage', 'size', 'seed', 'layout', 'family', 'arm', 'repetition',
                   'started_at_utc', 'finished_at_utc', 'process_wall_seconds', 'status', 'return_code', 'log']
        with (self.output / 'run-ledger.csv').open('w', newline='') as stream:
            writer = csv.DictWriter(stream, columns, extrasaction='ignore'); writer.writeheader(); writer.writerows(self.ledger)
        self.write_report(summary, seed_summaries)
        self.render_plots(seed_summaries)
        save(self.output / 'progress.json', {'status': status, 'finished_at_utc': now(), 'report': str(self.output / 'report.md')})

    def write_report(self, summary, seeds):
        lines = ['# Corpus scaling and initial-cleanup ablation', '', '**Status: ' + summary['status'] + '**', '',
            'Policies were generated by the captured Java generator commands. Source rules were never hand-edited or silently discarded. Inputs and the canonical manuscript remain unchanged.', '',
            'The common domain is 96 subjects × 96 resources × five integer levels, with the declared action/history/family fields. Historical smaller-domain results are not pooled.', '',
            'Pilot observations and warmups are excluded from effect summaries. Every included measured pair completed both arms and its independent audit. Timed work excludes independent validation and packaging; process peak RSS is sampled at workflow completion and includes imports/input preparation.', '',
            'Each arm uses the same later repair, final-cleanup and complete finite-safety stages. Ratios are cleanup-first/direct-repair: values above one mean cleanup first took longer overall.', '',
            '## Completion', '', f"Generated datasets: {summary['generated_dataset_count']}/{summary['expected_dataset_count']}. Pipeline arm executions: {summary['pipeline_arm_executions']}. Complete measured pairs: {summary['complete_measured_pairs']}.", '',
            '| Rules | Layout | Family | Pilot passed | Measured pairs | Seeds | Status | Paired ratio: range of seed medians |',
            '|---:|---|---|---|---:|---:|---|---|']
        for c in summary['matrix']:
            ratio = c['ratio_range_of_seed_medians']
            ratio_text = f'{ratio[0]:.3f}–{ratio[1]:.3f}' if ratio else 'Not established'
            lines.append(f"| {c['size']} | {c['layout']} | {c['family']} | {c['pilot_passed']} | {c['complete_measured_pairs']}/{c['expected_measured_pairs']} | {c['measured_seeds']}/{c['expected_seeds']} | {c['status']} | {ratio_text} |")
        lines += ['', '## Seed-level measurements', '',
            '| Rules | Layout | Family | Seed | Pairs | Cleanup seconds | Direct seconds | Cleanup/direct participants | Cleanup/direct SMT queries |',
            '|---:|---|---|---:|---:|---:|---:|---|---|']
        for s in seeds:
            a, b = s[ARMS[0]], s[ARMS[1]]
            lines.append(f"| {s['size']} | {s['layout']} | {s['family']} | {s['seed']} | {s['complete_pairs']} | {a['median_seconds']:.4f} | {b['median_seconds']:.4f} | {a['median_participants']:g}/{b['median_participants']:g} | {a['median_smt_queries']:g}/{b['median_smt_queries']:g} |")
        lines += ['', '## Baseline redundancy checks (diagnostic timings are separate)', '',
            '| Rules | Layout | Seed | Individually redundant | Graph candidates | Graph removed | Exact-all removed | Audit status |',
            '|---:|---|---:|---:|---:|---:|---:|---|']
        for audit in load(self.output / 'audit-summaries.json'):
            if audit['family'] == 'baseline':
                lines.append(f"| {audit['size']} | {audit['layout']} | {audit['seed']} | {audit.get('independently_redundant_rules', 'Not established')} | {audit.get('graph_candidates', 'Not established')} | {audit.get('graph_removed', 'Not established')} | {audit.get('exact_all_removed', 'Not established')} | {audit['audit_status']} |")
        lines += ['', '## Phase costs', '',
            'Per-seed, per-arm phase medians are in `phase-costs.csv` and `seed-summaries.json`. Initial/final cleanup each separate graph construction, encoding, screening and deletion verification. Participant and rewrite-fidelity costs remain distinct from safety exploration. The total includes certificate/provenance work and instrument overhead not separately assigned to those leaf phases.', '']
        lines += ['', '## Limitations and retained records', '',
            'Three sizes do not establish an asymptotic rate. Seeds vary placements within two deliberate motif layouts; they are not representative policy populations or independent machines. The terminal cluster changes the number of redundant anchors and filler rules, so comparisons between layouts have additional structural differences.', '',
            'Graph-screening misses of union-only rules are expected. A safe repair can still be expensive. Background redundancy may leave participant counts unchanged; the terminal cluster specifically exercises repeated terminal authorizers. Unfavorable timings are retained.', '',
            'Timeouts and incomplete audits are recorded as incomplete; their absent values are not zero. No normalization or repair speedup is claimed for a cell lacking completed validated measured pairs. The finite XML oracle and SMT controls do not establish full-whitelist XACML conformance or an external proof audit.', '',
            '- `protocol.json`: limits, ordering, timing scope and fixed workload.',
            '- `decisions.jsonl`: decisions and reasons, including skips and limits.',
            '- `run-ledger.jsonl` / `run-ledger.csv`: actual commands and executions.',
            '- `generated-datasets.json`, `configs/`, `inputs/`: generator-derived corpus and witnesses.',
            '- `raw-observations.jsonl`, `seed-summaries.json`, `validation/`: observations, phase costs, query/encoding/memory records and audit receipts.',
            '- `input-integrity-result.json`: input preservation.',
            '- `runtime.svg`, `memory.svg`: completed measured-pair plots; absent observations remain absent.', '']
        (self.output / 'report.md').write_text('\n'.join(lines))
        decisions = [json.loads(line) for line in (self.output / 'decisions.jsonl').read_text().splitlines()]
        (self.output / 'decisions.md').write_text('# Decision log\n\n' + '\n'.join(
            f"- {d['at_utc']}: {d['decision']} — " + json.dumps({k: v for k, v in d.items() if k not in ('at_utc', 'decision')}, sort_keys=True) for d in decisions) + '\n')

    def render_plots(self, summaries):
        # Standalone SVG plots require no extra plotting package or runtime.
        from html import escape
        colors = ('#1769aa', '#c34c25', '#4f8b35', '#9b51a5')
        for metric, filename, unit in [('median_seconds', 'runtime.svg', 'seconds'),
                                      ('median_peak_rss_bytes', 'memory.svg', 'bytes')]:
            items = ['<svg xmlns="http://www.w3.org/2000/svg" width="1100" height="420" viewBox="0 0 1100 420">',
                     '<rect width="1100" height="420" fill="white"/>',
                     f'<text x="30" y="26" font-family="sans-serif" font-size="17">Completed validated measured pairs: {unit}, log axes</text>']
            for index, family in enumerate(FAMILIES[1:]):
                left, top, width, height = 60 + index * 350, 65, 280, 245
                data = [s for s in summaries if s['family'] == family]
                values = [s[arm][metric] for s in data for arm in ARMS if s[arm][metric] > 0]
                lower = math.floor(math.log10(min(values))) if values else 0
                upper = max(lower + 1, math.ceil(math.log10(max(values)))) if values else 1
                items += [f'<text x="{left}" y="48" font-family="sans-serif" font-size="13">{escape(family)}</text>',
                          f'<path d="M {left} {top} V {top+height} H {left+width}" fill="none" stroke="#444"/>']
                sizes = sorted({s['size'] for s in data}) or [100, 1000]
                min_n, max_n = math.log10(min(sizes)), math.log10(max(sizes))
                max_n = max(min_n + 1, max_n)
                for tick in sizes:
                    x = left + width * (math.log10(tick) - min_n) / (max_n - min_n)
                    items.append(f'<text x="{x}" y="{top+height+20}" text-anchor="middle" font-family="sans-serif" font-size="11">{tick}</text>')
                for power in range(lower, upper + 1):
                    y = top + height * (upper - power) / (upper - lower)
                    items.append(f'<text x="{left-5}" y="{y+4}" text-anchor="end" font-family="sans-serif" font-size="10">1e{power}</text>')
                for color, (layout, arm) in zip(colors, itertools.product(LAYOUTS, ARMS)):
                    for n in sorted({s['size'] for s in data}):
                        samples = [s[arm][metric] for s in data if s['layout'] == layout and s['size'] == n]
                        if not samples:
                            continue
                        x = left + width * (math.log10(n) - min_n) / (max_n - min_n)
                        y = top + height * (upper - math.log10(statistics.median(samples))) / (upper - lower)
                        lo, hi = [top + height * (upper - math.log10(v)) / (upper - lower) for v in (min(samples), max(samples))]
                        items += [f'<path d="M {x} {lo} V {hi}" stroke="{color}"/>',
                                  f'<circle cx="{x}" cy="{y}" r="4" fill="{color}"/>']
                if not values:
                    items.append(f'<text x="{left+10}" y="180" font-family="sans-serif" font-size="12">No complete measured pairs</text>')
            for i, (layout, arm) in enumerate(itertools.product(LAYOUTS, ARMS)):
                items.append(f'<text x="{30+i*270}" y="365" fill="{colors[i]}" font-family="sans-serif" font-size="11">{layout}: {arm}</text>')
            items += ['<text x="30" y="398" font-family="sans-serif" font-size="11">Points summarize seed medians; whiskers show their descriptive range. Missing cells are not zero.</text>', '</svg>']
            (self.output / filename).write_text('\n'.join(items))


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path)
    p.add_argument('--sizes', default='100,1000')
    p.add_argument('--seeds', default='20261117,20261118,20261119')
    p.add_argument('--repeats', type=int, default=3)
    p.add_argument('--warmups', type=int, default=1)
    p.add_argument('--budget-hours', type=float, default=24)
    p.add_argument('--timeout-ms', type=int, default=5000)
    p.add_argument('--worker-wall-seconds', type=float, default=3600)
    p.add_argument('--audit-wall-seconds', type=float, default=7200)
    p.add_argument('--protected-manuscript', type=Path, help='Read-only manuscript byte-hash preservation check')
    p.add_argument('--worker', choices=('prepare', 'pipeline', 'audit'), help=argparse.SUPPRESS)
    p.add_argument('--dataset', type=Path, help=argparse.SUPPRESS)
    p.add_argument('--result-dir', type=Path, help=argparse.SUPPRESS)
    p.add_argument('--arm', choices=ARMS, help=argparse.SUPPRESS)
    p.add_argument('--stage', default='audit', help=argparse.SUPPRESS)
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    if args.worker:
        require(args.dataset and args.result_dir, 'worker needs a dataset and a result directory')
        return worker_main(args)
    require(args.output is not None, '--output is required')
    require(args.budget_hours > 0 and args.timeout_ms > 0 and args.worker_wall_seconds > 0 and args.audit_wall_seconds > 0, 'limits must be positive')
    require(args.repeats > 0 and args.warmups >= 0, 'invalid repetitions or warmups')
    sizes = [int(s) for s in args.sizes.split(',')]
    seeds = [int(s) for s in args.seeds.split(',')]
    require(sizes and seeds and len(set(sizes)) == len(sizes) and len(set(seeds)) == len(seeds), 'sizes/seeds must be nonempty and unique')
    require(all(n >= 25 for n in sizes) and sizes == sorted(sizes), 'sizes must be ascending and at least 25')
    args.output.mkdir(parents=True, exist_ok=True)
    require(not (args.output / 'protocol.json').exists(), 'refusing to reuse an existing study execution')
    from run_experiments import environment_record
    protocol = {'version': 'corpus-scaling/1.0', 'sizes': sizes, 'seeds': seeds, 'layouts': LAYOUTS,
        'families': FAMILIES, 'arms': ARMS, 'warmup_pairs_per_seed_cell': args.warmups,
        'measured_pairs_per_seed_cell': args.repeats, 'pilot_seed': seeds[0],
        'domain': {'subjects': 96, 'resources': 96, 'levels': [-1, 0, 1, 2, 3]},
        'limits': {'query_ms': args.timeout_ms, 'pipeline_worker_seconds': args.worker_wall_seconds,
                   'audit_worker_seconds': args.audit_wall_seconds, 'study_hours': args.budget_hours},
        'order': 'Serial fresh workers; first arm alternates by seed/repetition/layout/family. Pilot before replication.',
        'statistics': 'Within-seed medians of paired observations, followed by descriptive range of seed medians; no independent-environment or asymptotic inference.',
        'timing_scope': 'Schema/XML loading, monitor compilation and full pipeline through certificate. Excludes imports, input hashes, scenario JSON reading, post-timing independent validation, generation and serialization.',
        'environment': environment_record(), 'source_hashes': {str(p.relative_to(ROOT)): sha(p) for p in [
            ROOT / 'experiments/run_corpus_scaling.py', ROOT / 'tools/xacbench/src/PaperDatasetGenerator.java',
            ROOT / 'tools/xacbench/validate.py', *sorted((ROOT / 'src/abac_filter_verify').glob('*.py'))]}}
    save(args.output / 'protocol.json', protocol)
    controller = Controller(args.output, args)
    controller.decision('Use the approved size/layout/pilot/replication plan and explicit limits', protocol_sha256=sha(args.output / 'protocol.json'))
    controller.decision('Generate every XML using Java; preserve all witnesses and reject infeasible input instead of discarding rules')
    controller.decision('Use fixed balanced 96×96 domains at every size; historical measurements remain separate')
    controller.decision('Cluster duplicate copies on one terminal anchor; subsets and union cases stay isolated background motifs')
    controller.decision('Keep default cleanup and direct repair on the same shared pipeline; record skipped initial cleanup as null, not a deletion certificate')
    controller.decision('Do not optimize the graph or solver algorithm during this comparison; freeze both arms to the same source')
    controller.decision('Keep union-only graph misses and distinguish planted additions, independently redundant rules and sequential removals')
    controller.decision('Bind the protected manuscript to its initial byte hash', manuscript_path=str(args.protected_manuscript), sha256=controller.manuscript_before)
    try:
        controller.run(sizes, seeds)
    except Exception as exc:
        controller.decision('Study encountered an implementation/correctness failure; preserve results', error=str(exc))
        controller.finalize(sizes, seeds)
        summary = load(args.output / 'summary.json'); summary['status'] = 'FAIL'; summary['error'] = str(exc)
        save(args.output / 'summary.json', summary)
        controller.write_report(summary, load(args.output / 'seed-summaries.json'))
        return 1
    status = load(args.output / 'summary.json')['status']
    return 0 if status == 'PASS' else 2 if status == 'INCOMPLETE' else 1


if __name__ == '__main__':
    raise SystemExit(main())
