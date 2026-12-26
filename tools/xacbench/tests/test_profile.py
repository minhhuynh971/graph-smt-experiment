import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('profile_validation', ROOT / 'validate.py')
validation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validation)

class GeneratorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.properties = {
            'source_rules': '12', 'duplicate_copies': '1', 'subset_rules': '1', 'union_rules': '1',
            'safety_instances_per_family': '1', 'seed': '20261117',
            'subject.values': 's0,s1,s2,s3', 'resource.values': 'r0,r1,r2,r3', 'level.values': '-1,0,1,2,3'}

    def tearDown(self):
        self.temp.cleanup()

    def generate(self, name='generated', overrides=None):
        p = self.properties | (overrides or {})
        config = self.root / (name + '.properties')
        config.write_text(''.join(f'{k}={v}\n' for k, v in p.items()))
        output = self.root / name
        result = subprocess.run(['java', '-jar', str(ROOT / 'build/paper-profile.jar'),
                                 '--config', str(config), '--output', str(output)], text=True, capture_output=True)
        return output, result

    def test_source_semantics_counts_and_one_monitor_per_scenario(self):
        output, result = self.generate()
        self.assertEqual(result.returncode, 0, result.stderr)
        corpus = json.loads((output / 'corpus.json').read_text())
        self.assertEqual(len(corpus['datasets']), 4)
        for entry in corpus['datasets']:
            d = output / entry['directory']
            space = validation.FiniteSpace(validation.load(d / 'schema.json'))
            model = validation.load(d / 'semantic-model.json')
            regions = validation.source_regions(d / 'policy.xml', space)
            self.assertEqual(len(regions), 12)
            self.assertEqual(regions, validation.model_regions(model, space))
            self.assertTrue(all(all(v for v in r.values()) for r in regions.values()))
            self.assertEqual(len(model['expected_independently_redundant_source_ids']), 4)
            self.assertEqual(len(validation.motif_checks(model, regions, space)), 3)
            for witness in validation.load(d / 'rule-witnesses.json'):
                self.assertIn(space.index(witness['request']), space.members(regions[witness['source_rule_id']]))
            if entry['family'] != 'baseline':
                case = validation.load(d / 'scenario.json')
                self.assertTrue(case['exact'])
                self.assertFalse(case['requires_system_state'])
                self.assertTrue(validation.pattern_matches(case['prerequisite'],case['authorized_bad_trace'][0]))
                self.assertTrue(validation.pattern_matches(case['terminal'],case['authorized_bad_trace'][1]))

    def test_deterministic_bytes_and_seed_changes_bindings(self):
        first, a = self.generate('first')
        second, b = self.generate('second')
        other, c = self.generate('other', {'seed': '20261118'})
        self.assertEqual((a.returncode,b.returncode,c.returncode),(0,0,0))
        one = {p.relative_to(first):p.read_bytes() for p in first.rglob('*') if p.is_file()}
        two = {p.relative_to(second):p.read_bytes() for p in second.rglob('*') if p.is_file()}
        self.assertEqual(one,two)
        self.assertNotEqual((first/'n12-baseline/policy.xml').read_bytes(),(other/'n12-baseline/policy.xml').read_bytes())

    def test_scalar_xml_and_json_escaping(self):
        output, result = self.generate(overrides={'subject.values':'doctor<&"one>,s1,s2,s3'})
        self.assertEqual(result.returncode,0,result.stderr)
        d=output/'n12-baseline'
        space=validation.FiniteSpace(validation.load(d/'schema.json'))
        self.assertIn('doctor<&"one>',space.domains['subject'])
        self.assertEqual(validation.source_regions(d/'policy.xml',space),validation.model_regions(validation.load(d/'semantic-model.json'),space))

    def test_multiple_instances_are_separate_files(self):
        output, result = self.generate(overrides={'safety_instances_per_family':'2'})
        self.assertEqual(result.returncode,0,result.stderr)
        corpus=validation.load(output/'corpus.json')
        self.assertEqual(len(corpus['datasets']),7)
        for entry in corpus['datasets']:
            self.assertEqual(validation.load(output/entry['directory']/'manifest.json')['source_rule_count'],12)

    def test_invalid_profiles_fail_without_creating_output(self):
        cases=[{'source_rules':'6'},{'source_rules':'30'},{'duplicate_copies':'-1'},
               {'level.values':'0,1,2'},{'level.values':'-1,0,1,1,2,3'},
               {'subject.values':'s0,s0'},{'unknown':'1'},{'safety_instances_per_family':'3'}]
        for i,override in enumerate(cases):
            with self.subTest(override=override):
                output,result=self.generate(f'invalid{i}',override)
                self.assertNotEqual(result.returncode,0)
                self.assertFalse(output.exists())

    def test_existing_output_is_never_overwritten(self):
        output,result=self.generate()
        self.assertEqual(result.returncode,0,result.stderr)
        sentinel=output/'sentinel';sentinel.write_text('retain me')
        _,result=self.generate()
        self.assertNotEqual(result.returncode,0)
        self.assertEqual(sentinel.read_text(),'retain me')

    def test_zero_motifs_and_no_safety(self):
        output,result=self.generate(overrides={'duplicate_copies':'0','subset_rules':'0','union_rules':'0',
                                               'safety_instances_per_family':'0','level.values':'0'})
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(len(validation.load(output/'corpus.json')['datasets']),1)

    def test_multi_constraint_dataset_plants_k_instances(self):
        overrides = {'source_rules': '20', 'safety_instances_per_family': '0',
                     'multi_constraint_families': 'insert-delete,forbidden-transitive,protected-state-modification',
                     'multi_constraint_context': 'shared'}
        output, result = self.generate('multi', overrides)
        self.assertEqual(result.returncode, 0, result.stderr)
        d = output / 'n20-multi-3-shared-ID+FT+PM'
        space = validation.FiniteSpace(validation.load(d / 'schema.json'))
        self.assertTrue({'history_0', 'history_1', 'history_2', 'destination', 'resource_state'} <= set(space.ids))
        regions = validation.source_regions(d / 'policy.xml', space)
        self.assertEqual(regions, validation.model_regions(validation.load(d / 'semantic-model.json'), space))
        truth = frozenset().union(*(space.members(r) for r in regions.values()))
        contexts = set()
        for j in range(3):
            case = validation.load(d / f'scenario-{j}.json')
            self.assertEqual(case['history_attribute_id'], f'history_{j}')
            first, second = case['authorized_bad_trace']
            self.assertTrue(validation.pattern_matches(case['prerequisite'], first))
            self.assertTrue(validation.pattern_matches(case['terminal'], second))
            self.assertTrue(second[f'history_{j}'] and not first[f'history_{j}'])
            self.assertTrue(all(space.index(q) in truth for q in (first, second, *case['must_allow_decision_inputs'])))
            contexts.add((first['subject'], first['resource']))
        self.assertEqual(len(contexts), 1)

    def test_multi_constraint_rejects_invalid_settings(self):
        bad = [{'multi_constraint_families': 'insert-delete'},
               {'multi_constraint_families': 'insert-delete,insert-delete', 'multi_constraint_context': 'shared'},
               {'multi_constraint_families': 'insert-delete,unknown'},
               {'multi_constraint_families': 'insert-delete,forbidden-transitive', 'duplicate_layout': 'terminal-cluster',
                'safety_instances_per_family': '0'}]
        for i, overrides in enumerate(bad):
            _, result = self.generate(f'bad{i}', {'source_rules': '20', **overrides})
            self.assertNotEqual(result.returncode, 0, overrides)

if __name__=='__main__':
    unittest.main()
