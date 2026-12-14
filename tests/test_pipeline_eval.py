"""Evaluation guards: coverage, missing candidates, and measured audit output."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import pipeline_eval as pe


class PipelineTests(unittest.TestCase):
    def test_two_snapshot_demo_is_portable_and_offline(self):
        import interview_demo
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / 'demo'
            with patch('socket.socket', side_effect=AssertionError('network')):
                reports = interview_demo.generate(dest)
            self.assertEqual([r['summary']['affected'] for r in reports], [8, 6])
            self.assertEqual(reports[1]['baseline']['counts']['fixed_confirmed'], 0)
            self.assertTrue((dest / 'after.html').is_file())
            self.assertEqual(json.loads((dest / 'after.cdx.json').read_bytes())['specVersion'], '1.6')
            self.assertEqual(json.loads((dest / 'after.sarif.json').read_bytes())['version'], '2.1.0')
            for path in dest.iterdir():
                self.assertNotIn(tmp, path.read_text('utf-8'))
            with self.assertRaises(FileExistsError):
                interview_demo.generate(dest)

    def test_captured_overlap_has_a_fixed_nonduplicated_denominator(self):
        data = json.loads(pe.REFERENCE.read_bytes())['historical']
        self.assertEqual(len(data['rows']), 16)
        self.assertEqual(sum(r['expected'] == 'affected' for r in data['rows'].values()), 9)
        self.assertEqual([s['overlap'] for s in data['samples']], [15, 16, 16])
        self.assertEqual(sum(len(r['samples']) for r in data['rows'].values()), 47)
        self.assertEqual({s for r in data['rows'].values() for s in r['samples']},
                         {s['sample'] for s in data['samples']})

    def test_fixture_has_one_synthetic_name_per_probe(self):
        fixtures = pe.fixture()
        self.assertEqual(len(fixtures), 124)
        self.assertEqual(sum(item.expected == 'affected' for item in fixtures.values()), 62)
        for name, item in fixtures.items():
            self.assertTrue(name.startswith('demo-probe-'))
            self.assertNotIn(item.original, name)
            for entry in item.body['affected']:
                self.assertEqual(entry['package'], {'ecosystem': 'npm', 'name': name})

    def test_range_conversion_refuses_unsupported_input(self):
        self.assertEqual(pe.expression([{'type':'SEMVER', 'events':[
            {'introduced':'1.0.0'}, {'fixed':'2.0.0'}]}]), '>=1.0.0 <2.0.0')
        for item in ([], [{'type':'GIT', 'events':[]}],
                     [{'type':'SEMVER', 'events':[{'introduced':'0'}]}]):
            with self.assertRaises(ValueError):
                pe.expression(item)

    def test_committed_results_and_missing_positive(self):
        baseline = json.loads(pe.REFERENCE.read_bytes())
        with patch('socket.socket', side_effect=AssertionError('network')):
            result = pe.evaluate()
        self.assertEqual(result, baseline['sbom'])
        self.assertEqual(result['normal']['score']['positives'], 62)
        self.assertEqual(result['drop_one']['score']['fn'], 1)
        self.assertEqual(result['drop_one']['missing'], ['demo-probe-000'])
        self.assertEqual(result['normal']['missing'], [])
        self.assertEqual(pe.compare(result, baseline['npm_audit']), baseline['comparison'])

    def test_missing_or_unexpected_npm_result_fails(self):
        data = json.loads(pe.REFERENCE.read_bytes())
        audit = data['npm_audit']
        audit['outcomes'].pop('demo-probe-000')
        with self.assertRaises(ValueError):
            pe.compare(data['sbom'], audit)

    def test_bulk_input_must_be_exact(self):
        fixture = pe.fixture()
        inventory = {name: [item.version] for name, item in fixture.items()}
        pe.validate_bulk(fixture, inventory)
        inventory.pop('demo-probe-000')
        with self.assertRaises(ValueError):
            pe.validate_bulk(fixture, inventory)
