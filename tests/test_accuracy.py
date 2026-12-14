"""E1 scoring and independent, offline replay of the locked evaluation sets."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import accuracy


class ScoreTests(unittest.TestCase):
    def test_abstentions_and_missing_outputs_do_not_improve_accuracy(self):
        pairs = [('affected', 'affected'), ('affected', 'unknown'), ('affected', 'missing'),
                 ('affected', 'not_affected'), ('not_affected', 'affected'),
                 ('not_affected', 'unknown'), ('not_affected', 'missing'),
                 ('not_affected', 'not_affected'), ('unknown', 'affected'), ('unknown', 'unknown')]
        score = accuracy.score(pairs)
        self.assertEqual((score['tp'], score['fp'], score['fn'], score['tn']), (1, 1, 3, 1))
        self.assertEqual(score['precision'], .5)
        self.assertEqual(score['recall'], .25)
        self.assertAlmostEqual(score['f1'], 1/3, places=5)
        self.assertEqual(score['accuracy'], .25)
        self.assertEqual(score['decision_rate'], .5)
        self.assertEqual(score['matrix']['unknown']['affected'], 1)
        self.assertEqual(score['unknown_correct'], 1)
        self.assertEqual(score['missing'], 2)

    def test_empty_denominator_has_no_score(self):
        for pairs in ([], [('unknown', 'unknown')]):
            for metric in ('precision', 'recall', 'accuracy', 'f1', 'decision_rate'):
                self.assertIsNone(accuracy.score(pairs)[metric])
        self.assertIsNone(accuracy.score([('affected', 'unknown')])['precision'])
        self.assertEqual(accuracy.score([('affected', 'unknown')])['recall'], 0)

    def test_unrecognized_label_fails(self):
        for pair in [('missing', 'affected'), ('affected', 'clean')]:
            with self.assertRaises(ValueError):
                accuracy.score([pair])


class CorpusTests(unittest.TestCase):
    def test_modified_label_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for file in accuracy.DATA.glob('*.json'):
                (root / file.name).write_bytes(file.read_bytes())
            (root / 'prose.json').write_text('[]', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'digest'):
                accuracy.load(root)

    def test_bad_body_and_duplicate_or_conflicting_labels_are_rejected(self):
        row = json.loads((accuracy.DATA / 'prose.json').read_bytes())[0]
        with self.assertRaisesRegex(ValueError, 'digest'):
            accuracy.read_record(dict(row, sha256='0' * 64), 'prose')
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            list(accuracy.expand([row, row], 'prose'))
        row['not_affected'].append(row['affected'][0])
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            list(accuracy.expand([row], 'prose'))

    def test_registry_cannot_silently_change_the_secondary_denominator(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'manifest.json').write_bytes((accuracy.DATA / 'manifest.json').read_bytes())
            (root / 'releases.json').write_bytes(b'{}')
            with self.assertRaisesRegex(ValueError, 'registry snapshot digest'):
                accuracy.release_index(root)

    def test_transport_never_accepts_a_version_prefilter(self):
        sample = accuracy.load()[0]
        transport = accuracy.fixed_transport(sample.component, sample.advisory)
        query = {'package': {'ecosystem': 'PyPI', 'name': 'requests'}, 'version': '2.19.0'}
        with self.assertRaisesRegex(ValueError, 'version filter'):
            transport('POST', '/v1/querybatch', {'queries':[query]}, 1)
        del query['version']
        result = json.loads(transport('POST', '/v1/querybatch', {'queries':[query]}, 1))
        self.assertEqual(result['results'][0]['vulns'][0]['id'], sample.advisory['id'])

    def test_no_network_and_all_cases_are_counted(self):
        with patch('socket.socket', side_effect=AssertionError('network')):
            report = accuracy.evaluate()
        for group, size in [('prose', 146), ('controls', 49), ('listed_prose', 137)]:
            for method in ('judge', 'scan'):
                score = report['scores'][group]['all'][method]
                self.assertEqual(score['total'], size)
                self.assertEqual(score['missing'], 0)
        self.assertEqual(report['scores']['controls']['all']['scan']['unknown_correct'], 10)
        self.assertEqual(len(report['rows']), 195)
        self.assertEqual(report['pipeline_differences'], 0)
        saved = accuracy.ROOT / 'docs/validation/accuracy.json'
        self.assertEqual(report, json.loads(saved.read_bytes()))

    def test_lost_candidate_is_missing_even_on_a_complete_lookup(self):
        sample = accuracy.load()[0]
        with tempfile.TemporaryDirectory() as tmp:
            result = accuracy.scan_case(sample, Path(tmp), transport=lambda *args: b'{"results":[{}]}')
        self.assertEqual(result['verdict'], 'missing')
        self.assertEqual(result['reason'], 'no_assessment')

    def test_extra_findings_are_not_silently_ignored(self):
        with self.assertRaisesRegex(ValueError, 'unexpected'):
            accuracy.select_assessment([{'advisory':'OTHER','verdict':'affected'}], 'EXPECTED')

