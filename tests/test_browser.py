"""Browser adapter tests run against the same Python scanner as the CLI."""
import json
from pathlib import Path
import sys
import tomllib
import unittest
from tempfile import TemporaryDirectory
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'web'))
from browser_scan import evaluate
sys.path.insert(0, str(ROOT / 'tools'))
from check_site import compare


class BrowserScanTests(unittest.TestCase):
    def test_branch_site_detects_drift_across_platforms(self):
        with TemporaryDirectory() as tmp:
            built, published = Path(tmp) / 'build', Path(tmp) / 'pages'
            for directory, body in [(built, b'x = 1\n'), (published, b'x = 1\r\n')]:
                directory.mkdir()
                with ZipFile(directory / 'scanner.zip', 'w') as archive:
                    archive.writestr('main.py', body)
            (published / '.nojekyll').touch()
            self.assertEqual(compare(built, published), [])
            (built / 'worker.js').write_bytes(b'changed')
            self.assertEqual(compare(built, published), ['worker.js'])
            with ZipFile(published / 'scanner.zip', 'w') as archive:
                archive.writestr('main.py', b'x = 2\n')
            self.assertEqual(compare(built, published), ['scanner.zip', 'worker.js'])

    def test_dependency_pins(self):
        pins = tomllib.loads((ROOT / 'pyproject.toml').read_text('utf8'))['project']['dependencies']
        self.assertIn('semver==3.1.3', pins)
        for dep in pins:
            self.assertIn(dep, (ROOT / 'requirements-dev.txt').read_text().splitlines())

    def test_local_only(self):
        def blocked(*args):
            self.fail('network request without consent')
        data = evaluate('requirements.txt', 'demo==1.0.0', False, blocked)
        self.assertEqual(data['report']['summary']['unscanned'], 1)
        self.assertEqual(data['report']['coverage']['status'], 'partial')
        self.assertEqual(data['cdx']['specVersion'], '1.6')
        self.assertEqual(data['sarif']['version'], '2.1.0')
        self.assertIn('demo', data['html'])

    def test_osv_and_baseline(self):
        raw = (ROOT / 'docs/validation/b5-demo-lock.json').read_bytes().decode()
        def empty(method, path, payload, timeout):
            self.assertEqual(path, '/v1/querybatch')
            return json.dumps({'results': [{} for q in payload['queries']]}).encode()
        first = evaluate('package-lock.json', raw, True, empty)['report']
        self.assertEqual(first['summary']['components'], 3)
        self.assertEqual(first['summary']['unscanned'], 0)
        again = evaluate('package-lock.json', raw, True, empty, first)['report']
        self.assertTrue(again['baseline']['comparable'])
        def fail(*args):
            raise TimeoutError()
        partial = evaluate('package-lock.json', raw, True, fail)['report']
        self.assertEqual(partial['coverage']['status'], 'partial')
        self.assertGreater(partial['summary']['incomplete_lookups'], 0)
