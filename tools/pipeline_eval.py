"""Controlled npm pipeline comparison. Only synthetic inventories, no public registry."""

import argparse
from dataclasses import dataclass
import gzip
import io
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
from unittest.mock import patch

import accuracy
import benchmark
from sbom_scanner import cli
from sbom_scanner.scanner import scan_input
from sbom_scanner.vulndb.osv import OsvClient
from sbom_scanner.vulndb.snapshot import SnapshotStore

REFERENCE = accuracy.ROOT / 'docs/validation/pipeline.json'


@dataclass(frozen=True)
class Probe:
    original: str
    advisory: str
    version: str
    body: dict
    expected: str


def fixture():
    probes = {}
    for case in accuracy.load():
        component = case.component
        if case.group != 'prose' or component.ecosystem.value != 'npm':
            continue
        name = f'demo-probe-{len(probes):03d}'
        affected = []
        for entry in case.advisory['affected']:
            package = entry['package']
            if package['name'] == component.name and package['ecosystem'] == 'npm':
                if entry.get('versions') or not entry.get('ranges'):
                    raise ValueError('unsupported explicit version list')
                affected.append({'package': {'name': name, 'ecosystem': 'npm'},
                                 'ranges': entry['ranges']})
        if not affected or 'withdrawn' in case.advisory:
            raise ValueError('invalid or withdrawn probe')
        body = {'id': 'LOCAL-' + name, 'modified': case.advisory['modified'], 'affected': affected}
        probes[name] = Probe(component.name, case.advisory['id'], component.version, body, case.expected)
    return probes


def expression(ranges):
    """Translate only the half-open segments in this dataset, never textual labels."""
    segments = []
    for item in ranges:
        events = item['events']
        if (item['type'] != 'SEMVER' or len(events) != 2
                or set(events[0]) != {'introduced'} or set(events[1]) != {'fixed'}):
            raise ValueError('unsupported npm range')
        lower = events[0]['introduced']
        segments.append(('' if lower == '0' else '>=' + lower + ' ') + '<' + events[1]['fixed'])
    if not segments:
        raise ValueError('empty range')
    return ' || '.join(segments)


def prepare(work, probes):
    package = {'name': 'demo-inventory', 'version': '1.0.0', 'private': True,
               'dependencies': {name: p.version for name, p in probes.items()}}
    packages = {'': package}
    for name, p in probes.items():
        packages['node_modules/' + name] = {'version': p.version}
    lock = {'name': package['name'], 'version': package['version'], 'lockfileVersion': 3,
            'requires': True, 'packages': packages}
    (work / 'package.json').write_bytes(json.dumps(package).encode())
    path = work / 'package-lock.json'
    path.write_bytes(json.dumps(lock, sort_keys=True).encode())
    return path


def scan(work, lock, probes, drop):
    queried = {}
    batches = []
    details = {p.body['id']: p.body for p in probes.values()}

    def send(method, path, payload, timeout):
        if method == 'GET' and path.startswith('/v1/vulns/'):
            return json.dumps(details[path.split('/')[-1]]).encode()
        if method != 'POST' or path != '/v1/querybatch':
            raise ValueError('unexpected OSV request')
        results = []
        for query in payload['queries']:
            name = query['package']['name']
            if name in queried or query['package']['ecosystem'] != 'npm':
                raise ValueError('incorrect query')
            queried[name] = query['version']
            body = probes[name].body
            summary = {k: body[k] for k in ('id', 'modified')}
            results.append({'vulns': [] if name == drop else [summary]})
        batches.append(len(results))
        return json.dumps({'results': results}).encode()

    def client(store, **kwargs):
        return OsvClient(store, transport=send, **kwargs)

    out = work / 'report.json'
    args = ['--store', str(work / 'store'), '--json', str(out), '--quiet']
    with patch.object(cli, 'OsvClient', client):
        code = cli.main(['scan', str(lock), '--no-history', '--public', *args])
    if code != 1 or queried != {name: p.version for name, p in probes.items()}:
        raise ValueError('scan failed or inventory was lost')
    report = json.loads(out.read_bytes())
    manifest = report['evidence']['manifest']
    with patch.object(cli, 'OsvClient', side_effect=AssertionError('replay opened a client')):
        replay_code = cli.main(['replay', manifest, '--input', str(lock), *args])
    replay = json.loads(out.read_bytes())
    if (replay_code != code or report['scan']['id'] != replay['scan']['id']
            or replay['scan']['mode'] != 'offline'
            or any(report[k] != replay[k] for k in ('components', 'summary', 'coverage'))):
        raise ValueError('evidence replay mismatch')
    outcomes = {}
    for item in report['components']:
        name = item['name']
        probe = probes[name]
        if (name in outcomes or item['version'] != probe.version or item['lookup']['status'] != 'complete'
                or len(item['occurrences']) != 1 or item['occurrences'][0]['depth'] != 0):
            raise ValueError('incorrect report inventory')
        result = accuracy.select_assessment(item['assessments'], probe.body['id'])
        outcomes[name] = result['verdict']
    if outcomes.keys() != probes.keys():
        raise ValueError('missing report component')
    return {'score': accuracy.score((p.expected, outcomes[k]) for k, p in probes.items()),
            'coverage': report['coverage']['status'], 'exit': code, 'batches': batches,
            'outcomes': outcomes, 'replay_equal': True,
            'missing': sorted(k for k, v in outcomes.items() if v == 'missing')}


def evaluate():
    probes = fixture()
    with tempfile.TemporaryDirectory(prefix='sbom-controlled-') as tmp:
        work = Path(tmp)
        lock = prepare(work, probes)
        result = {'input_sha256': accuracy.digest(lock.read_bytes()),
                  'normal': scan(work, lock, probes, None),
                  'drop_one': scan(work, lock, probes, 'demo-probe-000')}
    if result['normal']['missing'] or result['drop_one']['missing'] != ['demo-probe-000']:
        raise ValueError('candidate count mismatch')
    return result


def historical():
    """Preselect the denominator from the raw generated inputs, before any scanner result."""
    probes = fixture()
    manifest = benchmark.load_manifest()
    pool = benchmark._real_pool(manifest)
    config = benchmark._scan_config(manifest)
    samples = benchmark.select(manifest, 'syn-5000-*')
    if [s['id'] for s in samples] != ['syn-5000-a', 'syn-5000-b', 'syn-5000-c']:
        raise ValueError('historical samples changed')
    inputs = []
    for sample in samples:
        text, _ = benchmark.sample_text(manifest, sample, pool)
        inventory = {(k.split('node_modules/')[-1], v['version'])
                     for k, v in json.loads(text)['packages'].items() if k}
        if len(inventory) != 5000:
            raise ValueError('synthetic input mismatch')
        eligible = {k: p for k, p in probes.items() if (p.original, p.version) in inventory}
        inputs.append((sample['id'], text, eligible))
    rows, captures = {}, []
    for sample, text, eligible in inputs:
        frozen = benchmark.Fixture.load(benchmark.FIXTURES / sample)
        transport = benchmark.Replayer(frozen, manifest['osv']['base_url'])
        with tempfile.TemporaryDirectory(prefix='sbom-history-') as tmp:
            store = SnapshotStore(Path(tmp))
            report = scan_input(text, 'package-lock.json', store=store, config=config,
                                client=benchmark._client(store, config, transport))
        if (transport.misses or report.counts != frozen.meta['counts']
                or report.verdict_digest() != frozen.meta['verdict_digest']
                or report.coverage.value != 'complete' or config.scope != 'version'):
            raise ValueError('incomplete historical replay')
        captures.append({'sample': sample, 'input_sha256': report.input_sha256,
                         'index_sha256': accuracy.digest(frozen.index_path.read_bytes()),
                         'recorded_at': frozen.meta['recorded_at'], 'overlap': len(eligible),
                         'requests': dict(transport.counts)})
        parsed = {(c.name, c.version): c for c in report.components}
        for name, p in eligible.items():
            item = parsed.get((p.original, p.version))
            result = 'missing_component'
            if item:
                if item.lookup_status != 'complete' or item.lookup_scope != 'version':
                    raise ValueError('incomplete or widened version query')
                hit = item.assessment_map.get(p.advisory)
                result = hit.verdict.value if hit else 'not_returned'
            if name in rows and rows[name]['result'] != result:
                raise ValueError('overlapping observations disagree')
            row = rows.setdefault(name, {'expected': p.expected, 'advisory': p.advisory,
                                        'result': result, 'samples': []})
            row['samples'].append(sample)
    if len(rows) != 16 or sum(r['expected'] == 'affected' for r in rows.values()) != 9:
        raise ValueError('historical overlap changed')
    positives = [r for r in rows.values() if r['expected'] == 'affected']
    return {'samples': captures, 'rows': rows, 'positive_labels': len(positives),
            'positive_candidates': sum(r['result'] in accuracy.LABELS for r in positives),
            'positive_alerts': sum(r['result'] == 'affected' for r in positives),
            'negative_alerts': sum(r['result'] == 'affected' and r['expected'] == 'not_affected'
                                   for r in rows.values())}


def validate_bulk(probes, inventory):
    if inventory != {name: [item.version] for name, item in probes.items()}:
        raise ValueError('npm bulk input differs from the locked inventory')


def registry(probes, requests):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, data):
            raw = json.dumps(data).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            if self.path != '/-/npm/v1/security/advisories/bulk':
                return self.send_error(404)
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 65536:
                return self.send_error(400)
            raw = self.rfile.read(size)
            if self.headers.get('Content-Encoding') == 'gzip':
                with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
                    raw = stream.read(65537)
                if len(raw) > 65536:
                    return self.send_error(400)
            inventory = json.loads(raw)
            requests.append(inventory)
            response = {}
            for index, (name, item) in enumerate(probes.items(), 1):
                ranges = [r for entry in item.body['affected'] for r in entry['ranges']]
                response[name] = [{'name': name, 'id': index, 'title': 'Local range probe',
                                   'severity': 'moderate', 'url': f'https://example.invalid/{index}',
                                   'vulnerable_versions': expression(ranges)}]
            self.reply(response)

        def do_GET(self):
            name = self.path.lstrip('/')
            if name not in probes:
                return self.send_error(404)
            version = probes[name].version
            self.reply({'name': name, 'dist-tags': {'latest': version},
                        'versions': {version: {'name': name, 'version': version}}})

    return ThreadingHTTPServer(('127.0.0.1', 0), Handler)


def audit():
    probes = fixture()
    requests = []
    node = shutil.which('node')
    npm = shutil.which('npm.cmd' if os.name == 'nt' else 'npm')
    if not npm or not node:
        raise ValueError('install Node.js and npm to repeat the independent comparison')
    command = [npm]
    if os.name == 'nt':
        command = [node, str(Path(npm).parent / 'node_modules/npm/bin/npm-cli.js')]
    with tempfile.TemporaryDirectory(prefix='sbom-audit-') as tmp, registry(probes, requests) as server:
        work = Path(tmp)
        lock = prepare(work, probes)
        origin = f'http://127.0.0.1:{server.server_port}'
        env = {k: v for k, v in os.environ.items()
               if k.upper() in {'SYSTEMROOT', 'PATH', 'PATHEXT', 'TEMP', 'TMP', 'WINDIR'}}
        env.update(HOME=tmp, USERPROFILE=tmp, NO_PROXY='127.0.0.1',
                   npm_config_userconfig=str(work / 'user.conf'),
                   npm_config_globalconfig=str(work / 'global.conf'),
                   npm_config_cache=str(work / 'cache'), npm_config_registry=origin,
                   npm_config_update_notifier='false', npm_config_ignore_scripts='true')
        options = dict(env=env, cwd=tmp, capture_output=True, timeout=60)
        version = subprocess.run([*command, '--version'], check=True, **options).stdout.decode().strip()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            result = subprocess.run([*command, 'audit', '--json', '--package-lock-only',
                                     '--ignore-scripts', '--fetch-retries=0', '--registry', origin], **options)
        finally:
            server.shutdown()
            thread.join()
        if len(requests) != 1:
            raise ValueError(f'expected one local bulk request, got {len(requests)}')
        validate_bulk(probes, requests[0])
        raw = json.loads(result.stdout)
        if (result.returncode not in (0, 1) or raw.get('auditReportVersion') != 2
                or 'error' in raw or 'vulnerabilities' not in raw):
            raise ValueError('npm audit did not complete')
        hits = raw['vulnerabilities']
        if (not set(hits) <= probes.keys() or raw['metadata']['vulnerabilities']['total'] != len(hits)
                or bool(result.returncode) != bool(hits)):
            raise ValueError('unexpected npm result')
        for name, hit in hits.items():
            if hit['nodes'] != ['node_modules/' + name] or not hit['isDirect']:
                raise ValueError('ambiguous npm finding')
        outcomes = {name: 'affected' if name in hits else 'not_affected' for name in probes}
        return {'version': version, 'input_sha256': accuracy.digest(lock.read_bytes()),
                'exit': result.returncode, 'inventory': requests[0], 'outcomes': outcomes,
                'score': accuracy.score((p.expected, outcomes[k]) for k, p in probes.items())}


def compare(sbom, npm):
    probes = fixture()
    validate_bulk(probes, npm['inventory'])
    a, b = sbom['normal']['outcomes'], npm['outcomes']
    if (a.keys() != probes.keys() or b.keys() != probes.keys()
            or sbom['input_sha256'] != npm['input_sha256']):
        raise ValueError('comparison input mismatch')
    if (set(b.values()) - {'affected', 'not_affected'}
            or npm['score'] != accuracy.score((p.expected, b[k]) for k, p in probes.items())):
        raise ValueError('invalid npm outcome or score')
    return {'total': len(probes), 'agree': sum(a[k] == b[k] for k in probes),
            'differences': [k for k in probes if a[k] != b[k]],
            'label_differences': [
                {'probe': k, 'advisory': p.advisory, 'version': p.version, 'expected': p.expected,
                 'sbom': a[k], 'npm': b[k]} for k, p in probes.items()
                if a[k] != p.expected or b[k] != p.expected]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--out', type=Path, help='save new evidence, never overwrite')
    mode.add_argument('--check', action='store_true', help='compare with saved evidence')
    args = parser.parse_args()
    sbom, npm = evaluate(), audit()
    comparison = compare(sbom, npm)
    history = historical()
    data = {'format': 1, 'sbom': sbom, 'npm_audit': npm, 'comparison': comparison, 'historical': history}
    if args.out:
        with args.out.open('x', encoding='utf-8', newline='\n') as stream:
            json.dump(data, stream, indent=2, sort_keys=True)
            stream.write('\n')
    print(json.dumps(comparison, indent=2))
    print('recall:', sbom['normal']['score']['recall'], 'drop one:', sbom['drop_one']['score']['recall'])
    print('historical positives:', history['positive_alerts'], '/', history['positive_labels'],
          'negative alerts:', history['negative_alerts'])
    if args.check and data != json.loads(REFERENCE.read_bytes()):
        raise SystemExit('evidence changed, check npm version and row differences')


if __name__ == '__main__':
    main()
