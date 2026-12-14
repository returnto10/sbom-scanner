"""Offline, fixed-candidate accuracy evaluation. No live advisory discovery."""

import argparse
from dataclasses import dataclass
import gzip
import hashlib
import json
from pathlib import Path
import tempfile

from sbom_scanner.judge.ranges import judge
from sbom_scanner.models import Component, Ecosystem
from sbom_scanner.scanner import PublicPolicy, ScanConfig, TOOL, replay_input, scan_input
from sbom_scanner.vulndb.osv import OsvClient
from sbom_scanner.vulndb.snapshot import SnapshotStore

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'benchmarks/accuracy'
LABELS = ('affected', 'not_affected', 'unknown')
GROUPS = ('prose', 'controls')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def ratio(num, den):
    return round(num / den, 6) if den else None


def score(pairs):
    """All known positives are in the recall denominator, even when no answer arrived."""
    matrix = {expected: dict.fromkeys((*LABELS, 'missing'), 0) for expected in LABELS}
    for expected, observed in pairs:
        if expected not in matrix or observed not in matrix[expected]:
            raise ValueError('invalid accuracy label')
        matrix[expected][observed] += 1
    yes, no, uncertain = (matrix[k] for k in LABELS)
    tp, fp, tn = yes['affected'], no['affected'], no['not_affected']
    positives, negatives = sum(yes.values()), sum(no.values())
    known = positives + negatives
    fn = positives - tp
    decided = known - sum(row['unknown'] + row['missing'] for row in (yes, no))
    return {
        'total': known + sum(uncertain.values()), 'known': known,
        'positives': positives, 'negatives': negatives, 'tp': tp, 'fp': fp, 'tn': tn, 'fn': fn,
        'unknown_expected': sum(uncertain.values()), 'unknown_correct': uncertain['unknown'],
        'abstentions_on_known': yes['unknown'] + no['unknown'],
        'missing': sum(row['missing'] for row in matrix.values()),
        'precision': ratio(tp, tp + fp), 'recall': ratio(tp, positives),
        'accuracy': ratio(tp + tn, known), 'f1': ratio(2 * tp, 2 * tp + fp + fn),
        'decision_rate': ratio(decided, known), 'matrix': matrix,
    }


@dataclass(frozen=True)
class Case:
    group: str
    component: Component
    advisory: dict
    expected: str


def read_record(row, group):
    if group == 'controls':
        return row['record']
    path = (ROOT / row['source']).resolve()
    if path.is_relative_to(ROOT / 'benchmarks/fixtures') and path.suffix == '.gz':
        with gzip.open(path, 'rb') as stream:
            raw = stream.read(8 * 1024 * 1024 + 1)
    elif path.parent in (ROOT / 'docs/validation/c1-evidence/objects',
                          ROOT / 'docs/validation/c3-evidence/objects'):
        raw = SnapshotStore(path.parent.parent).get(path.stem).raw
    else:
        raise ValueError('unexpected advisory location')
    if digest(raw) != row['sha256']:
        raise ValueError('advisory digest mismatch')
    return json.loads(raw)


def expand(rows, group):
    aliases = set()
    for row in rows:
        body = read_record(row, group)
        ids = {body['id'], *body.get('aliases', [])}
        if ids & aliases:
            raise ValueError('duplicate advisory or alias')
        aliases.update(ids)
        if body['id'] != row['advisory'] or not row['basis'].strip():
            raise ValueError('incorrect advisory identity or missing basis')
        if group == 'prose' and not (row['affected'] and row['not_affected'] and body.get('details')):
            raise ValueError('prose requires both classes and a description')
        seen = set()
        for expected in LABELS:
            versions = row.get(expected, [])
            if not isinstance(versions, list):
                raise ValueError('invalid versions')
            for version in versions:
                if version in seen:
                    raise ValueError('duplicate or conflicting label')
                seen.add(version)
                component = Component(Ecosystem(row['ecosystem']), row['name'], version)
                yield Case(group, component, body, expected)
        if not seen:
            raise ValueError('empty advisory')


def load(root=DATA):
    manifest = json.loads((root / 'manifest.json').read_bytes())
    if manifest['format'] != 1:
        raise ValueError('unsupported manifest')
    cases = []
    for group in GROUPS:
        raw = (root / f'{group}.json').read_bytes()
        lock = manifest[group]
        if digest(raw) != lock['sha256']:
            raise ValueError(f'{group}: label digest mismatch')
        rows = json.loads(raw)
        batch = list(expand(rows, group))
        if (len(rows), len(batch)) != (lock['records'], lock['cases']) or not batch:
            raise ValueError(f'{group}: denominator changed')
        cases.extend(batch)
    return cases


def fixed_transport(component, advisory):
    """Deliver one candidate regardless of version or expected answer."""
    package = {'ecosystem': component.ecosystem.value, 'name': component.name}
    summary = {key: advisory[key] for key in ('id', 'modified')}

    def send(method, path, payload, timeout):
        if method == 'POST' and path == '/v1/querybatch':
            if payload != {'queries': [{'package': package}]}:
                raise ValueError('unexpected query or upstream version filter')
            return json.dumps({'results': [{'vulns': [summary]}]}).encode()
        if method == 'GET' and path == '/v1/vulns/' + advisory['id']:
            return json.dumps(advisory).encode()
        raise ValueError('unexpected transport request')
    return send


def scan_input_for(component):
    name, version = component.name, component.version
    if component.ecosystem == Ecosystem.PYPI:
        return 'requirements.txt', f'{name}=={version}\n'
    return 'package-lock.json', json.dumps({
        'lockfileVersion': 3,
        'packages': {'': {'dependencies': {name: version}},
                     'node_modules/' + name: {'version': version}},
    })


def select_assessment(items, advisory):
    if not items:
        return {'verdict': 'missing', 'reason': 'no_assessment'}
    if len(items) != 1 or items[0]['advisory'] != advisory:
        raise ValueError('unexpected or repeated assessment')
    return {key: items[0][key] for key in ('verdict', 'reason')}


def scan_case(case, directory, transport=None):
    component = case.component
    name, text = scan_input_for(component)
    store = SnapshotStore(directory)
    config = ScanConfig(scope='package', policy=PublicPolicy('all'), workers=1)
    client = OsvClient(store, transport=transport or fixed_transport(component, case.advisory),
                       scope=config.scope, workers=1, attempts=1)
    report = scan_input(text, name, store=store, config=config, client=client)
    replay = replay_input(report.manifest, text, name, store=store)
    if (report.id != replay.id or report.counts != replay.counts
            or report.coverage != replay.coverage or report.components != replay.components):
        raise ValueError('offline replay changed the result')
    payload = report.payload()
    items = payload['components']
    if not items:
        return {'verdict': 'missing', 'reason': 'no_component', 'coverage': payload['coverage']['status']}
    item = items[0]
    if len(items) != 1 or (item['ecosystem'], item['name'], item['version']) != (
            component.ecosystem.value, component.name, component.version):
        raise ValueError('unexpected parsed component')
    result = select_assessment(item['assessments'], case.advisory['id'])
    return dict(result, coverage=payload['coverage']['status'], lookup=item['lookup']['status'])


def release_index(root=DATA):
    manifest = json.loads((root / 'manifest.json').read_bytes())
    raw = (root / 'releases.json').read_bytes()
    if digest(raw) != manifest['releases_sha256']:
        raise ValueError('registry snapshot digest mismatch')
    metadata = json.loads(raw)
    if metadata['prose_sha256'] != manifest['prose']['sha256']:
        raise ValueError('registry label set mismatch')
    index = {}
    for item in metadata['packages']:
        key = item['ecosystem'], item['name']
        if key in index or not item['versions']:
            raise ValueError('duplicate or empty registry entry')
        index[key] = set(item['versions'])
    return index


def evaluate():
    rows = []
    cases = load()
    releases = release_index()
    with tempfile.TemporaryDirectory(prefix='sbom-accuracy-') as tmp:
        for index, case in enumerate(cases):
            component = case.component
            listed = None
            if case.group == 'prose':
                listed = component.version in releases[component.ecosystem.value, component.name]
            local = judge(component, case.advisory).assessment
            scan = scan_case(case, Path(tmp) / str(index))
            rows.append({'group': case.group, 'ecosystem': component.ecosystem.value,
                         'name': component.name, 'version': component.version, 'listed': listed,
                         'advisory': case.advisory['id'], 'expected': case.expected,
                         'judge': local.verdict.value, 'judge_reason': local.reason,
                         'scan': scan['verdict'], 'scan_reason': scan['reason'],
                         'lookup': scan.get('lookup', 'missing'), 'coverage': scan['coverage']})
    scores = {}
    for group in (*GROUPS, 'listed_prose'):
        scores[group] = {}
        subset = [r for r in rows if r['group'] == group or (group == 'listed_prose' and r['listed'])]
        for ecosystem in ('all', 'npm', 'PyPI'):
            selected = [r for r in subset if ecosystem in ('all', r['ecosystem'])]
            scores[group][ecosystem] = {
                method: score((r['expected'], r[method]) for r in selected)
                for method in ('judge', 'scan')}
    return {
        'format': 1, 'tool': TOOL, 'scope': 'package', 'fixed_candidates': True,
        'labels': json.loads((DATA / 'manifest.json').read_bytes()), 'scores': scores,
        'pipeline_differences': sum(r['judge'] != r['scan'] for r in rows),
        'mismatches': [i for i, r in enumerate(rows)
                       if r['expected'] != r['judge'] or r['expected'] != r['scan']],
        'rows': rows,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    target = parser.add_mutually_exclusive_group()
    target.add_argument('--out', type=Path, help='write a new JSON evidence file')
    target.add_argument('--check', type=Path, help='compare all outcomes with saved JSON')
    args = parser.parse_args(argv)
    try:
        report = evaluate()
        for group, scores in report['scores'].items():
            for method, result in scores['all'].items():
                print(group, method, ' '.join(f'{k}={result[k]}' for k in
                      ('known', 'tp', 'fp', 'tn', 'fn', 'precision', 'recall', 'f1', 'accuracy')))
        print('mismatches (zero-based):', report['mismatches'])
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            with args.out.open('x', encoding='utf-8', newline='\n') as file:
                json.dump(report, file, indent=2, ensure_ascii=False)
                file.write('\n')
        if args.check and report != json.loads(args.check.read_bytes()):
            print('results differ from saved evidence')
            return 1
        return int(bool(report['pipeline_differences']) or any(
            row['lookup'] != 'complete' or row['scan'] == 'missing' for row in report['rows']))
    except (ValueError, OSError, KeyError, TypeError, EOFError) as exc:
        print(f'evaluation failed: {exc}')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
