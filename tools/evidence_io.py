"""Offline integrity and new-file census. This is not a timing benchmark."""

import argparse
from collections import Counter
import json
from pathlib import Path
import tempfile

import benchmark as bench


def census(manifest, sample, pool):
    name = sample['id']
    text, _ = bench.sample_text(manifest, sample, pool)
    fixture = bench.Fixture.load(bench.FIXTURES / name)
    for entry in fixture.entries.values():
        body = fixture.body(entry['body'], entry.get('encoding'))
        if len(body) != entry['bytes']:
            raise SystemExit(f'{name}: response size mismatch')
    output = {'sample': name, 'input_sha256': bench._digest(text.encode()),
              'fixture_sha256': bench._digest(fixture.index_path.read_bytes()),
              'responses': len(fixture.entries)}
    with tempfile.TemporaryDirectory(prefix='e1-census-') as tmp:
        root = Path(tmp)
        for state in ('cold', 'warm'):
            before = set(root.rglob('*.json'))
            result = bench._scan_once(text, root, bench._scan_config(manifest), fixture,
                                      manifest['osv']['base_url'])
            new = set(root.rglob('*.json')) - before
            sources = Counter()
            for path in new:
                source = json.loads(path.read_bytes()).get('source', 'index')
                sources['detail' if '/vulns/' in source else source] += 1
            if (result['misses'] or any(result[k] != fixture.meta[k]
                    for k in ('verdict_digest', 'coverage', 'counts'))
                    or (state == 'warm' and result['requests'].get('detail', 0))):
                raise SystemExit(f'{name}: inconsistent {state} replay')
            output[state] = {'new_files': dict(sorted(sources.items())), 'total': len(new),
                             'requests': result['requests']}
            for key in ('verdict_digest', 'coverage', 'counts'):
                output[key] = result[key]
    return output


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--only')
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    if args.out.exists():
        raise SystemExit('choose a new output path')
    manifest = bench.load_manifest()
    pool = None
    records = []
    for sample in bench.select(manifest, args.only):
        if pool is None and sample['kind'] == 'synthetic':
            pool = bench._real_pool(manifest)
        row = census(manifest, sample, pool)
        print(row['sample'], row['cold']['total'], row['warm']['total'], flush=True)
        records.append(row)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open('x', encoding='utf-8') as handle:
        json.dump(records, handle, indent=2)
        handle.write('\n')


if __name__ == '__main__':
    main()
