"""Replay two archived demo inputs without network access or a database."""

import argparse
from contextlib import chdir
from datetime import datetime
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from sbom_scanner import cli

EXAMPLES = (
    ('before', 'b5-demo-lock.json', 'c3-baseline.json'),
    ('after', 'c3-lock-b.json', 'c3-diff.json'),
)


def generate(destination):
    dest = Path(destination).resolve()
    dest.mkdir(parents=True, exist_ok=False)
    reports = []
    with chdir(ROOT):
        data = Path('docs/validation')
        for label, source, reference in EXAMPLES:
            expected = json.loads((data / reference).read_bytes())
            output = dest / (label + '.json')
            args = ['replay', expected['evidence']['manifest'], '--input', str(data / source),
                    '--store', 'docs/validation/c3-evidence', '--json', str(output),
                    '--html', str(dest / (label + '.html')), '--quiet']
            if label == 'after':
                args.extend(['--baseline', str(dest / 'before.json'),
                             '--sarif', str(dest / 'after.sarif.json'),
                             '--cyclonedx', str(dest / 'after.cdx.json')])
            # Both historical reports have complete coverage and findings.
            if cli.main(args) != 1:
                raise ValueError(f'{label}: unexpected scanner exit')
            report = json.loads(output.read_bytes())
            if (report['scan']['mode'] != 'offline'
                    or any(report['scan'][k] != expected['scan'][k] for k in ('id', 'verdict_digest'))
                    or any(report[k] != expected[k] for k in ('input', 'coverage', 'summary'))):
                raise ValueError(f'{label}: archived result changed')
            if label == 'after' and report['baseline']['counts'] != expected['baseline']['counts']:
                raise ValueError('difference counts changed')
            reports.append(report)
    return reports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, help='new directory, default artifacts/private/demo-<time>')
    args = parser.parse_args()
    dest = args.out or ROOT / 'artifacts/private' / datetime.now().strftime('demo-%Y%m%d-%H%M%S-%f')
    try:
        before, after = generate(dest)
    except (OSError, ValueError, KeyError) as exc:
        raise SystemExit(f'演示校验失败，请检查输入、证据和输出目录。{exc}') from None
    for title, report in [('变更前', before), ('变更后', after)]:
        s = report['summary']
        print(f"{title}  {s['components']} 个组件，{s['occurrences']} 个安装位置，"
              f"{s['affected']} 条受影响。扫描与判定指纹均已复核。")
    changes = after['baseline']['counts']
    print(f"升级后仍受影响 {changes['upgrade_still_affected']} 条，"
          f"确认修复 {changes['fixed_confirmed']} 条。")
    print(f"离线演示通过。打开 {dest.resolve() / 'after.html'}")


if __name__ == '__main__':
    main()
