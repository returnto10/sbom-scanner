"""Produce an inventory and OSV reports for this project's approved dependencies."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'artifacts/private/dependencies'


def scan(source, label):
    command = [sys.executable, '-m', 'sbom_scanner', 'scan', str(source),
               '--public-file', str(ROOT / '.github/public-packages.txt'),
               '--no-history', '--quiet', '--store', str(ROOT / 'data/ci-cache')]
    for option, extension in [('json', 'json'), ('html', 'html'), ('cyclonedx', 'cdx.json'),
                              ('sarif', 'sarif.json')]:
        command += ['--' + option, str(OUT / f'{label}.{extension}')]
    result = subprocess.run(command, cwd=ROOT)
    if result.returncode not in (0, 1, 2):
        raise RuntimeError(f'{label}: scan failed ({result.returncode})')
    data = json.loads((OUT / f'{label}.json').read_bytes())
    s = data['summary']
    status = data['coverage']['status']
    line = (f"{label} | {s['components']} | {s['affected']} | {s['unknown']} | "
            f"{s['unscanned']} | {s['incomplete_lookups']} | {status} | {result.returncode}")
    print(line)
    if result.returncode == 2:
        print(f'::warning::{label} coverage is partial. Review the downloaded report.')
    return line, any(s[k] for k in ('affected', 'unknown', 'unscanned', 'incomplete_lookups'))


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    dependencies = tomllib.loads((ROOT / 'pyproject.toml').read_text('utf8'))['project']['dependencies']
    direct = OUT / 'requirements.txt'
    direct.write_text('\n'.join(dependencies) + '\n', encoding='utf8')
    rows = [scan(ROOT / 'package-lock.json', 'npm'), scan(direct, 'python')]
    if os.getenv('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf8') as summary:
            print('## 依赖检查\n\n清单 | 组件 | 受影响 | 未知 | 未查询 | 查询不完整 | 覆盖 | 退出码',
                  '---|---|---|---|---|---|---|---', *(r[0] for r in rows),
                  '\n仅检查 npm 锁文件和 Python 直接运行依赖。部分覆盖不能证明没有漏洞。',
                  sep='\n', file=summary)
    return int(any(r[1] for r in rows))


if __name__ == '__main__':
    raise SystemExit(main())
