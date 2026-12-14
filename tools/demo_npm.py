"""Read-only B2 teaching demo. This is not the eventual scanner CLI."""

import argparse
import json
from pathlib import Path

from sbom_scanner.graph import shortest_paths
from sbom_scanner.models import ContractError
from sbom_scanner.parsers.npm import MAX_LOCKFILE_BYTES, parse_package_lock


def main() -> None:
    parser = argparse.ArgumentParser(description='离线展示 npm 组件和最短引入路径，不扫描漏洞')
    parser.add_argument('lockfile', nargs='?', type=Path,
                        default=Path(__file__).resolve().parents[1] / 'tests/fixtures/npm/hoisted-v3.json')
    args = parser.parse_args()
    try:
        with args.lockfile.open('rb') as stream:
            raw = stream.read(MAX_LOCKFILE_BYTES + 1)
        if len(raw) > MAX_LOCKFILE_BYTES:
            raise ContractError('input_too_large', 'lockfile')
        result = parse_package_lock(raw.decode('utf-8-sig'), lockfile=args.lockfile.name)
    except (OSError, UnicodeError, ContractError) as exc:
        parser.exit(2, f'输入无法解析（{type(exc).__name__}）。请检查编码、结构、版本和文件大小。\n')
    paths = shortest_paths(result.graph, result.direct_ids)
    nodes = {o.id: o for o in result.graph.occurrences}

    def label(key: str) -> str:
        c = nodes[key].component
        return f'{c.name}@{c.version}'

    print(json.dumps({
        'coverage': result.graph.coverage,
        'instances': len(nodes),
        'edges': len(result.graph.edges),
        'direct': len(result.direct_ids),
        'packages': [{
            'location': key,
            'package': label(key),
            'direct': key in result.direct_ids,
            'depth': len(paths[key]) - 1 if key in paths else None,
            'path': [label(item) for item in paths[key]] if key in paths else None,
        } for key in nodes],
        'diagnostics': result.graph.diagnostics,
    }, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
