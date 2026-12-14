"""Command line entry point. Exit codes are part of the contract:

0  complete scan, nothing affected
1  complete scan, affected findings present
2  coverage incomplete (blocked/partial lookup, partial parse, undecidable)
3  input, usage or evidence error

Coverage wins over findings: an incomplete run must not be read as a clean or
a red gate without looking at the report. A baseline diff explains changes but
never changes the exit code — an unresolved disappearance stays a warning in
the report, not a green build.

History has two homes and one shape. Without ``--dsn`` it is a directory of
report payloads; with ``--dsn`` it is the ``scans`` table the API writes. Both
listings print the same columns and export the same JSON entry, and both feeds
a comparison through ``baseline.compare_views``. ``--record`` is the bridge the
other way: an online run from the CLI becomes a row the API can serve.
"""

import argparse
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import sys

from packaging.utils import canonicalize_name

from sbom_scanner import baseline as baseline_mod
from sbom_scanner.cache import (
    CacheError, find_reusable, humanize, list_history, record_report,
)
from sbom_scanner.models import Coverage, Verdict
from sbom_scanner.report.cyclonedx import render_cyclonedx
from sbom_scanner.report.html import render_html
from sbom_scanner.report.sarif import render_sarif
from sbom_scanner.scanner import (
    TOOL, PublicPolicy, ReuseInfo, ScanConfig, ScanError, ScanReport, read_lockfile,
    replay_input, scan_input,
)
from sbom_scanner.storage import MAX_PAGE, Storage, StorageError
from sbom_scanner.vulndb.osv import OsvClient
from sbom_scanner.vulndb.snapshot import SnapshotError, SnapshotStore

EXIT_CLEAN, EXIT_FINDINGS, EXIT_INCOMPLETE, EXIT_INPUT = 0, 1, 2, 3
DEFAULT_STORE = 'data/osv-cache'
DEFAULT_HISTORY = 'data/history'
SUMMARY_LIMIT = 10
MAX_REUSE_WINDOW = 7 * 24 * 3600

_REUSE_REASON = {
    'input_changed': '输入已变化',
    'previous_incomplete': '上一次结果不完整',
    'previous_not_online': '上一次不是在线扫描',
    'tool_changed': '工具版本不同',
    'config_changed': '作用域或公共策略不同',
    'store_changed': '证据目录不同',
    'expired': '超出复用窗口',
    'no_history': '没有历史记录',
}


class UsageError(ValueError):
    pass


class _Parser(argparse.ArgumentParser):
    """argparse exits 2 on bad usage; this CLI reserves 2 for partial coverage."""

    def error(self, message: str):
        raise UsageError(message)


@dataclass(frozen=True, slots=True)
class RunResult:
    report: ScanReport
    reuse: str = 'disabled'
    history: str | None = None
    warning: str | None = None
    stored: str | None = None


def _public_list(path: str) -> PublicPolicy:
    try:
        lines = Path(path).read_text(encoding='utf-8').splitlines()
    except (OSError, UnicodeError):
        raise UsageError(f'cannot read public package list: {path}') from None
    packages = set()
    for number, line in enumerate(lines, 1):
        entry = line.split('#', 1)[0].strip()
        if not entry:
            continue
        ecosystem, separator, name = entry.partition(':')
        if not separator:
            ecosystem, name = 'npm', entry
        name = name.strip()
        if ecosystem not in ('npm', 'PyPI') or not name:
            raise UsageError(f'line {number}: expected npm:NAME or PyPI:NAME')
        packages.add((ecosystem, canonicalize_name(name) if ecosystem == 'PyPI' else name))
    if not packages:
        raise UsageError(f'public package list is empty: {path}')
    return PublicPolicy('list', frozenset(packages))


def _builder() -> _Parser:
    parser = _Parser(prog='sbom-scanner', description='Local dependency vulnerability analysis.')
    parser.add_argument('--version', action='version', version=TOOL)
    commands = parser.add_subparsers(dest='command', required=True)

    scan = commands.add_parser('scan', help='parse a lockfile, query OSV, write reports')
    scan.add_argument('input', help='package-lock.json (v2/v3) or requirements-format .txt')
    scan.add_argument('--scope', choices=('version', 'package'), default='version',
                      help='version narrows candidates upstream; package is the audit sweep')
    scan.add_argument('--workers', type=int, default=8, help='concurrent detail requests (1-32)')
    scan.add_argument('--batch-size', type=int, default=100, help='candidate queries per request (1-1000)')
    scan.add_argument('--public', action='store_true',
                      help='allow parsed packages at OSV; explicitly private sources stay blocked')
    scan.add_argument('--public-file',
                      help='allow only listed packages: one npm:NAME or PyPI:NAME per line')
    scan.add_argument('--reuse-within', type=int, default=0, metavar='SECONDS',
                      help='reuse a complete online run of this exact input within N seconds (0 disables)')
    scan.add_argument('--history-dir',
                      help='where scans are recorded (default: sibling "history" of --store)')
    scan.add_argument('--no-history', action='store_true', help='do not record this scan')
    scan.add_argument('--baseline', metavar='PATH', help='compare against an earlier JSON report')

    replay = commands.add_parser('replay', help='rebuild a report from stored evidence, offline')
    replay.add_argument('manifest', help='evidence manifest key from a previous scan')
    replay.add_argument('--input', required=True, help='the same lockfile, byte for byte')
    replay.add_argument('--baseline', metavar='PATH', help='compare against an earlier JSON report')

    history = commands.add_parser('history', help='list recorded scans, newest first')
    history.add_argument('--history-dir', help=f'where scans are recorded (default: {DEFAULT_HISTORY})')
    history.add_argument('--dsn', help='read the history from PostgreSQL (the API\'s scans table)')
    history.add_argument('--for', dest='for_input', metavar='PATH',
                         help='only runs of this lockfile, matched by sha256')
    history.add_argument('--limit', type=int, default=20, help='rows to print (1-500)')
    history.add_argument('--json', dest='json_path', help='write the list as JSON here')
    history.add_argument('--quiet', action='store_true', help='suppress the stdout table')

    for command in (scan, replay):
        command.add_argument('--store', default=DEFAULT_STORE, help='evidence directory')
        command.add_argument('--json', dest='json_path', help='write the JSON report here')
        command.add_argument('--html', dest='html_path', help='write the HTML report here')
        command.add_argument('--sarif', dest='sarif_path', help='write a SARIF 2.1.0 JSON report here')
        command.add_argument('--cyclonedx', dest='cyclonedx_path', help='write a CycloneDX 1.6 JSON report here')
        command.add_argument('--quiet', action='store_true', help='suppress the stdout summary')
        command.add_argument('--dsn', help='PostgreSQL DSN used by --baseline-scan'
                                          + (' and --record' if command is scan else '')
                                          + ' (default: SBOM_DSN)')
        command.add_argument('--baseline-scan', metavar='SCAN_ID',
                             help='compare against a stored scan instead of a file')
    scan.add_argument('--record', action='store_true',
                      help='write this online run into the scans table, so the API can serve it')
    return parser


def _parse(argv) -> argparse.Namespace:
    parser = _builder()
    args = parser.parse_args(argv)
    if args.command == 'scan':
        if args.public and args.public_file:
            raise UsageError('--public and --public-file are mutually exclusive')
        if not 1 <= args.workers <= 32:
            raise UsageError('--workers must be between 1 and 32')
        if not 1 <= args.batch_size <= 1000:
            raise UsageError('--batch-size must be between 1 and 1000')
        if not 0 <= args.reuse_within <= MAX_REUSE_WINDOW:
            raise UsageError(f'--reuse-within must be between 0 and {MAX_REUSE_WINDOW}')
        args.policy = (_public_list(args.public_file) if args.public_file
                       else PublicPolicy('all') if args.public else PublicPolicy('none'))
    if args.command == 'history' and not 1 <= args.limit <= 500:
        raise UsageError('--limit must be between 1 and 500')
    if args.command == 'history' and args.dsn and args.history_dir:
        raise UsageError('--history-dir and --dsn are mutually exclusive')
    if args.command == 'history' and args.dsn and args.limit > MAX_PAGE:
        raise UsageError(f'--limit must be between 1 and {MAX_PAGE} when reading from --dsn')
    if args.command in ('scan', 'replay'):
        explicit = args.dsn
        # CI sets SBOM_DSN once; keeping the password out of argv is the point.
        args.dsn = explicit or os.environ.get('SBOM_DSN')
        uses_dsn = bool(args.baseline_scan or getattr(args, 'record', False))
        if args.baseline and args.baseline_scan:
            raise UsageError('--baseline and --baseline-scan are mutually exclusive')
        if uses_dsn and not args.dsn:
            raise UsageError('--baseline-scan and --record need --dsn (or SBOM_DSN)')
        if explicit and not uses_dsn:
            raise UsageError('--dsn only applies to --baseline-scan and --record')
    return args


def _policy_tuple(config: ScanConfig) -> tuple[str, tuple[str, ...]]:
    return config.policy.mode, tuple(sorted(f'{ecosystem}:{name}'
                                            for ecosystem, name in config.policy.packages))


def _history_dir(args: argparse.Namespace) -> Path:
    """History lives beside the evidence by default, not in the current directory."""
    if args.history_dir:
        return Path(args.history_dir)
    return Path(getattr(args, 'store', DEFAULT_STORE)).parent / 'history'


def _now(clock) -> datetime | None:
    if clock is None:
        return None
    return datetime.fromisoformat(clock().replace('Z', '+00:00'))


def _storage(dsn: str | None) -> Storage:
    """The service's tables; a missing DSN is a usage error, not a crash."""
    if not dsn:
        raise UsageError('--dsn is required here')
    return Storage(dsn)


def _sha256_of(path: str) -> str:
    """The identity ``--for`` matches on: file bytes, the same hash a scan uses."""
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        raise UsageError(f'cannot read input: {path}') from None


def _stored_baseline(storage: Storage, scan_id: str):
    payload = storage.payload(scan_id)
    if payload is None:
        raise UsageError(f'unknown_baseline_scan: {scan_id}')
    return baseline_mod.baseline_from_payload(payload)


def _record(storage: Storage, report: ScanReport) -> tuple[str | None, str | None]:
    """Write an online run into the scans table; a failure warns, never fails the scan.

    A cache-reused or replayed report is refused for the same reason the file
    history refuses it: it recreates a conclusion someone else reached, so it
    would enter the history as a scan that did not run.
    """
    if report.mode != 'online':
        return None, 'not stored: report is not an online run'
    try:
        scan_id, _created = storage.save(report, html=render_html(report))
    except StorageError as exc:
        return None, f'not stored: {exc.code}'
    return scan_id, None


def run(args: argparse.Namespace, *, clock=None) -> RunResult:
    name, text, sha256, size = read_lockfile(Path(args.input))
    target = getattr(args, 'baseline', None)
    baseline_scan = getattr(args, 'baseline_scan', None)
    # Fail on a bad baseline before touching the network.
    if target:
        previous = baseline_mod.load_baseline(Path(target))
    elif baseline_scan:
        previous = _stored_baseline(_storage(args.dsn), baseline_scan)
    else:
        previous = None
    store = SnapshotStore(Path(args.store))
    extra = {} if clock is None else {'clock': clock}
    state, recorded, warning, stored = 'disabled', None, None, None

    if args.command == 'replay':
        report = replay_input(args.manifest, text, name, store=store, input_sha=sha256,
                              input_bytes=size, store_path=args.store, **extra)
    else:
        config = ScanConfig(scope=args.scope, workers=args.workers, batch_size=args.batch_size,
                            policy=args.policy)
        report = None
        if args.reuse_within:
            decision = find_reusable(
                _history_dir(args), input_sha=sha256, tool=TOOL, scope=config.scope,
                policy=_policy_tuple(config), store=args.store,
                max_age_seconds=args.reuse_within, now=_now(clock))
            state = decision.state
            if decision.state == 'reused':
                entry = decision.entry
                report = replay_input(entry.manifest, text, name, store=store, input_sha=sha256,
                                      input_bytes=size, store_path=args.store, mode='cached',
                                      reuse=ReuseInfo(decision.age_seconds or 0,
                                                      decision.window_seconds,
                                                      entry.scan_id, entry.generated_at), **extra)
                if report.id != entry.scan_id or report.config.semantic() != config.semantic():
                    raise ScanError('history_evidence_mismatch')
        if report is None:
            try:
                client = OsvClient(store, scope=config.scope, workers=config.workers,
                                   batch_size=config.batch_size)
            except ValueError as exc:
                raise UsageError(str(exc)) from None
            report = scan_input(text, name, store=store, config=config, client=client,
                                input_sha=sha256, input_bytes=size, store_path=args.store, **extra)
            if not args.no_history:
                try:
                    recorded = str(record_report(_history_dir(args), report.payload()))
                except (CacheError, OSError) as exc:
                    warning = f'history not recorded: {getattr(exc, "code", exc)}'
        if getattr(args, 'record', False):
            # Before attach(): the row keeps the scan's own conclusion, and the
            # service computes any diff when asked, not once at insert time.
            stored, store_warning = _record(_storage(args.dsn), report)
            if store_warning:
                warning = warning or store_warning

    if previous is not None:
        report = baseline_mod.attach(report, baseline_mod.compare(previous, report))
    return RunResult(report, state, recorded, warning, stored)


def exit_code(report: ScanReport) -> int:
    if report.coverage is Coverage.PARTIAL:
        return EXIT_INCOMPLETE
    return EXIT_FINDINGS if report.counts['affected'] else EXIT_CLEAN


def _write_outputs(report: ScanReport, args: argparse.Namespace) -> list[str]:
    written = []
    if args.json_path:
        body = json.dumps(report.payload(), indent=2, ensure_ascii=False) + '\n'
        _write(Path(args.json_path), body)
        written.append(f'JSON {args.json_path}')
    if args.html_path:
        _write(Path(args.html_path), render_html(report))
        written.append(f'HTML {args.html_path}')
    for label, path, render in (('SARIF', args.sarif_path, render_sarif),
                                ('CycloneDX', args.cyclonedx_path, render_cyclonedx)):
        if path:
            _write(Path(path), json.dumps(render(report), indent=2, ensure_ascii=False) + '\n')
            written.append(f'{label} {path}')
    return written


def _write(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding='utf-8')


def _baseline_lines(diff) -> list[str]:
    comparability = '可比' if diff.comparable else '不可比（' + ', '.join(diff.incomparable_reasons) + '）'
    headline = f'基线   {diff.baseline_id[:12]}… · 结论{"已变" if diff.verdict_changed else "未变"} · {comparability}'
    ordered = [kind for kind in baseline_mod.KINDS if diff.counts.get(kind)]
    summary = ' · '.join(f'{baseline_mod.KIND_LABELS[kind]} {diff.counts[kind]}' for kind in ordered)
    lines = [headline, f'变化   {summary}' if summary else '变化   无新增或消失',
             f'       仍在受影响 {diff.counts["still_affected"]}']
    for change in diff.changes[:SUMMARY_LIMIT]:
        lines.append(f'       {baseline_mod.KIND_LABELS[change.kind]}  {change.component}  '
                     f'{change.advisory}  ({change.detail})')
    if len(diff.changes) > SUMMARY_LIMIT:
        lines.append(f'       … 另有 {len(diff.changes) - SUMMARY_LIMIT} 条，见报告')
    return lines


def summary(result: RunResult, written: list[str]) -> str:
    report = result.report
    counts = report.counts
    lines = [f'{TOOL} · {report.mode} · scope={report.config.scope} · workers={report.config.workers}',
             f'输入   {report.input_name}  sha256:{report.input_sha256[:12]}…  '
             f'({counts["occurrences"]} 个实例 → {counts["components"]} 个组件)']
    reasons = report.coverage_reasons()
    if reasons:
        lines.append(f'覆盖   不完整（{len(reasons)} 项）')
        lines.extend(f'         - {reason}' for reason in reasons[:SUMMARY_LIMIT])
        if len(reasons) > SUMMARY_LIMIT:
            lines.append(f'         - … 另有 {len(reasons) - SUMMARY_LIMIT} 项，见报告')
    else:
        lines.append('覆盖   完整')
    lines.append(f'结果   {counts["affected"]} 受影响 / {counts["unknown"]} 无法判定 / '
                 f'{counts["not_affected"]} 不受影响 / {counts["unscanned"]} 未查询')
    findings = report.findings
    for component, item in findings[:SUMMARY_LIMIT]:
        label = '受影响' if item.verdict is Verdict.AFFECTED else '无法判定'
        fix = f'  修复 → {", ".join(item.fixed)}' if item.fixed else ''
        lines.append(f'  {label}  {component.key}  {item.advisory}{fix}')
    if len(findings) > SUMMARY_LIMIT:
        lines.append(f'  … 另有 {len(findings) - SUMMARY_LIMIT} 条，见报告')
    if written:
        lines.append('报告   ' + ' · '.join(written))
    lines.append(f'证据   {report.manifest}  ({report.store_path})')
    if result.reuse == 'reused' and report.reuse:
        lines.append(f'缓存   复用 {humanize(report.reuse.age_seconds)}前的完整结果'
                     f'（窗口 {humanize(report.reuse.window_seconds)}，'
                     f'{report.reuse.source_scan_id[:12]}…），候选未重新查询')
    elif result.reuse not in ('disabled', 'reused'):
        lines.append(f'缓存   未复用（{_REUSE_REASON.get(result.reuse, result.reuse)}），已重新查询')
    if report.baseline is not None:
        lines.extend(_baseline_lines(report.baseline))
    if result.stored:
        lines.append(f'入库   scan {result.stored}（API: GET /v1/scans/{result.stored}）')
    lines.append(f'退出码 {exit_code(report)}')
    return '\n'.join(lines)


def _print_rows(rows: list[dict], *, empty: str, more: str | None) -> None:
    """One table for both sources; a row is a dict with the same keys."""
    if not rows:
        print(empty)
    for row in rows:
        print(f'{row["generated_at"]}  {row["mode"]:7}  {row["coverage"] or "?":8}  '
              f'{row["scan_id"][:12]}…  {row["counts"].get("affected", "?")} 受影响  '
              f'{row["input_name"]}')
    if more:
        print(more)


def _history_from_files(args: argparse.Namespace) -> int:
    directory = _history_dir(args)
    entries, problems = list_history(directory)
    if args.for_input:
        wanted = _sha256_of(args.for_input)
        entries = tuple(entry for entry in entries if entry.input_sha256 == wanted)
    body = {'schema': 'sbom.history/v1', 'source': 'files', 'directory': str(directory),
            'entries': [entry.as_json() for entry in entries],
            'diagnostics': list(problems), 'next_cursor': None}
    if args.json_path:
        _write(Path(args.json_path), json.dumps(body, indent=2, ensure_ascii=False) + '\n')
    for problem in problems:
        print(f'warning: history entry skipped: {problem}', file=sys.stderr)
    if not args.quiet:
        rows = [{'generated_at': entry.generated_at, 'mode': entry.mode,
                 'coverage': entry.coverage, 'scan_id': entry.scan_id,
                 'counts': entry.counts, 'input_name': entry.input_name}
                for entry in entries[:args.limit]]
        more = (f'… 另有 {len(entries) - args.limit} 条' if len(entries) > args.limit else None)
        _print_rows(rows, empty=f'没有历史记录（{directory}）', more=more)
    return EXIT_CLEAN


def _store_entry(row: dict) -> dict:
    """A stored row in the same JSON shape a history file uses."""
    return {'scan_id': row['id'], 'generated_at': row['generated_at'], 'mode': row['mode'],
            'tool': row['tool'], 'coverage': row['coverage'], 'scope': row['scope'],
            'public': {'mode': row['public']['mode'], 'packages': list(row['public']['packages'])},
            'input': {'name': row['input']['name'], 'sha256': row['input']['sha256']},
            'manifest': row['manifest'], 'store': row['store'], 'counts': row['counts']}


def _history_from_storage(args: argparse.Namespace) -> int:
    filters = {}
    if args.for_input:
        filters['input_sha256'] = _sha256_of(args.for_input)
    page = _storage(args.dsn).list_scans(limit=args.limit, **filters)
    body = {'schema': 'sbom.history/v1', 'source': 'postgres',
            'entries': [_store_entry(row) for row in page['scans']],
            'diagnostics': [], 'next_cursor': page['next_cursor']}
    if args.json_path:
        _write(Path(args.json_path), json.dumps(body, indent=2, ensure_ascii=False) + '\n')
    if not args.quiet:
        rows = [{'generated_at': row['generated_at'], 'mode': row['mode'],
                 'coverage': row['coverage'], 'scan_id': row['id'],
                 'counts': row['counts'], 'input_name': row['input']['name']}
                for row in page['scans']]
        more = (f'… 还有更早的记录（本页 {len(rows)} 条，--limit 是单页上限）'
                if page['next_cursor'] else None)
        _print_rows(rows, empty='没有历史记录（库）', more=more)
    return EXIT_CLEAN


def _history(args: argparse.Namespace) -> int:
    return _history_from_storage(args) if args.dsn else _history_from_files(args)


def main(argv=None) -> int:
    try:
        args = _parse(argv)
    except SystemExit as exc:  # --help / --version already printed
        return int(exc.code or 0)
    except UsageError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return EXIT_INPUT
    if args.command == 'history':
        try:
            return _history(args)
        except UsageError as exc:
            print(f'error: {exc}', file=sys.stderr)
            return EXIT_INPUT
        except StorageError as exc:
            print(f'error: {exc.code}', file=sys.stderr)
            return EXIT_INPUT
        except OSError as exc:
            print(f'error: io: {exc.strerror or exc}', file=sys.stderr)
            return EXIT_INPUT
    try:
        result = run(args)
        report = result.report
        written = _write_outputs(report, args)
    except UsageError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return EXIT_INPUT
    except (ScanError, CacheError, baseline_mod.BaselineError, StorageError) as exc:
        print(f'error: {exc.code}', file=sys.stderr)
        return EXIT_INPUT
    except SnapshotError as exc:
        print(f'error: evidence: {exc}', file=sys.stderr)
        return EXIT_INPUT
    except OSError as exc:
        print(f'error: io: {exc.strerror or exc}', file=sys.stderr)
        return EXIT_INPUT
    if result.warning:
        print(f'warning: {result.warning}', file=sys.stderr)
    if not args.quiet:
        print(summary(result, written))
    return exit_code(report)


if __name__ == '__main__':
    sys.exit(main())
