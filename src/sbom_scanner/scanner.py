"""Scan orchestration: lockfile -> lookups -> judgments -> one report.

Online scanning fetches candidates, stores every ``FetchResult`` and writes one
evidence manifest that maps a component identity to its result snapshot.
Replay reads that manifest and the same lockfile and never touches the network,
so a report can be reproduced from evidence instead of re-querying upstream.

Coverage is tracked separately from success: a blocked package, a failed
lookup, a partial parse or an undecidable advisory all make the report
incomplete even though the run itself succeeded.
"""

from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version as _dist_version
import hashlib
import json
from pathlib import Path
from typing import TYPE_CHECKING

from packaging.utils import canonicalize_name

from sbom_scanner.graph import shortest_paths
from sbom_scanner.judge.ranges import judge
from sbom_scanner.models import (
    Component, Coverage, Ecosystem, Occurrence, ParsedGraph, Source, Verdict,
)
from sbom_scanner.parsers.npm import MAX_LOCKFILE_BYTES, NpmParseResult, parse_package_lock
from sbom_scanner.parsers.pypi import RequirementsParseResult, parse_requirements
from sbom_scanner.vulndb.osv import FetchResult, OsvClient, decode_result, load_result, save_result
from sbom_scanner.vulndb.snapshot import SnapshotStore

if TYPE_CHECKING:  # baseline imports this module, so the type stays a string
    from sbom_scanner.baseline import BaselineDiff

try:
    TOOL_VERSION = _dist_version('sbom-scanner')
except PackageNotFoundError:  # running from src without an install
    TOOL_VERSION = '0.1.0'
TOOL = f'sbom-scanner/{TOOL_VERSION}'

MANIFEST_SOURCE = 'sbom:scan-manifest/v1'
PACKED_SOURCE = 'sbom:scan-manifest/v2'
BATCH_SOURCE = 'sbom:osv-fetch-batch/v1'
RESULTS_PER_BATCH = 128
SCHEMA = 'sbom.scan/v1'
# Notes are stable codes, like diagnostics; prose belongs to the renderer.
NOTE_UPSTREAM_FILTER = 'upstream_version_filter'
NOTE_PREFILTER_REJECTED = 'version_prefilter_rejected'
NOTE_PREFILTER_UNAVAILABLE = 'version_prefilter_unavailable'


class ScanError(ValueError):
    """Stable code for an input or evidence problem; never echoes file content."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class PublicPolicy:
    """Which package names may be sent to the public API. Default is deny."""

    mode: str = 'none'
    packages: frozenset[tuple[str, str]] = frozenset()

    def __post_init__(self) -> None:
        if self.mode not in ('all', 'none', 'list'):
            raise ScanError('invalid_public_policy')
        if self.mode == 'list' and not self.packages:
            raise ScanError('invalid_public_policy')

    def allows(self, ecosystem: Ecosystem, name: str) -> bool:
        if self.mode == 'all':
            return True
        if self.mode == 'none':
            return False
        return (ecosystem.value, _canonical(ecosystem, name)) in self.packages

    def as_json(self) -> dict:
        return {'mode': self.mode, 'packages': sorted(f'{e}:{n}' for e, n in self.packages)}


@dataclass(frozen=True, slots=True)
class ScanConfig:
    scope: str = 'version'
    workers: int = 8
    batch_size: int = 100
    policy: PublicPolicy = PublicPolicy()

    def as_json(self) -> dict:
        return {'scope': self.scope, 'workers': self.workers,
                'batch_size': self.batch_size, 'public': self.policy.as_json()}

    def semantic(self) -> dict:
        """Only the settings that can change a verdict belong in the fingerprint."""
        return {'scope': self.scope, 'public': self.policy.as_json()}


@dataclass(frozen=True, slots=True)
class OccurrenceRecord:
    id: str
    lockfile: str
    location: str
    depth: int | None
    path: tuple[str, ...]

    def as_json(self) -> dict:
        return {'id': self.id, 'lockfile': self.lockfile, 'location': self.location,
                'depth': self.depth, 'path': list(self.path)}


@dataclass(frozen=True, slots=True)
class AssessmentRecord:
    advisory: str
    verdict: Verdict
    reason: str
    fixed: tuple[str, ...]
    evidence: tuple[str, ...]
    snapshot: str

    def as_json(self) -> dict:
        return {'advisory': self.advisory, 'verdict': self.verdict.value, 'reason': self.reason,
                'fixed': list(self.fixed), 'evidence': list(self.evidence),
                'snapshot': self.snapshot}


@dataclass(frozen=True, slots=True)
class ReuseInfo:
    """Present only when a refresh was skipped; the age is not decoration."""

    age_seconds: int
    window_seconds: int
    source_scan_id: str
    source_generated_at: str

    def as_json(self) -> dict:
        return {'state': 'reused', 'age_seconds': self.age_seconds,
                'window_seconds': self.window_seconds,
                'source_scan_id': self.source_scan_id,
                'source_generated_at': self.source_generated_at}


@dataclass(frozen=True, slots=True)
class ComponentRecord:
    key: str
    ecosystem: str
    name: str
    version: str
    lookup_status: str
    lookup_scope: str
    lookup_notes: tuple[str, ...]
    lookup_diagnostics: tuple[str, ...]
    occurrences: tuple[OccurrenceRecord, ...]
    assessments: tuple[AssessmentRecord, ...]

    @property
    def assessment_map(self) -> dict[str, AssessmentRecord]:
        return {item.advisory: item for item in self.assessments}

    @property
    def affected(self) -> tuple[AssessmentRecord, ...]:
        return tuple(item for item in self.assessments if item.verdict is Verdict.AFFECTED)

    @property
    def unknown(self) -> tuple[AssessmentRecord, ...]:
        return tuple(item for item in self.assessments if item.verdict is Verdict.UNKNOWN)

    def as_json(self) -> dict:
        return {'key': self.key, 'ecosystem': self.ecosystem, 'name': self.name,
                'version': self.version,
                'lookup': {'status': self.lookup_status, 'scope': self.lookup_scope,
                           'notes': list(self.lookup_notes),
                           'diagnostics': list(self.lookup_diagnostics)},
                'occurrences': [item.as_json() for item in self.occurrences],
                'assessments': [item.as_json() for item in self.assessments]}


@dataclass(frozen=True, slots=True)
class ScanReport:
    mode: str
    generated_at: str
    config: ScanConfig
    input_name: str
    input_sha256: str
    input_bytes: int
    parse_coverage: Coverage
    parse_diagnostics: tuple[str, ...]
    components: tuple[ComponentRecord, ...]
    manifest: str
    store_path: str
    notes: tuple[str, ...]
    id: str = ''
    reuse: ReuseInfo | None = None
    baseline: 'BaselineDiff | None' = None

    @property
    def findings(self) -> tuple[tuple[ComponentRecord, AssessmentRecord], ...]:
        collected = []
        for component in self.components:
            for item in component.assessments:
                if item.verdict is not Verdict.NOT_AFFECTED:
                    collected.append((component, item))
        collected.sort(key=lambda pair: (
            pair[1].verdict is not Verdict.AFFECTED, pair[0].key, pair[1].advisory))
        return tuple(collected)

    @property
    def counts(self) -> dict[str, int]:
        assessments = [item for component in self.components for item in component.assessments]
        return {
            'components': len(self.components),
            'occurrences': sum(len(component.occurrences) for component in self.components),
            'advisories': len(assessments),
            'affected': sum(1 for item in assessments if item.verdict is Verdict.AFFECTED),
            'unknown': sum(1 for item in assessments if item.verdict is Verdict.UNKNOWN),
            'not_affected': sum(1 for item in assessments if item.verdict is Verdict.NOT_AFFECTED),
            'unscanned': sum(1 for component in self.components
                             if component.lookup_status == 'blocked'),
            'incomplete_lookups': sum(1 for component in self.components
                                      if component.lookup_status == 'partial'),
        }

    def coverage_reasons(self) -> tuple[str, ...]:
        reasons = []
        if self.parse_coverage is Coverage.PARTIAL:
            reasons.append(f'input_parsed_partially ({len(self.parse_diagnostics)} diagnostic(s))')
        for component in self.components:
            if component.lookup_status == 'blocked':
                reasons.append(f'lookup_blocked: {component.key}')
            elif component.lookup_status == 'partial':
                reasons.append(f'lookup_incomplete: {component.key}')
            for item in component.unknown:
                reasons.append(f'undecidable: {component.key} {item.advisory} ({item.reason})')
        return tuple(reasons)

    @property
    def coverage(self) -> Coverage:
        return Coverage.PARTIAL if self.coverage_reasons() else Coverage.COMPLETE

    def payload(self) -> dict:
        """Everything except the fingerprint; sorted containers only."""
        counts = self.counts
        return {
            'schema': SCHEMA,
            'scan': {'id': self.id, 'verdict_digest': self.verdict_digest(),
                     'generated_at': self.generated_at, 'tool': TOOL,
                     'mode': self.mode, 'config': self.config.as_json(),
                     'reuse': self.reuse.as_json() if self.reuse else None},
            'input': {'name': self.input_name, 'sha256': self.input_sha256,
                      'bytes': self.input_bytes},
            'coverage': {'status': self.coverage.value, 'parse': self.parse_coverage.value,
                         'parse_diagnostics': list(self.parse_diagnostics),
                         'reasons': list(self.coverage_reasons())},
            'summary': counts,
            'findings': [{'component': component.key, 'advisory': item.advisory,
                          'verdict': item.verdict.value, 'reason': item.reason,
                          'fixed': list(item.fixed), 'snapshot': item.snapshot,
                          'locations': [occurrence.location for occurrence in component.occurrences]}
                         for component, item in self.findings],
            'components': [component.as_json() for component in self.components],
            'evidence': {'manifest': self.manifest, 'store': self.store_path},
            'baseline': self.baseline.as_json() if self.baseline else None,
            'notes': list(self.notes),
        }

    def verdict_digest(self) -> str:
        """Conclusions only, so evidence refreshes can be compared without noise."""
        entries = [[component.key, item.advisory, item.verdict.value, list(item.fixed)]
                   for component in self.components for item in component.assessments]
        return _digest({'conclusions': entries})


def _canonical(ecosystem: Ecosystem, name: str) -> str:
    return canonicalize_name(name) if ecosystem is Ecosystem.PYPI else name


def component_key(component: Component) -> str:
    return f'{component.ecosystem.value}:{_canonical(component.ecosystem, component.name)}@{component.version}'


def _digest(payload: object) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    return hashlib.sha256(raw.encode()).hexdigest()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def read_lockfile(path: Path) -> tuple[str, str, str, int]:
    """Return name, decoded text, sha256 and size; size is checked before decoding."""
    path = Path(path)
    try:
        stat = path.stat()
    except OSError:
        raise ScanError('unreadable_input') from None
    if not path.is_file():
        raise ScanError('unreadable_input')
    if stat.st_size > MAX_LOCKFILE_BYTES:
        raise ScanError('input_too_large')
    try:
        raw = path.read_bytes()
    except OSError:
        raise ScanError('unreadable_input') from None
    if len(raw) > MAX_LOCKFILE_BYTES:
        raise ScanError('input_too_large')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise ScanError('input_not_utf8') from None
    return path.name, text, hashlib.sha256(raw).hexdigest(), len(raw)


def parse_lockfile(text: str, name: str) -> NpmParseResult | RequirementsParseResult:
    try:
        if name.lower().endswith('.txt'):
            return parse_requirements(text, lockfile=name)
        return parse_package_lock(text, lockfile=name)
    except ValueError as exc:  # ContractError carries a stable code and field
        code = getattr(exc, 'code', 'invalid_input')
        field = getattr(exc, 'field', 'lockfile')
        raise ScanError(f'{code}: {field}') from None


def _group(graph: ParsedGraph, policy: PublicPolicy) -> dict[str, tuple[Component, list[Occurrence]]]:
    """One lookup per package/version, with every install location kept."""
    grouped: dict[str, tuple[Component, list[Occurrence]]] = {}
    for occurrence in sorted(graph.occurrences, key=lambda item: (item.location or '', item.id)):
        key = component_key(occurrence.component)
        component = occurrence.component
        if key not in grouped:
            source = (Source.PUBLIC if component.source is not Source.PRIVATE
                      and policy.allows(component.ecosystem, component.name) else component.source)
            grouped[key] = (replace(component, source=source), [])
        elif component.source is Source.PRIVATE:
            grouped[key] = (replace(grouped[key][0], source=Source.PRIVATE), grouped[key][1])
        grouped[key][1].append(occurrence)
    return grouped


def _assess(component: Component, result: FetchResult, store: SnapshotStore) -> tuple[AssessmentRecord, ...]:
    records = []
    for key in result.advisory_snapshots:
        snapshot = store.get(key)
        try:
            advisory = json.loads(snapshot.raw)
        except (ValueError, UnicodeError, RecursionError):
            raise ScanError('invalid_evidence') from None
        advisory_id = advisory.get('id') if isinstance(advisory, dict) else None
        if not isinstance(advisory_id, str) or not advisory_id.strip():
            raise ScanError('invalid_evidence')
        judgment = judge(component, advisory)
        records.append(AssessmentRecord(
            advisory_id, judgment.assessment.verdict, judgment.assessment.reason,
            judgment.fixed_candidates, judgment.evidence, key))
    records.sort(key=lambda item: item.advisory)
    return tuple(records)


def _occurrence_records(occurrences: list[Occurrence], paths: dict[str, tuple[str, ...]]) -> tuple[OccurrenceRecord, ...]:
    records = []
    for occurrence in occurrences:
        path = paths.get(occurrence.id)
        records.append(OccurrenceRecord(
            occurrence.id, occurrence.lockfile, occurrence.location or '',
            None if path is None else len(path) - 1,
            tuple(path or ())))
    return tuple(records)


def _assemble(*, parsed: NpmParseResult | RequirementsParseResult, grouped, results: dict[str, FetchResult], config: ScanConfig,
              input_name: str, input_sha: str, input_bytes: int, mode: str,
              store: SnapshotStore, manifest: str, store_path: str, clock,
              reuse: ReuseInfo | None = None) -> ScanReport:
    paths = shortest_paths(parsed.graph, parsed.direct_ids)
    components = []
    notes = set()
    for key in sorted(grouped):
        component, occurrences = grouped[key]
        result = results[key]
        notes.update(result.notes)
        components.append(ComponentRecord(
            key, component.ecosystem.value, component.name, component.version,
            result.status, result.scope, result.notes, result.diagnostics,
            _occurrence_records(occurrences, paths), _assess(component, result, store)))
    report = ScanReport(
        mode, clock(), config, input_name, input_sha, input_bytes,
        parsed.graph.coverage, parsed.graph.diagnostics, tuple(components),
        manifest, store_path, (), '', reuse)
    warnings = []
    if any(component.lookup_scope == 'version' for component in report.components):
        warnings.append(NOTE_UPSTREAM_FILTER)
    if NOTE_PREFILTER_REJECTED in notes:
        warnings.append(NOTE_PREFILTER_REJECTED)
    if NOTE_PREFILTER_UNAVAILABLE in notes:
        warnings.append(NOTE_PREFILTER_UNAVAILABLE)
    report = replace(report, notes=tuple(warnings))
    return replace(report, id=_digest(_fingerprint_payload(report)))


def _fingerprint_payload(report: ScanReport) -> dict:
    payload = report.payload()
    # reuse and baseline explain a scan, they do not constitute its evidence:
    # a cached run must keep the fingerprint of the run it reproduces, and a
    # diff must not fork the identity of the report it describes.
    payload.pop('scan')
    payload.pop('evidence')
    payload.pop('summary')
    payload.pop('baseline')
    payload['identity'] = {'tool': TOOL, 'config': report.config.semantic(), 'manifest': report.manifest}
    return payload


def _result_batches(store: SnapshotStore, results: dict[str, FetchResult]):
    rows = []
    size = 2
    for key, result in sorted(results.items()):
        row = json.dumps({'key': key, 'result': asdict(result)}, sort_keys=True,
                         separators=(',', ':')).encode()
        if len(row) + 2 > 8 * 1024 * 1024:
            raise ScanError('result_too_large')
        if rows and (len(rows) >= RESULTS_PER_BATCH or size + len(row) + 1 > 8 * 1024 * 1024):
            yield store.put(BATCH_SOURCE, b'[' + b','.join(rows) + b']')
            rows, size = [], 2
        rows.append(row)
        size += len(row) + 1
    if rows:
        yield store.put(BATCH_SOURCE, b'[' + b','.join(rows) + b']')


def write_manifest(store: SnapshotStore, *, input_name: str, input_sha: str, input_bytes: int,
                   config: ScanConfig, results: dict[str, FetchResult]) -> str:
    body = {
        'format': 1,
        'tool': TOOL,
        'input': {'name': input_name, 'sha256': input_sha, 'bytes': input_bytes},
        'config': config.semantic(),
    }
    if len(results) > 1:
        body.update(format=2, batches=list(_result_batches(store, results)))
        return store.put(PACKED_SOURCE, json.dumps(body, sort_keys=True).encode())
    body['components'] = [{'key': key, 'result': save_result(store, result)}
                          for key, result in results.items()]
    return store.put(MANIFEST_SOURCE, json.dumps(body, sort_keys=True).encode())


def load_manifest(store: SnapshotStore, key: str) -> dict:
    envelope = store.get(key)
    try:
        body = json.loads(envelope.raw)
        packed = envelope.source == PACKED_SOURCE
        if envelope.source not in (MANIFEST_SOURCE, PACKED_SOURCE) or type(body['format']) is not int \
                or body['format'] != (2 if packed else 1) or not isinstance(body['tool'], str):
            raise ValueError()
        input_info = body['input']
        if not all(isinstance(input_info[field], str) for field in ('name', 'sha256')) \
                or type(input_info['bytes']) is not int:
            raise ValueError()
        policy = body['config']['public']
        if not isinstance(policy['packages'], list):
            raise ValueError()
        pairs = []
        for item in policy['packages']:
            if not isinstance(item, str):
                raise ValueError()
            ecosystem, separator, name = item.partition(':')
            if not separator or ecosystem not in ('npm', 'PyPI') or not name:
                raise ValueError()
            pairs.append((ecosystem, name))
        packages = frozenset(pairs)
        if body['config']['scope'] not in ('version', 'package'):
            raise ValueError()
        if packed:
            batches = body['batches']
            if not isinstance(batches, list) or not batches or len(set(batches)) != len(batches):
                raise ValueError()
            entries = []
            for reference in batches:
                batch = store.get(reference)
                rows = json.loads(batch.raw)
                if (batch.source != BATCH_SOURCE or not isinstance(rows, list)
                        or not 1 <= len(rows) <= RESULTS_PER_BATCH):
                    raise ValueError()
                entries.extend(rows)
        else:
            entries = body['components']
        if not isinstance(entries, list):
            raise ValueError()
        keys = [entry['key'] for entry in entries]
        if len(set(keys)) != len(keys) or not all(isinstance(item, str) and item for item in keys):
            raise ValueError()
        for entry in entries:
            if not isinstance(entry['result'], dict if packed else str):
                raise ValueError()
        return {'input': input_info,
                'config': {'scope': body['config']['scope'],
                           'policy': PublicPolicy(policy['mode'], packages)},
                'components': {entry['key']: entry['result'] for entry in entries}}
    except (ValueError, KeyError, TypeError, RecursionError):
        raise ScanError('invalid_manifest') from None


def _load_results(store: SnapshotStore, keys: dict[str, str | dict]) -> dict[str, FetchResult]:
    results = {}
    verified = set()
    for key, reference in keys.items():
        try:
            results[key] = (decode_result(store, reference, verified) if isinstance(reference, dict)
                            else load_result(store, reference))
        except ValueError:
            raise ScanError(f'broken_evidence: {key}') from None
    return results


def scan_input(text: str, name: str, *, store: SnapshotStore, config: ScanConfig,
               client: OsvClient, input_sha: str | None = None, input_bytes: int | None = None,
               store_path: str = '', clock=_utc_now) -> ScanReport:
    """Fetch, judge and persist the evidence manifest for one lockfile."""
    input_sha = input_sha or hashlib.sha256(text.encode()).hexdigest()
    input_bytes = len(text.encode()) if input_bytes is None else input_bytes
    parsed = parse_lockfile(text, name)
    grouped = _group(parsed.graph, config.policy)
    components = tuple(grouped[key][0] for key in sorted(grouped))
    fetched = client.fetch_many(components)
    if len(fetched) != len(components):
        raise ScanError('lookup_component_mismatch')
    results = {key: result for key, result in zip(sorted(grouped), fetched)}
    _validate_results(grouped, results)
    manifest = write_manifest(store, input_name=name, input_sha=input_sha, input_bytes=input_bytes,
                              config=config, results=results)
    return _assemble(parsed=parsed, grouped=grouped, results=results, config=config,
                     input_name=name, input_sha=input_sha, input_bytes=input_bytes,
                     mode='online', store=store, manifest=manifest, store_path=store_path,
                     clock=clock)


def replay_input(manifest: str, text: str, name: str, *, store: SnapshotStore,
                 input_sha: str | None = None, input_bytes: int | None = None,
                 store_path: str = '', clock=_utc_now, mode: str = 'offline',
                 reuse: ReuseInfo | None = None) -> ScanReport:
    """Rebuild a report from stored evidence; the lockfile must be byte-identical.

    ``mode='cached'`` is still a replay: it reads the same manifest and never
    queries, it just records that the caller chose to reuse fresh-enough
    evidence instead of refreshing candidates.
    """
    if mode not in ('offline', 'cached') or (mode == 'cached') != (reuse is not None):
        raise ScanError('invalid_replay_mode')
    input_sha = input_sha or hashlib.sha256(text.encode()).hexdigest()
    input_bytes = len(text.encode()) if input_bytes is None else input_bytes
    evidence = load_manifest(store, manifest)
    if evidence['input']['sha256'] != input_sha:
        raise ScanError('input_changed')
    parsed = parse_lockfile(text, name)
    config = ScanConfig(scope=evidence['config']['scope'], policy=evidence['config']['policy'])
    grouped = _group(parsed.graph, config.policy)
    if set(grouped) != set(evidence['components']):
        raise ScanError('manifest_component_mismatch')
    results = _load_results(store, evidence['components'])
    _validate_results(grouped, results)
    return _assemble(parsed=parsed, grouped=grouped, results=results, config=config,
                     input_name=name, input_sha=input_sha, input_bytes=input_bytes,
                     mode=mode, store=store, manifest=manifest, store_path=store_path,
                     clock=clock, reuse=reuse)


def _validate_results(grouped, results: dict[str, FetchResult]) -> None:
    for key, (component, _) in grouped.items():
        result = results[key]
        expected = (component.ecosystem.value, _canonical(component.ecosystem, component.name))
        if result.package != expected or (result.scope == 'version' and result.query_version != component.version):
            raise ScanError('evidence_component_mismatch')
