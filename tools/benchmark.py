"""E1: fixed samples, frozen evidence, numbers someone else can recompute.

Four things this script refuses to do, because each would make a number mean
less than it looks:

  * measure a sample it cannot hash back to the manifest
  * fall back to the network when a frozen response is missing -- offline means
    offline, and a miss is an error that names the request
  * print a table without the raw per-run records behind it
  * qualify a run outside its host limits or one with an explicit override

Subcommands::

    fetch    download the real lockfiles named in benchmarks/manifest.json
    record   scan each sample once with a recording transport; freeze every response
    run      replay the frozen responses, measure, write the raw records
    report   summarise the raw records as P50/P95 (stdout, or --out a file)

What a number means here: ``seconds`` is ``scan_input`` -- parse, candidate
sweeps, advisory details, judging, and the evidence manifest written to disk.
Rendering HTML and writing reports are *not* included: they are output, this is
scanning. ``requests`` counts transport calls during replay, so it is exactly the
number of HTTP requests the scan would have made; a warm run must show zero
detail requests or the cache is not doing what the benchmark claims.

Nothing here talks to PostgreSQL or the queue. E1 measures one scan in one
process, which is the unit D4's pool multiplies. A repeat *is* that process:
`run` starts one child per repeat, so thirty repeats are thirty independent
samples rather than thirty iterations into a heap that keeps growing. Each run
also records `cpu_seconds` beside `seconds`, because the two tell different
stories when the host is waiting instead of computing.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
from email.message import Message
import fnmatch
import gzip
import hashlib
import io
import json
import os
import math
import re
import zlib
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / 'benchmarks' / 'manifest.json'
SAMPLES = ROOT / 'benchmarks' / 'samples' / 'real'
FIXTURES = ROOT / 'benchmarks' / 'fixtures'
RUNS = ROOT / 'docs' / 'validation' / 'e1-runs.json'

RAW_URL = 'https://raw.githubusercontent.com/{repo}/{ref}/{path}'
LOCKFILE = 'package-lock.json'
STATES = ('cold', 'warm')
# Constant for this interpreter's lifetime. Windows can recycle a terminated PID.
PROCESS_ID = uuid.uuid4().hex

# Empirical exclusion criteria. Neither measures CPU frequency or a fixed I/O tax.
PROBE_FILES = 60
PROBE_ITERATIONS = 1_000_000
PROBE_PAYLOAD = b'{"a": 1}' * 60  # 480 bytes, the size of a small evidence object
HOST_CREATE_LIMIT_US = 1000.0
HOST_LOOP_MIN_PER_SECOND = 5_000_000
# One probe can land in a lull: at 00:16 on 2026-12-14 a single sample read 920 us
# and let a run start, and twelve minutes later the same host read 1306-2081 us.
# The gate therefore takes three samples two seconds apart and judges the worst.
PROBE_SAMPLES = 3
PROBE_SPACING_SECONDS = 2.0


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def _say(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def _relative(path: Path) -> str:
    """Shorten a path for a log line, but still print it when it lives elsewhere.

    POSIX separators even on Windows: these lines get quoted into Markdown, and a
    path someone can paste should be the one they can paste anywhere.
    """
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


# --------------------------------------------------------------------------
# the manifest is the contract; everything below trusts it and nothing else
# --------------------------------------------------------------------------

def load_manifest(path: Path = MANIFEST) -> dict:
    try:
        manifest = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise SystemExit(f'cannot read {path}: {exc}') from None
    if manifest.get('format') != 1:
        raise SystemExit(f'{path}: unsupported format {manifest.get("format")!r}')
    samples = manifest.get('samples')
    if not isinstance(samples, list) or not samples:
        raise SystemExit(f'{path}: samples must be a non-empty list')
    seen = set()
    for sample in samples:
        identifier = sample.get('id')
        if not isinstance(identifier, str) or not identifier:
            raise SystemExit(f'{path}: every sample needs an id')
        if identifier in seen:
            raise SystemExit(f'{path}: duplicate sample id {identifier}')
        seen.add(identifier)
        kind = sample.get('kind')
        if kind == 'real':
            source = sample.get('source') or {}
            for field in ('repo', 'ref', 'path'):
                if not isinstance(source.get(field), str) or not source[field]:
                    raise SystemExit(f'{path}: {identifier} needs source.{field}')
            if source.get('ref_kind') not in ('tag', 'commit'):
                raise SystemExit(f'{path}: {identifier} needs source.ref_kind tag|commit')
        elif kind == 'synthetic':
            generator = sample.get('generator') or {}
            if generator.get('pool') != 'real':
                raise SystemExit(f'{path}: {identifier} needs generator.pool "real"')
            for field in ('target_components', 'seed'):
                if not isinstance(generator.get(field), int):
                    raise SystemExit(f'{path}: {identifier} needs generator.{field} as int')
        else:
            raise SystemExit(f'{path}: {identifier} has unknown kind {kind!r}')
    config = manifest.get('scan_config') or {}
    for field in ('scope', 'batch_size', 'workers', 'public'):
        if field not in config:
            raise SystemExit(f'{path}: scan_config.{field} is required')
    return manifest


def select(manifest: dict, only: str | None) -> list[dict]:
    samples = manifest['samples']
    if not only:
        return list(samples)
    patterns = [part.strip() for part in only.split(',') if part.strip()]
    chosen = [sample for sample in samples
              if any(fnmatch.fnmatchcase(sample['id'], pattern) for pattern in patterns)]
    if not chosen:
        raise SystemExit(f'no sample matches {only!r}')
    return chosen


# --------------------------------------------------------------------------
# samples: a real lockfile that hashes to its provenance, or a synthetic one
# built from the real ones so every package name came from a real manifest
# --------------------------------------------------------------------------

def sample_dir(sample: dict) -> Path:
    return SAMPLES / sample['id']


def provenance_path(sample: dict) -> Path:
    return sample_dir(sample) / 'provenance.json'


def lockfile_path(sample: dict) -> Path:
    return sample_dir(sample) / LOCKFILE


def read_provenance(sample: dict) -> dict:
    try:
        return json.loads(provenance_path(sample).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        raise SystemExit(f'{sample["id"]}: no provenance; run `benchmark.py fetch` first') from None


def real_text(sample: dict) -> str:
    """The lockfile, but only if its bytes still match what fetch recorded."""
    provenance = read_provenance(sample)
    try:
        raw = lockfile_path(sample).read_bytes()
    except OSError as exc:
        raise SystemExit(f'{sample["id"]}: cannot read {lockfile_path(sample)}: {exc}') from None
    if _digest(raw) != provenance.get('sha256'):
        raise SystemExit(f'{sample["id"]}: lockfile no longer matches provenance '
                         f'({_digest(raw)[:12]} != {str(provenance.get("sha256"))[:12]})')
    return raw.decode('utf-8')


def _real_pool(manifest: dict) -> list[tuple[str, str]]:
    """Every package/version pair the real lockfiles actually contain.

    The synthetic samples draw from this instead of inventing names: a made-up
    package would make OSV return an empty candidate list, which is a legitimate
    response and a useless measurement.
    """
    from sbom_scanner.parsers.npm import parse_package_lock

    pairs: set[tuple[str, str]] = set()
    for sample in manifest['samples']:
        if sample['kind'] != 'real':
            continue
        graph = parse_package_lock(real_text(sample)).graph
        pairs.update((item.component.name, item.component.version)
                     for item in graph.occurrences)
    if not pairs:
        raise SystemExit('the real samples contain no packages; cannot build a pool')
    return sorted(pairs)


def synthetic_text(sample: dict, pool: list[tuple[str, str]]) -> tuple[str, dict]:
    """A flat lockfile of N distinct (name, version) pairs, chosen by seed.

    Flat on purpose: no `dependencies` maps, so the scan measures inventory size
    and OSV cost rather than graph traversal. The same package at two versions
    appears twice, which a real lockfile does too; the second copy sits under a
    nested install location so both survive parsing.
    """
    generator = sample['generator']
    target, seed = generator['target_components'], generator['seed']
    ranked = sorted(pool, key=lambda pair: hashlib.sha256(
        f'{seed}:{pair[0]}@{pair[1]}'.encode()).hexdigest())
    picks = ranked[:min(target, len(ranked))]
    chosen: dict[str, list[str]] = {}
    for name, version in picks:
        chosen.setdefault(name, []).append(version)
    names = sorted(chosen)
    packages: dict[str, dict] = {'': {'name': f"bench-{sample['id']}", 'version': '1.0.0'}}
    for offset, name in enumerate(names):
        versions = sorted(set(chosen[name]))
        packages[f'node_modules/{name}'] = {'version': versions[0]}
        # A second install of the same package needs its own location, or the
        # later version would overwrite the earlier one and the inventory would
        # quietly shrink. The parent is another real package name from the pool,
        # so every location stays a shape npm itself produces.
        for index, version in enumerate(versions[1:]):
            depth, pos = divmod(index, max(1, len(names) - 1))
            parent = names[pos + (pos >= offset)] if len(names) > 1 else name
            prefix = f'node_modules/{parent}/' + f'node_modules/{name}/' * depth
            packages[f'{prefix}node_modules/{name}'] = {'version': version}
    document = {'name': f"bench-{sample['id']}", 'version': '1.0.0', 'lockfileVersion': 3,
                'requires': True, 'packages': packages}
    detail = {'target_components': target, 'picked': len(picks), 'pool_available': len(pool),
              'shortfall': max(0, target - len(picks))}
    return json.dumps(document, indent=2) + '\n', detail


def sample_text(manifest: dict, sample: dict, pool: list[tuple[str, str]] | None = None) -> tuple[str, dict]:
    if sample['kind'] == 'real':
        text = real_text(sample)
        return text, {'kind': 'real', 'bytes': len(text.encode())}
    text, detail = synthetic_text(sample, pool if pool is not None else _real_pool(manifest))
    return text, dict(detail, kind='synthetic', bytes=len(text.encode()))


# --------------------------------------------------------------------------
# fetch
# --------------------------------------------------------------------------

def _http_get(url: str, timeout: float = 60.0) -> tuple[int, bytes]:
    request = Request(url, headers={'User-Agent': 'sbom-scanner-benchmark/0.1'})
    with urlopen(request, timeout=timeout) as response:
        return response.status, response.read()


def fetch(manifest: dict, only: str | None) -> int:
    failures = 0
    for sample in select(manifest, only):
        if sample['kind'] != 'real':
            continue
        source = sample['source']
        url = RAW_URL.format(repo=source['repo'], ref=source['ref'], path=source['path'])
        if lockfile_path(sample).exists():
            provenance = read_provenance(sample)
            if _digest(lockfile_path(sample).read_bytes()) == provenance.get('sha256'):
                _say(f'{sample["id"]}: already fetched ({provenance["bytes"]} bytes)')
                continue
            _say(f'{sample["id"]}: local copy does not match provenance, refetching')
        try:
            status, raw = _http_get(url)
        except (HTTPError, URLError, OSError, TimeoutError) as exc:
            _say(f'{sample["id"]}: FAILED {url}: {exc}')
            failures += 1
            continue
        sample_dir(sample).mkdir(parents=True, exist_ok=True)
        lockfile_path(sample).write_bytes(raw)
        record = {'id': sample['id'], 'url': url, 'ref': source['ref'],
                  'ref_kind': source['ref_kind'], 'http_status': status,
                  'fetched_at': _now(), 'sha256': _digest(raw), 'bytes': len(raw),
                  'license': source.get('license'), 'license_status': source.get('license_status')}
        provenance_path(sample).write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
        _say(f'{sample["id"]}: {len(raw)} bytes, sha256 {_digest(raw)[:12]}')
    return 1 if failures else 0


# --------------------------------------------------------------------------
# the frozen wire: one JSON file per distinct request, keyed by its contents
# --------------------------------------------------------------------------

def request_key(method: str, path: str, payload: dict | None) -> str:
    body = '' if payload is None else json.dumps(payload, sort_keys=True, separators=(',', ':'))
    return _digest(f'{method}\n{path}\n{body}'.encode('utf-8'))


def request_kind(path: str) -> str:
    return 'detail' if path.startswith('/v1/vulns/') else 'querybatch'


class FixtureMiss(RuntimeError):
    """A replay asked for a response the recording does not have."""

    def __init__(self, key: str, method: str, path: str) -> None:
        super().__init__(f'no frozen response for {method} {path} (key {key[:12]})')
        self.key, self.method, self.path = key, method, path


class Fixture:
    """Response bodies under ``bodies/`` and an index under ``requests.json``."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.entries: dict[str, dict] = {}
        self.sources: dict[str, bytes] = {}

    @property
    def index_path(self) -> Path:
        return self.directory / 'requests.json'

    @property
    def meta_path(self) -> Path:
        return self.directory / 'meta.json'

    def body_path(self, digest: str) -> Path:
        return self.directory / 'bodies' / f'{digest}.gz'

    def body(self, digest: str, encoding: str | None = 'gzip') -> bytes:
        if not isinstance(digest, str) or not re.fullmatch('[a-f0-9]{64}', digest):
            raise SystemExit('invalid fixture digest')
        limit = 8 * 1024 * 1024
        try:
            with self.body_path(digest).open('rb') as source:
                raw = source.read(min(os.fstat(source.fileno()).st_size, limit + 65536) + 1)
            if len(raw) > limit + 65536:
                raise SystemExit('fixture body too large')
        except OSError:
            raise SystemExit(f'{self.directory}: body {digest[:12]} is missing; '
                             f'the fixture is incomplete') from None
        # Entries that share a body digest can lose their `encoding` field when
        # an older fixture is compacted (the first entry deletes the plain file,
        # the rest never see it). The magic number is the fact; the field is
        # only a hint, so a missing hint must not turn gzip bytes into JSON.
        gzipped = encoding == 'gzip' or (encoding is None and raw[:2] == b'\x1f\x8b')
        if gzipped:
            try:
                with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
                    raw = stream.read(limit + 1)
            except (OSError, EOFError, zlib.error):
                raise SystemExit(f'{self.directory}: body {digest[:12]} is not gzip; '
                                 f'the fixture is corrupt') from None
        if len(raw) > limit or _digest(raw) != digest:
            raise SystemExit(f'{self.directory}: body size or digest mismatch')
        return raw

    def add(self, key: str, method: str, path: str, payload: dict | None,
            raw: bytes, status: int = 200, headers: dict | None = None) -> None:
        digest = _digest(raw)
        if not self.body_path(digest).exists():
            # Responses are JSON and compress by an order of magnitude; a
            # fixture that does not fit in a repository is not a fixture.
            self.body_path(digest).parent.mkdir(parents=True, exist_ok=True)
            self.body_path(digest).write_bytes(gzip.compress(raw, 6))
        self.entries[key] = {
            'key': key, 'method': method, 'path': path, 'status': status,
            'payload_sha256': _digest(json.dumps(payload, sort_keys=True,
                                                  separators=(',', ':')).encode()) if payload else None,
            'body': digest, 'bytes': len(raw), 'encoding': 'gzip', 'headers': headers or {},
        }

    def save(self, meta: dict) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        ordered = [self.entries[key] for key in sorted(self.entries)]
        document = {'format': 1, 'meta': meta, 'entries': ordered}
        temporary = self.index_path.with_suffix('.writing')
        temporary.write_text(json.dumps(document, indent=2) + '\n', encoding='utf-8')
        temporary.replace(self.index_path)

    @classmethod
    def load(cls, directory: Path) -> 'Fixture':
        fixture = cls(directory)
        try:
            document = json.loads(fixture.index_path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            raise SystemExit(f'{directory}: no fixture; run `benchmark.py record` first') from None
        if document.get('format') != 1:
            raise SystemExit(f'{directory}: unsupported fixture format')
        for entry in document.get('entries', []):
            if entry['key'] in fixture.entries:
                raise SystemExit(f'{directory}: duplicate request key')
            fixture.entries[entry['key']] = entry
        fixture.meta = document.get('meta') or {}
        return fixture


class Recorder:
    """Pass calls through to the network and freeze what came back.

    Errors are frozen too. A 404 detail is a legitimate scan outcome (partial
    coverage, one diagnostic), so a replay that could not reproduce it would
    silently measure a different scan.
    """

    def __init__(self, fixture: Fixture, inner) -> None:
        self.fixture, self.inner = fixture, inner
        self.counts = Counter()
        self.failures: list[dict] = []

    def __call__(self, method: str, path: str, payload: dict | None, timeout: float) -> bytes:
        key = request_key(method, path, payload)
        self.counts[request_kind(path)] += 1
        try:
            raw = self.inner(method, path, payload, timeout)
        except HTTPError as exc:
            body = exc.read() or b''
            headers = {str(name): str(value) for name, value in (exc.headers or {}).items()}
            self.fixture.add(key, method, path, payload, body, exc.code, headers)
            self.failures.append({'method': method, 'path': path, 'status': exc.code})
            raise
        self.fixture.add(key, method, path, payload, raw, 200,
                         {'content-type': 'application/json'})
        return raw


class Tally:
    """Count requests without freezing anything: the live half of the same measurement."""

    def __init__(self, inner) -> None:
        self.inner = inner
        self.counts = Counter()

    def __call__(self, method: str, path: str, payload: dict | None, timeout: float) -> bytes:
        self.counts[request_kind(path)] += 1
        return self.inner(method, path, payload, timeout)


class Replayer:
    """Answer from the fixture; a miss is an error, never a network call."""

    def __init__(self, fixture: Fixture, base_url: str) -> None:
        self.fixture = fixture
        self.base_url = base_url
        self.counts = Counter()
        self.misses: list[str] = []

    def __call__(self, method: str, path: str, payload: dict | None, timeout: float) -> bytes:
        key = request_key(method, path, payload)
        entry = self.fixture.entries.get(key)
        self.counts[request_kind(path)] += 1
        if entry is None:
            self.misses.append(f'{method} {path}')
            raise FixtureMiss(key, method, path)
        raw = self.fixture.body(entry['body'], entry.get('encoding'))
        if entry['status'] >= 400:
            headers = Message()
            for name, value in (entry.get('headers') or {}).items():
                headers[name] = value
            raise HTTPError(self.base_url + path, entry['status'], 'frozen response',
                            headers, io.BytesIO(raw))
        return raw


# --------------------------------------------------------------------------
# record: one real scan per sample, every request frozen as it arrives
# --------------------------------------------------------------------------

def _scan_config(manifest: dict):
    from sbom_scanner.scanner import PublicPolicy, ScanConfig

    config = manifest['scan_config']
    return ScanConfig(scope=config['scope'], workers=int(config['workers']),
                      batch_size=int(config['batch_size']),
                      policy=PublicPolicy('all' if config['public'] else 'none'))


def _client(store, config, transport):
    from sbom_scanner.vulndb.osv import OsvClient

    return OsvClient(store, transport=transport, scope=config.scope,
                     workers=config.workers, batch_size=config.batch_size)


def record(manifest: dict, only: str | None, force: bool) -> int:
    from sbom_scanner.scanner import scan_input
    from sbom_scanner.vulndb.osv import http_transport
    from sbom_scanner.vulndb.snapshot import SnapshotStore

    config = _scan_config(manifest)
    base_url = manifest['osv']['base_url']
    pool = None
    failures = 0
    for sample in select(manifest, only):
        if sample['kind'] == 'synthetic' and pool is None:
            pool = _real_pool(manifest)
        text, detail = sample_text(manifest, sample, pool)
        directory = FIXTURES / sample['id']
        if not force and (directory / 'requests.json').exists():
            _say(f'{sample["id"]}: already recorded (use --force to replace)')
            continue
        # Never remove the directory: bodies are content-addressed, so a
        # re-record reuses the ones whose bytes are identical and only the
        # index is rewritten. Deleting a fixture tree also looks exactly like
        # deleting user data to a safety filter, and it is not needed.
        directory.mkdir(parents=True, exist_ok=True)
        # The store is scratch: its objects are the same bytes the fixture keeps
        # in `bodies/`, so leaving it here would double the repository for no
        # new information.
        store_dir = Path(tempfile.mkdtemp(prefix=f'e1-record-{sample["id"]}-'))
        fixture = Fixture(directory)
        recorder = Recorder(fixture, http_transport)
        store = SnapshotStore(store_dir)
        started = time.perf_counter()
        try:
            report = scan_input(text, LOCKFILE, store=store, config=config,
                                client=_client(store, config, recorder))
        except Exception as exc:  # noqa: BLE001 - a failed sample must not sink the rest
            _say(f'{sample["id"]}: FAILED {type(exc).__name__}: {exc}')
            failures += 1
            shutil.rmtree(store_dir, ignore_errors=True)
            continue
        seconds = time.perf_counter() - started
        meta = {
            'sample': sample['id'], 'kind': sample['kind'], 'recorded_at': _now(),
            'osv_base_url': base_url, 'scan_config': config.as_json(),
            'input': detail, 'components': report.counts['components'],
            'advisories': report.counts['advisories'], 'affected': report.counts['affected'],
            'coverage': report.coverage.value,
            'verdict_digest': report.verdict_digest(), 'counts': report.counts,
            'requests': dict(recorder.counts), 'live_requests': sum(recorder.counts.values()),
            'frozen_requests': len(fixture.entries), 'failures': recorder.failures,
            'record_seconds': round(seconds, 3),
        }
        fixture.save(meta)
        shutil.rmtree(store_dir, ignore_errors=True)
        _say(f'{sample["id"]}: {report.counts["components"]} components, '
             f'{report.counts["affected"]} affected, {sum(recorder.counts.values())} requests, '
             f'{len(fixture.entries)} frozen, {seconds:.1f}s')
    return 1 if failures else 0


def compact() -> int:
    """Rewrite plain bodies as gzip, so a fixture recorded by an older build shrinks too."""
    total_before = total_after = 0
    for directory in sorted(path for path in FIXTURES.iterdir() if path.is_dir()):
        if not (directory / 'requests.json').exists():
            continue
        fixture = Fixture.load(directory)
        changed = 0
        converted = set()
        for entry in fixture.entries.values():
            plain = directory / 'bodies' / f'{entry["body"]}.json'
            if entry['body'] not in converted and plain.exists():
                raw = plain.read_bytes()
                total_before += len(raw)
                fixture.body_path(entry['body']).write_bytes(gzip.compress(raw, 6))
                total_after += fixture.body_path(entry['body']).stat().st_size
                plain.unlink()
                converted.add(entry['body'])
                changed += 1
            # Every entry that points at a compressed body says so, including
            # the ones whose plain file was already removed by an earlier
            # entry with the same digest.
            if fixture.body_path(entry['body']).exists():
                entry['encoding'] = 'gzip'
        fixture.save(fixture.meta)
        store = directory / 'store'
        if store.exists():
            import shutil
            shutil.rmtree(store)
        _say(f'{directory.name}: {changed} body/bodies compressed')
    _say(f'{total_before} -> {total_after} bytes')
    return 0


# --------------------------------------------------------------------------
# one scan, measured; the child exists so a peak belongs to one sample only
# --------------------------------------------------------------------------

def _process_memory() -> tuple[int | None, int | None]:
    """(working set, peak working set) in bytes, where the OS reports them."""
    if os.name == 'nt':
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [('cb', wintypes.DWORD), ('PageFaultCount', wintypes.DWORD),
                        ('PeakWorkingSetSize', ctypes.c_size_t),
                        ('WorkingSetSize', ctypes.c_size_t),
                        ('QuotaPeakPagedPoolUsage', ctypes.c_size_t),
                        ('QuotaPagedPoolUsage', ctypes.c_size_t),
                        ('QuotaPeakNonPagedPoolUsage', ctypes.c_size_t),
                        ('QuotaNonPagedPoolUsage', ctypes.c_size_t),
                        ('PagefileUsage', ctypes.c_size_t),
                        ('PeakPagefileUsage', ctypes.c_size_t)]

        counters = Counters()
        counters.cb = ctypes.sizeof(Counters)
        # Without argtypes ctypes passes the pointer as a 32-bit int and the
        # call fails on 64-bit Windows, which is how the first run reported
        # every peak as "unavailable".
        psapi = ctypes.WinDLL('psapi', use_last_error=True)
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters),
                                               wintypes.DWORD]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        handle = kernel32.GetCurrentProcess()
        if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
            return None, None
        return int(counters.WorkingSetSize), int(counters.PeakWorkingSetSize)
    try:
        status = Path('/proc/self/status').read_text(encoding='utf-8')
    except OSError:
        return None, None
    values = {}
    for line in status.splitlines():
        if line.startswith(('VmRSS:', 'VmHWM:')):
            name, _, rest = line.partition(':')
            values[name] = int(rest.split()[0]) * 1024
    return values.get('VmRSS'), values.get('VmHWM')


def _scan_once(text: str, store_dir: Path, config, fixture: Fixture, base_url: str,
               live: bool = False) -> dict:
    from sbom_scanner.scanner import scan_input
    from sbom_scanner.vulndb.osv import http_transport
    from sbom_scanner.vulndb.snapshot import SnapshotStore

    store = SnapshotStore(store_dir)
    if live:
        transport, replayer = Tally(http_transport), None
    else:
        replayer = Replayer(fixture, base_url)
        transport = replayer
    client = _client(store, config, transport)
    rss_before, _ = _process_memory()
    started, cpu_started = time.perf_counter(), time.process_time()
    report = scan_input(text, LOCKFILE, store=store, config=config, client=client)
    seconds = time.perf_counter() - started
    cpu_seconds = time.process_time() - cpu_started
    _, peak = _process_memory()
    return {
        'seconds': round(seconds, 4),
        'cpu_seconds': round(cpu_seconds, 4),
        'pid': os.getpid(), 'process_id': PROCESS_ID,
        'requests': dict(transport.counts),
        'misses': list(replayer.misses) if replayer else [],
        'components': report.counts['components'],
        'affected': report.counts['affected'],
        'coverage': report.coverage.value,
        'verdict_digest': report.verdict_digest(),
        'counts': report.counts,
        'rss_before': rss_before, 'peak_rss': peak,
    }


def _worker(spec_path: Path) -> int:
    """Scan one sample, once, in this process -- and then leave.

    One scan per process is the whole point. When thirty repeats shared a
    process, the later ones inherited whatever the earlier ones left behind,
    and "repeat" quietly stopped meaning "independent sample". The startup cost
    of this process is outside `seconds`: timing starts inside `scan_input`.
    """

    spec = json.loads(spec_path.read_text(encoding='utf-8'))
    manifest = load_manifest()
    config = _scan_config(manifest)
    base_url = manifest['osv']['base_url']
    fixture = Fixture.load(Path(spec['fixture']))
    raw = Path(spec['input']).read_bytes()
    if _digest(raw) != spec['sha256'] or _digest(fixture.index_path.read_bytes()) != spec['fixture_sha256']:
        raise SystemExit('input or fixture changed during measurement')
    text = raw.decode('utf-8')
    store_dir = Path(spec['store'])
    state, live = spec['state'], bool(spec.get('live'))
    if state == 'cold' and store_dir.exists():
        raise SystemExit('cold store already exists')
    outcome = _scan_once(text, store_dir, config, fixture, base_url, live)
    document = {'sample': spec['sample'], 'state': state, 'repeats': 1, 'live': live,
                'warmup': spec.get('warmup'), 'runs': [outcome],
                'fixture_meta': fixture.meta}
    Path(spec['out']).write_text(json.dumps(document, indent=2) + '\n', encoding='utf-8')
    return 0


def _cpu_probe(iterations: int = PROBE_ITERATIONS) -> float:
    """Simple iterations per second, the cheapest way to ask "is the core awake?"."""
    total = 0
    started = time.perf_counter()
    for value in range(iterations):
        total += value * value % 7
    elapsed = time.perf_counter() - started
    return iterations / elapsed if elapsed else 0.0


def host_probe(samples: int = 1, spacing: float = 2.0) -> dict:
    """Measure the machine the way the scan will feel it: per-file, and per-core.

    With `samples > 1` this takes several measurements and keeps the **worst**:
    measured 2026-12-14, one probe read 920 us and opened the gate, and twelve
    minutes later the same host read 1306-2081 us. A single sample can land in a
    lull, and a run that starts in a lull finishes in the noise. Every sample is
    kept under `samples` so the spread is part of the record, not a memory.
    """

    measured = []
    for index in range(max(1, samples)):
        if index:
            time.sleep(spacing)
        measured.append(_one_probe())
    worst = dict(measured[0])
    for probe in measured[1:]:
        worst['cpu_iterations_per_second'] = min(worst['cpu_iterations_per_second'],
                                                 probe['cpu_iterations_per_second'])
        for key in ('create_median_us', 'create_p95_us', 'read_median_us'):
            worst[key] = max(worst[key], probe[key])
    worst['samples'] = measured
    worst['create_min_us'] = min(probe['create_median_us'] for probe in measured)
    worst['create_max_us'] = max(probe['create_median_us'] for probe in measured)
    return worst


def _one_probe() -> dict:
    """One pass: create and read sixty small files, then time a tight loop."""

    rate = max(_cpu_probe() for _ in range(2))
    work = Path(tempfile.mkdtemp(prefix='e1-host-probe-'))
    try:
        creates = []
        for index in range(PROBE_FILES):
            path = work / f'{index}.json'
            started = time.perf_counter()
            path.write_bytes(PROBE_PAYLOAD)
            creates.append((time.perf_counter() - started) * 1e6)
        reads = []
        for index in range(PROBE_FILES):
            path = work / f'{index}.json'
            started = time.perf_counter()
            path.read_bytes()
            reads.append((time.perf_counter() - started) * 1e6)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return {
        'cpu_iterations_per_second': round(rate),
        'create_median_us': round(statistics.median(creates), 1),
        'create_p95_us': round(_percentile(creates, 0.95), 1),
        'read_median_us': round(statistics.median(reads), 1),
        'files': PROBE_FILES, 'payload_bytes': len(PROBE_PAYLOAD),
        'iterations': PROBE_ITERATIONS,
    }


def host_complaints(probe: dict) -> list[str]:
    """What is wrong with this host, in the terms the scanner pays in."""
    complaints = []
    create = probe.get('create_median_us') or 0
    if not 0 < create <= HOST_CREATE_LIMIT_US:
        complaints.append(f'scanner I/O probe {create:.0f} us outside 0..{HOST_CREATE_LIMIT_US:.0f} us')
    rate = probe.get('cpu_iterations_per_second') or 0
    if not HOST_LOOP_MIN_PER_SECOND <= rate < math.inf:
        complaints.append(
            f'the CPU loop runs at {rate / 1e6:.1f}M simple iterations/s (floor '
            f'{HOST_LOOP_MIN_PER_SECOND / 1e6:.0f}M): cannot tell whether the core clocked down')
    return complaints


def _probe_text(probe: dict | None) -> str:
    if not probe:
        return 'not recorded'
    samples = probe.get('samples') or []
    spread = ''
    if len(samples) > 1:
        spread = (f", range {probe.get('create_min_us')}-{probe.get('create_max_us')} "
                  f'over {len(samples)} samples')
    return (f'create {probe.get("create_median_us")} us median '
            f'(p95 {probe.get("create_p95_us")}{spread}), '
            f'read {probe.get("read_median_us")} us, '
            f'{(probe.get("cpu_iterations_per_second") or 0) / 1e6:.1f}M simple iterations/s')


def _stable(before: dict, probe: dict) -> bool:
    return (not host_complaints(before) and not host_complaints(probe)
            and probe['create_median_us'] <= max(before['create_median_us'] * 1.5,
                                                before['create_median_us'] + 200)
            and probe['cpu_iterations_per_second'] >= before['cpu_iterations_per_second'] * 0.7)


def _source_digest() -> str:
    digest = hashlib.sha256()
    for path in [Path(__file__).resolve(), *sorted((ROOT / 'src/sbom_scanner').rglob('*.py'))]:
        digest.update(path.relative_to(ROOT).as_posix().encode())
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def _measure_pair(work, sample, detail, states, repeat, live, entries):
    order = states if repeat % 2 == 0 else states[::-1]
    for state in order:
        store = work / ('store-warm' if state == 'warm' else f'cold-{repeat}')
        spec = {'sample': sample, 'state': state, 'live': live,
                'fixture': str(FIXTURES / sample), 'input': str(work / LOCKFILE),
                'sha256': detail['sha256'], 'fixture_sha256': detail['fixture_sha256'],
                'store': str(store), 'out': str(work / f'{state}-{repeat}.json')}
        spec_path = work / 'worker.spec.json'
        spec_path.write_text(json.dumps(spec), encoding='utf-8')
        outcome = subprocess.run([sys.executable, str(Path(__file__).resolve()),
                                  '_worker', str(spec_path)],
                                 capture_output=True, text=True, encoding='utf-8')
        if outcome.returncode:
            _say(f'{sample} [{state}] repeat {repeat+1}: worker failed: {outcome.stderr[-400:]}')
            return False
        result = json.loads(Path(spec['out']).read_bytes())['runs'][0]
        result.update(repeat=repeat + 1, order=order.index(state))
        entries[state]['runs'].append(result)
        entries[state]['repeats'] += 1
        if result['misses']:
            _say(f'{sample} [{state}]: missing replay response')
            return False
    return True


def run(manifest: dict, only: str | None, repeats: int, states: tuple[str, ...],
        live: bool = False, accept_host: bool = False, out: Path | None = None) -> int:
    """Alternate state order and checkpoint every pair outside the timed span."""
    target = out or ROOT / '.build-tmp' / f'e1-{time.time_ns()}.json'
    if target.resolve() == RUNS.resolve() or (target.exists() and target.stat().st_size):
        raise SystemExit('choose a new output path to preserve existing records')
    before = host_probe(samples=PROBE_SAMPLES, spacing=PROBE_SPACING_SECONDS)
    _say(f'host before: {_probe_text(before)}')
    complaints = host_complaints(before)
    for complaint in complaints:
        _say(f'host: {complaint}')
    if complaints and not accept_host:
        return 2
    samples = select(manifest, only)
    probes = {'before': before, 'after': None, 'accepted': accept_host, 'during': [],
              'expected': [s['id'] for s in samples], 'source_sha256': _source_digest(),
              'manifest_sha256': _digest(MANIFEST.read_bytes()), 'protocol': 'paired-v3'}
    pool, records, stop = None, [], False
    for sample in samples:
        name = sample['id']
        if sample['kind'] == 'synthetic' and pool is None:
            pool = _real_pool(manifest)
        text, detail = sample_text(manifest, sample, pool)
        fixture = Fixture.load(FIXTURES / name)
        detail.update(sha256=_digest(text.encode()), fixture_sha256=_digest(fixture.index_path.read_bytes()))
        with tempfile.TemporaryDirectory(prefix='e1-run-') as directory:
            work = Path(directory)
            (work / LOCKFILE).write_bytes(text.encode())
            entries = {state: {'sample': name, 'state': state, 'repeats': 0, 'live': live,
                               'warmup': None, 'runs': [], 'fixture_meta': fixture.meta}
                       for state in states}
            records.append({'sample': name, 'kind': sample['kind'], 'input': detail, 'states': entries})
            if 'warm' in entries:
                entries['warm']['warmup'] = _scan_once(text, work / 'store-warm', _scan_config(manifest),
                                                       fixture, manifest['osv']['base_url'], live)
            for repeat in range(repeats):
                ok = _measure_pair(work, name, detail, states, repeat, live, entries)
                probe = host_probe(samples=1, spacing=0)
                probes['during'].append(dict(probe, sample=name, repeat=repeat+1, at=_now()))
                _write_runs(records, repeats, states, live, manifest, probes, target)
                _say(f'{name} {repeat+1}/{repeats}: {_probe_text(probe)}')
                if not ok or (not accept_host and not _stable(before, probe)):
                    stop = True
                    break
        if stop:
            break
    probes['after'] = host_probe(samples=PROBE_SAMPLES, spacing=PROBE_SPACING_SECONDS)
    probes['unchanged'] = _source_digest() == probes['source_sha256']
    _say(f'host after: {_probe_text(probes["after"])}')
    _write_runs(records, repeats, states, live, manifest, probes, target)
    _say(f'wrote {_relative(target)}')
    _, checks = summarise(json.loads(target.read_bytes()))
    failed = [c for c in checks if not c['ok'] and not (accept_host and c.get('host'))]
    for check in failed:
        _say(f'FAIL: {check["name"]}')
    return int(stop or bool(failed))


def _write_runs(records: list[dict], repeats: int, states: tuple[str, ...], live: bool,
                manifest: dict, probes: dict | None = None,
                path: Path | None = None) -> None:
    target = path or RUNS
    document = {
        'format': 2 if (probes or {}).get('protocol') else 1,
        'generated_at': _now(), 'repeats': repeats, 'states': list(states),
        'live': live,
        'manifest_sha256': _digest(MANIFEST.read_bytes()),
        'scan_config': manifest['scan_config'],
        'environment': _environment(),
        'host_probe': probes,
        'samples': records,
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + '.writing')
    temporary.write_text(json.dumps(document, indent=2) + '\n', encoding='utf-8')
    os.replace(temporary, target)


def _environment() -> dict:
    return {'python': sys.version.split()[0], 'platform': platform.platform(),
            'machine': platform.machine(), 'cpu_count': os.cpu_count(),
            'tool_version': _tool_version()}


def _tool_version() -> str:
    sys.path.insert(0, str(ROOT / 'src'))
    from sbom_scanner.cli import TOOL
    return TOOL


# --------------------------------------------------------------------------
# report
# --------------------------------------------------------------------------

def _percentile(values: list[float], fraction: float) -> float | None:
    import math

    ordered = sorted(values)
    if not ordered:
        return None
    index = max(0, min(len(ordered) - 1, math.ceil(fraction * len(ordered)) - 1))
    return ordered[index]


def _seconds(value) -> str:
    return '--' if value is None else f'{value:.3f}'


def _megabytes(value) -> str:
    return '--' if not value else f'{value / (1024 * 1024):.0f}'


def _isolated(runs, require_identity=False):
    pids = [run.get('pid') for run in runs]
    if not pids or not all(isinstance(pid, int) and pid > 0 for pid in pids):
        return False
    identities = [run.get('process_id') for run in runs]
    if require_identity or any(identities):
        return (all(isinstance(key, str) and re.fullmatch('[0-9a-f]{32}', key) for key in identities)
                and len(set(identities)) == len(runs))
    return len(set(pids)) == len(runs)


def summarise(document: dict) -> tuple[list[str], list[dict]]:
    rows, checks = [], []
    probes = document.get('host_probe') or {}
    paired = probes.get('protocol') in ('paired-v2', 'paired-v3')
    identified = probes.get('protocol') == 'paired-v3'
    names = [s['sample'] for s in document['samples']]
    states = document['states']
    n = document['repeats']
    complete = (document.get('format') == (2 if paired else 1) and n >= 1 and bool(names)
                and len(set(names)) == len(names) and bool(states)
                and len(set(states)) == len(states) and set(states) <= set(STATES)
                and all(set(s['states']) == set(states) for s in document['samples']))
    if paired:
        complete = (complete and names == probes.get('expected') and probes.get('unchanged')
                    and probes.get('manifest_sha256') == document['manifest_sha256']
                    and bool(probes.get('source_sha256')))
    checks.append({'name': 'sample set, protocol and source complete', 'ok': bool(complete)})
    if identified:
        measured = [r for sample in document['samples'] for entry in sample['states'].values()
                    for r in entry.get('runs', [])]
        checks.append({'name': 'all measurements have independent process identities',
                       'ok': _isolated(measured, require_identity=True)})
    def verdict(run):
        return tuple(run.get(k) for k in ('verdict_digest', 'counts', 'components', 'affected', 'coverage'))
    for record in document['samples']:
        for state in document['states']:
            entry = record['states'].get(state) or {}
            runs = entry.get('runs') or []
            valid = (len(runs) == n and entry.get('repeats') == n and
                     all(math.isfinite(r['seconds']) and r['seconds'] >= 0 for r in runs))
            if paired:
                valid = (valid and all(r.get('repeat') == i + 1
                         and r.get('order') == (states if i % 2 == 0 else states[::-1]).index(state)
                         and isinstance(r.get('pid'), int) and r['pid'] > 0
                         and r.get('cpu_seconds') is not None for i,r in enumerate(runs))
                         and all(record['input'].get(k) for k in ('sha256', 'fixture_sha256')))
                if state == 'warm':
                    warmup = entry.get('warmup') or {}
                    valid = valid and bool(warmup) and not warmup.get('misses')
            checks.append({'name': f'{record["sample"]} [{state}]: complete measurements',
                           'ok': bool(valid)})
            if not runs:
                continue
            times = [run['seconds'] for run in runs]
            cpus = [run['cpu_seconds'] for run in runs if run.get('cpu_seconds') is not None]
            first = runs[0]
            query = max(r['requests'].get('querybatch', 0) for r in runs)
            detail = max(r['requests'].get('detail', 0) for r in runs)
            if not document.get('live'):
                meta = entry.get('fixture_meta') or {}
                checks.append({'name': f'{record["sample"]} [{state}]: frozen replay consistent',
                               'ok': (all(r['requests'] == first['requests'] for r in runs)
                                      and (not paired or (meta.get('sample') == record['sample']
                                           and meta.get('coverage') == first['coverage']
                                           and meta.get('verdict_digest') and meta.get('counts')))
                                      and meta.get('verdict_digest', first['verdict_digest']) == first['verdict_digest']
                                      and meta.get('counts', first['counts']) == first['counts'])})

            rows.append({
                'sample': record['sample'], 'kind': record['kind'], 'state': state,
                'n': len(runs), 'median': _percentile(times, 0.5),
                'cpu_median': _percentile(cpus, 0.5) if cpus else None,
                'p95': _percentile(times, 0.95), 'min': min(times), 'max': max(times),
                'components': first['components'], 'affected': first['affected'],
                'querybatch': query, 'detail': detail,
                'peak_rss': max((run['peak_rss'] or 0) for run in runs) or None,
                'coverage': first['coverage'],
                'verdict_digest': first['verdict_digest'],
                'stable': all(verdict(r) == verdict(first) for r in runs),
                'misses': sum(len(run['misses']) for run in runs),
            })
            if state == 'warm':
                checks.append({'name': f'{record["sample"]}: a warm run sends no detail request',
                               'ok': detail == 0,
                               'detail': {'detail_requests': detail, 'querybatch': query}})
            checks.append({'name': f'{record["sample"]} [{state}]: replay found every response',
                           'ok': not any(run['misses'] for run in runs),
                           'detail': {'runs': len(runs),
                                      'misses': sorted({miss for run in runs
                                                        for miss in run['misses']})[:3]}})
            checks.append({'name': f'{record["sample"]} [{state}]: every repeat agrees',
                           'ok': all(verdict(r) == verdict(first) for r in runs),
                           'detail': {'runs': len(runs), 'digests': sorted(
                               {run['verdict_digest'][:12] for run in runs})}})
            pids = [run.get('pid') for run in runs]
            if len(runs) > 1 and (probes or any(pid is not None for pid in pids)):
                # Thirty repeats in one process is not thirty samples: anything
                # the process accumulates biases every later run. Distinct pids
                # make repeat independence a property of the data, not a promise.
                checks.append({'name': f'{record["sample"]} [{state}]: every repeat ran in its '
                                       'own process',
                               'ok': _isolated(runs, require_identity=identified),
                               'detail': {'runs': len(runs), 'distinct_pids': len(set(pids))}})
        cold = (record['states'].get('cold') or {}).get('runs') or []
        warm = (record['states'].get('warm') or {}).get('runs') or []
        if cold and warm:
            checks.append({'name': f'{record["sample"]}: cold and warm reach the same verdicts',
                           'ok': all(verdict(r) == verdict(cold[0]) for r in cold + warm),
                           'detail': {'cold': cold[0]['verdict_digest'][:12],
                                      'warm': warm[0]['verdict_digest'][:12]}})
            c50, w50 = [_percentile([r['seconds'] for r in group], .5) for group in (cold, warm)]
            checks.append({'name': f'{record["sample"]}: warm stays within 1.5x of cold',
                           'ok': w50 <= c50 * 1.5, 'detail': {'cold_p50': c50, 'warm_p50': w50}})
    if probes:
        before, after = probes.get('before') or {}, probes.get('after') or {}
        during = probes.get('during') or []
        if paired:
            expected = [(name, i+1) for name in names for i in range(n)]
            checks.append({'name': 'every pair has a probe and both endpoints were sampled',
                           'ok': ([(p.get('sample'), p.get('repeat')) for p in during] == expected
                                  and all(len(p.get('samples', [])) == PROBE_SAMPLES
                                          for p in (before, after)))})
        start_check = ('no host override was requested' if probes.get('accepted')
                       else 'the host was quiet when the run started')
        checks.append({'name': start_check, 'host': True,
                       'ok': not host_complaints(before) and not probes.get('accepted')})
        checks.append({'name': 'the host did not degrade during the run', 'host': True,
                       'ok': all(_stable(before, p) for p in [*during, after])})
    return rows, checks


def report(document: dict, out: str | None, verbose: bool = False,
           source: Path | None = None) -> int:
    rows, checks = summarise(document)
    if (source or RUNS).resolve() == RUNS.resolve() and RUNS.exists():
        checks.append({'name': 'published sample set and manifest match',
                       'ok': ([s['sample'] for s in document['samples']] ==
                              [s['id'] for s in load_manifest()['samples']]
                              and document['manifest_sha256'] == _digest(MANIFEST.read_bytes())
                              and set(document['states']) == set(STATES))})
    environment = document['environment']
    mode = ('live: OSV was queried, so `seconds` includes real network latency and is '
            'not reproducible' if document.get('live') else
            'replay: frozen responses, so `seconds` is local cost only -- parse, judge, '
            'evidence; both states read and write files')
    probes = document.get('host_probe') or {}
    recorded = [run for record in document['samples']
                for entry in record['states'].values() for run in (entry.get('runs') or [])]
    isolation = ('one process per repeat'
                 if _isolated(recorded, require_identity=probes.get('protocol') == 'paired-v3')
                 else 'process isolation not recorded')
    qualified = (probes.get('protocol') == 'paired-v3' and not document.get('live')
                 and document['repeats'] >= 30 and set(document['states']) == set(STATES)
                 and all(c['ok'] for c in checks))
    lines = [
        '## Measured (E1)',
        'Paired replay passed for this sample set.' if qualified else
        'Diagnostic / historical only. Do not compare absolute times.',
        f'Raw records: `{_relative(source or RUNS)}`. Intermediate probes: {len(probes.get("during", []))}. '
        f'Host override: {bool(probes.get("accepted"))}.',
        '',
        f'`{environment["tool_version"]}` on Python {environment["python"]}, '
        f'{environment["platform"]}, {environment["cpu_count"]} CPUs. '
        f'{document["repeats"]} repeat(s) per sample and state, {isolation}; '
        f'manifest `{document["manifest_sha256"][:12]}`. Transport: {mode}.',
        '',
        f'Host before: {_probe_text(probes.get("before"))}. '
        f'Host after: {_probe_text(probes.get("after"))}.',
        '',
        '`seconds` covers parse → candidate sweeps → advisory details → judging → the '
        'evidence manifest written to disk. Rendering is excluded. `cpu` is the process '
        'time of the same span. Request counts are maxima across repeats. Zero detail '
        'requests still allow query and manifest writes. Probes cannot identify a cause.',
        '',
        '| sample | kind | state | n | P50 s | cpu s | P95 s | max s | components | '
        'affected | querybatch | detail | peak RSS MB |',
        '|---|---|---|---|---|---|---|---|---|---|---|---|---|',
    ]
    for row in rows:
        lines.append(
            f'| `{row["sample"]}` | {row["kind"]} | {row["state"]} | {row["n"]} | '
            f'{_seconds(row["median"])} | {_seconds(row["cpu_median"])} | '
            f'{_seconds(row["p95"])} | {_seconds(row["max"])} | '
            f'{row["components"]} | {row["affected"]} | {row["querybatch"]} | {row["detail"]} | '
            f'{_megabytes(row["peak_rss"])} |')
    failed = [check for check in checks if not check['ok']]
    lines += ['', f'### Checks ({len(checks) - len(failed)}/{len(checks)} pass)', '']
    shown = checks if verbose else failed or []
    for check in shown:
        lines.append(f'- {"PASS" if check["ok"] else "FAIL"} — {check["name"]}')
    if not failed and not verbose:
        lines.append(f'Every check passed. `--verbose` lists all of them; '
                     f'the raw records behind them are in `{_relative(source or RUNS)}`.')
    text = '\n'.join(lines) + '\n'
    if out:
        Path(out).write_text(text, encoding='utf-8')
        _say(f'wrote {out}')
    else:
        print(text)
    return 1 if failed else 0


# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------

def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ['_worker']:
        if len(argv) != 2:
            raise SystemExit('usage: benchmark.py _worker SPEC')
        return _worker(Path(argv[1]))
    parser = argparse.ArgumentParser(
        prog='benchmark.py', description='E1: fixed samples, frozen evidence, measured numbers')
    commands = parser.add_subparsers(dest='command', required=True)

    fetch_cmd = commands.add_parser('fetch', help='download the real lockfiles')
    fetch_cmd.add_argument('--only', help='sample id or glob, comma separated')

    record_cmd = commands.add_parser('record', help='scan each sample and freeze its responses')
    record_cmd.add_argument('--only', help='sample id or glob, comma separated')
    record_cmd.add_argument('--force', action='store_true',
                            help='replace a fixture that is already recorded')

    run_cmd = commands.add_parser('run', help='replay the fixtures and measure')
    run_cmd.add_argument('--only', help='sample id or glob, comma separated')
    run_cmd.add_argument('--repeats', type=int, default=3, help='runs per sample and state (default 3)')
    run_cmd.add_argument('--accept-host', action='store_true',
                         help='measure even though the host probe says this machine is busy')
    run_cmd.add_argument('--live', action='store_true',
                         help='query OSV instead of replaying: real latency, not reproducible')
    run_cmd.add_argument('--states', default=','.join(STATES),
                         help=f'comma separated, from {",".join(STATES)} (default all)')
    run_cmd.add_argument('--out', default=None,
                         help='raw records (default unique file in .build-tmp)')

    commands.add_parser('compact', help='gzip bodies recorded by an older build')

    report_cmd = commands.add_parser('report', help='summarise the raw records')
    report_cmd.add_argument('--runs', default=str(RUNS), help='raw records to read')
    report_cmd.add_argument('--out', help='write markdown here instead of stdout')
    report_cmd.add_argument('--verbose', action='store_true', help='list passing checks too')

    args = parser.parse_args(argv)
    manifest = load_manifest()
    if args.command == 'fetch':
        return fetch(manifest, args.only)
    if args.command == 'record':
        return record(manifest, args.only, force=args.force)
    if args.command == 'compact':
        return compact()
    if args.command == 'run':
        states = tuple(part.strip() for part in args.states.split(',') if part.strip())
        unknown = [state for state in states if state not in STATES]
        if unknown or not states:
            raise SystemExit(f'unknown state(s) {unknown or "(none)"}; choose from {STATES}')
        if args.repeats < 1:
            raise SystemExit('--repeats must be at least 1')
        if len(states) != len(set(states)):
            raise SystemExit('duplicate state')
        target = Path(args.out) if args.out else ROOT / '.build-tmp' / f'e1-{time.time_ns()}.json'
        if target.resolve() == RUNS.resolve():
            raise SystemExit('cannot overwrite the committed records')
        return run(manifest, args.only, args.repeats, states, args.live, args.accept_host,
                   out=target)
    if args.out and Path(args.out).resolve() in (RUNS.resolve(), Path(args.runs).resolve()):
        raise SystemExit('cannot overwrite raw records')
    try:
        document = json.loads(Path(args.runs).read_text(encoding='utf-8'))
        return report(document, args.out, args.verbose, source=Path(args.runs))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError) as exc:
        _say(f'invalid or unreadable benchmark records: {type(exc).__name__}')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
