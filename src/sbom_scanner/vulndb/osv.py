"""Package-wide OSV candidates, bounded transport and private-by-default IO."""

from dataclasses import asdict, dataclass, field
from datetime import datetime
from collections.abc import Iterable
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from itertools import islice
import json
import re
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from packaging.utils import canonicalize_name

from sbom_scanner.judge.versions import parse_version
from sbom_scanner.models import Component, Ecosystem, Source
from .snapshot import SnapshotError, SnapshotStore

BASE_URL = 'https://api.osv.dev'
MAX_RESPONSE_BYTES = 8 * 1024 * 1024

# Candidate scope actually used. `version` asks OSV to pre-match the version,
# so recall is a subset of the package-wide sweep and never independent
# evidence of local recall; `package` is the audit mode.
SCOPES = ('package', 'version')
# Non-fatal deviations. Every one of them only broadens the sweep, so none of
# them may turn a result into `partial` — they go to `notes`, not diagnostics.
NOTES = ('version_prefilter_unavailable', 'version_prefilter_rejected')


class OsvError(ValueError):
    """Sanitized error code; never exposes a request URL, body or server text."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _Throttle:
    """One cooldown window shared by every worker.

    A 429 describes the caller's egress, not the request that happened to see
    it, so the penalty is global: concurrent workers wait out the same window
    instead of each rediscovering the limit. This is defensive only — OSV
    documents "currently there are no limits on the API" (2026-12) and 16
    concurrent detail requests produced no 429 in testing.
    """

    def __init__(self, clock=time.monotonic, sleep=time.sleep):
        self.clock, self.sleep = clock, sleep
        self._lock = threading.Lock()
        self._not_before = 0.0

    def wait(self) -> None:
        with self._lock:
            remaining = self._not_before - self.clock()
        if remaining > 0:
            self.sleep(remaining)

    def penalize(self, seconds: float) -> None:
        with self._lock:
            self._not_before = max(self._not_before, self.clock() + seconds)


def http_transport(method: str, path: str, payload: dict | None, timeout: float) -> bytes:
    request = Request(BASE_URL + path, method=method,
                      data=None if payload is None else json.dumps(payload).encode(),
                      headers={'Content-Type': 'application/json', 'User-Agent': 'sbom-scanner/0.1.0'})
    with build_opener(_NoRedirect()).open(request, timeout=timeout) as response:
        raw = response.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise OsvError('response_too_large')
    return raw


def _name(ecosystem: Ecosystem, name: str) -> str:
    return str(canonicalize_name(name)) if ecosystem is Ecosystem.PYPI else name


_TIMESTAMP = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z')


def _modified_instant(value: object) -> str:
    """Canonical `modified` at microsecond resolution.

    `/v1/querybatch` truncates `modified` to microseconds while
    `/v1/vulns/{id}` keeps nanoseconds, so one revision arrives as two strings
    (`...085813Z` vs `...085813876Z`). Truncation never rounds, so collapsing
    both to microseconds keeps the same revision equal without hiding a real
    change one microsecond later. Verified on 25 live advisories in 2026-12.
    """
    if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
        raise OsvError('invalid_modified')
    try:
        moment = datetime.fromisoformat(value[:-1] + '+00:00')
    except ValueError:
        raise OsvError('invalid_modified') from None
    # fromisoformat keeps at most six fractional digits and truncates the rest,
    # which is exactly the batch form: no rounding happens here.
    return moment.isoformat().replace('+00:00', 'Z')


def _summary(item: object) -> tuple[str, str]:
    if not isinstance(item, dict):
        raise OsvError('invalid_advisory_metadata')
    advisory_id = item.get('id')
    if not isinstance(advisory_id, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:-]*', advisory_id):
        raise OsvError('invalid_advisory_id')
    return advisory_id, _modified_instant(item.get('modified'))


def _detail(item: object, expected: tuple[str, str]) -> None:
    if _summary(item) != expected:
        raise OsvError('detail_metadata_changed')
    if not isinstance(item.get('affected'), list) or not item['affected']:
        if not isinstance(item.get('withdrawn'), str):
            raise OsvError('missing_affected_data')


@dataclass(frozen=True, slots=True)
class FetchResult:
    """`scope` says who filtered the candidates; `notes` only ever widen it.

    `status` describes completeness of the sweep, so notes must stay out of it.
    Reports must show `scope`: with `version` the candidate list is upstream
    filtered and a shorter list is not proof of fewer real findings.
    """

    package: tuple[str, str]
    status: str
    advisory_snapshots: tuple[str, ...] = ()
    query_snapshots: tuple[str, ...] = ()
    diagnostics: tuple[str, ...] = ()
    scope: str = 'package'
    notes: tuple[str, ...] = ()
    query_version: str = ''

    @property
    def upstream_filtered(self) -> bool:
        return self.scope == 'version'


@dataclass(slots=True)
class _Target:
    """Mutable work item per distinct package/version inside one batch."""

    package: tuple[str, str]
    version: str
    scope: str
    notes: tuple[str, ...] = ()
    candidates: dict[str, str] = field(default_factory=dict)
    pages: list[str] = field(default_factory=list)
    diagnostics: list[str] = field(default_factory=list)
    seen: set[str] = field(default_factory=set)
    capped: bool = False
    rejected: bool = False


class OsvClient:
    """Candidate sweeps for many components, then one detail request per advisory.

    `scope='version'` sends the component version so OSV narrows the list
    itself: measured 2026-12 on public packages, lodash@4.17.20 10 -> 4,
    express@4.17.1 5 -> 2, PyPI pyyaml@5.4 8 -> 0, tensorflow@2.8.0 861 -> 259.
    The reduction is real but partial, and it is upstream matching, so the
    candidate list can no longer prove local recall; `FetchResult.scope`
    carries that caveat. `scope='package'` keeps the independent sweep.

    `fetch_many` sends `batch_size` queries per request: one POST for a whole
    lockfile instead of one per component. OSV accepts at most 1000 queries per
    request and answers `400 too many queries` above that, so `batch_size` is
    capped at 1000. A 400 is bisected down to the single query that caused it
    rather than losing the batch.

    Details are the remaining cost: OSV has no batch endpoint, so `workers`
    fetches advisories concurrently with a bounded in-flight set. Order comes
    from the advisory id, never from completion, and a 429 sets one shared
    cooldown instead of letting each worker discover the limit alone.

    OSV has no page-size field: `Query` is package/version/commit/page_token
    only, and the server pages at ~1000 results or 20s. `max_pages` is
    therefore a safety bound, not a knob a caller can use to force paging.
    """

    def __init__(self, store: SnapshotStore, *, transport=http_transport, sleep=time.sleep,
                 clock=time.monotonic, public_packages=(), timeout: float = 15, attempts: int = 3,
                 max_pages: int = 20, max_candidates: int = 10000, scope: str = 'version',
                 batch_size: int = 100, workers: int = 8):
        if not 0 < timeout <= 60 or not 1 <= attempts <= 5 or not 1 <= max_pages <= 100 or not 1 <= max_candidates <= 10000:
            raise ValueError('invalid_client_limits')
        if scope not in SCOPES:
            raise ValueError('invalid_candidate_scope')
        if not 1 <= batch_size <= 1000:
            raise ValueError('invalid_batch_size')
        if not 1 <= workers <= 32:
            raise ValueError('invalid_worker_count')
        self.store, self.transport, self.sleep = store, transport, sleep
        self.public_packages = frozenset((e.value, _name(e, n)) for e, n in public_packages)
        self.timeout, self.attempts = timeout, attempts
        self.max_pages, self.max_candidates = max_pages, max_candidates
        self.scope, self.batch_size, self.workers = scope, batch_size, workers
        self.throttle = _Throttle(clock, sleep)

    def _request(self, method: str, path: str, payload: dict | None) -> tuple[dict, str]:
        for attempt in range(self.attempts):
            delay = min(2 ** attempt, 8)
            self.throttle.wait()
            try:
                raw = self.transport(method, path, payload, self.timeout)
                if not isinstance(raw, bytes) or len(raw) > MAX_RESPONSE_BYTES:
                    raise OsvError('invalid_response_size')
                key = self.store.put(BASE_URL + path, raw)
                try:
                    data = json.loads(raw)
                except (ValueError, UnicodeError, RecursionError):
                    raise OsvError('invalid_json_response') from None
                if not isinstance(data, dict):
                    raise OsvError('invalid_response_shape')
                return data, key
            except HTTPError as exc:
                if exc.code != 429 and not 500 <= exc.code < 600:
                    raise OsvError(f'http_{exc.code}') from None
                header = exc.headers.get('Retry-After', '') if exc.headers else ''
                pause = min(int(header), 30) if header.isdigit() else 0
                if exc.code == 429:
                    # 限流是出口的属性，让所有 worker 一起停；下一步的 wait() 会等完
                    self.throttle.penalize(pause or 1.0)
                    continue
                if pause:
                    delay = pause
            except (URLError, OSError, TimeoutError):
                pass
            if attempt + 1 < self.attempts:
                self.sleep(delay)
        raise OsvError('request_retries_exhausted')

    def _scope(self, component: Component) -> tuple[str, tuple[str, ...]]:
        """Version prefilter only when our own comparator can read the version.

        OSV does not reject an unparsable `version`: measured 2026-12,
        `version='not-a-version'` returned 200 with four advisories, and those
        four were not the ones the real 4.17.20 matched. A bad version would
        therefore narrow the sweep silently, so the local guard is the only
        guard. Versions we cannot compare also cannot be judged locally, so
        asking for the whole package keeps the result honest.
        """
        if self.scope == 'package':
            return 'package', ()
        try:
            parse_version(component.ecosystem, component.version)
        except ValueError:
            return 'package', ('version_prefilter_unavailable',)
        return 'version', ()

    def _query(self, target: '_Target') -> dict:
        query = {'package': {'ecosystem': target.package[0], 'name': target.package[1]}}
        if target.version:
            query['version'] = target.version
        return query

    def _absorb(self, target: '_Target', result: dict, key: str) -> None:
        """Merge one query result into a target; one bad item never sinks the batch."""
        target.pages.append(key)
        vulns = result.get('vulns', [])
        if not isinstance(vulns, list):
            target.diagnostics.append('invalid_candidate_list')
            return
        if target.capped:
            return
        for item in vulns:
            try:
                advisory_id, modified = _summary(item)
            except OsvError as exc:
                target.diagnostics.append(str(exc))
                continue
            if advisory_id in target.candidates and target.candidates[advisory_id] != modified:
                target.diagnostics.append('candidate_changed_during_pagination')
                target.capped = True
                return
            target.candidates[advisory_id] = modified
            if len(target.candidates) > self.max_candidates:
                target.candidates.pop(advisory_id)
                target.capped = True
                target.diagnostics.append('candidate_limit_reached')
                return

    def _sweep_chunk(self, chunk: list[tuple[int, dict]], targets: list['_Target'],
                     next_round: list[tuple[int, dict]]) -> None:
        """Send one batch; a 400 is bisected down to the single poisoned query."""
        try:
            response, key = self._request('POST', '/v1/querybatch', {'queries': [q for _, q in chunk]})
        except OsvError as exc:
            if str(exc) == 'http_400':
                if len(chunk) > 1:
                    middle = len(chunk) // 2
                    self._sweep_chunk(chunk[:middle], targets, next_round)
                    self._sweep_chunk(chunk[middle:], targets, next_round)
                    return
                # Only this query was refused. Widen just this target unless it
                # never carried a version or already returned a page: a plain
                # package query has no wider sweep left, and mixing scopes after
                # a page would make the manifest describe two different runs.
                target = targets[chunk[0][0]]
                if not target.version or target.pages:
                    target.diagnostics.append(str(exc))
                    return
                target.version, target.scope = '', 'package'
                target.notes, target.rejected = ('version_prefilter_rejected',), True
                return
            for index, _ in chunk:
                targets[index].diagnostics.append(str(exc))
            return
        results = response.get('results')
        if not isinstance(results, list) or len(results) != len(chunk):
            # Without a one-to-one mapping every answer in this batch is unusable.
            for index, _ in chunk:
                targets[index].diagnostics.append('invalid_query_results')
            return
        for (index, payload), result in zip(chunk, results):
            target = targets[index]
            if not isinstance(result, dict):
                target.diagnostics.append('invalid_query_results')
                continue
            self._absorb(target, result, key)
            token = result.get('next_page_token', '')
            if target.capped:
                continue  # 已截断，再翻页只是白花请求
            if not isinstance(token, str):
                target.diagnostics.append('invalid_page_token')
            elif token:
                if token in target.seen:
                    target.diagnostics.append('repeated_page_token')
                else:
                    target.seen.add(token)
                    next_round.append((index, dict(payload, page_token=token)))

    def _sweep(self, targets: list['_Target']) -> None:
        """Candidate sweep for many targets, `batch_size` queries per request."""
        pending = [(index, self._query(target)) for index, target in enumerate(targets)]
        for _ in range(self.max_pages):
            if not pending:
                return
            nxt: list[tuple[int, dict]] = []
            for start in range(0, len(pending), self.batch_size):
                self._sweep_chunk(pending[start:start + self.batch_size], targets, nxt)
            pending = nxt
        for index, _ in pending:
            targets[index].diagnostics.append('page_limit_reached')

    def _detail_key(self, advisory_id: str, modified: str) -> str:
        key = self.store.cached_detail(advisory_id, modified)
        if key:
            try:
                _detail(json.loads(self.store.get(key).raw), (advisory_id, modified))
                return key
            except (ValueError, UnicodeError):
                pass
        record, key = self._request('GET', '/v1/vulns/' + advisory_id, None)
        _detail(record, (advisory_id, modified))
        self.store.cache_detail(advisory_id, modified, key)
        return key

    def _details(self, references: list[tuple[str, str]]) -> tuple[dict, dict]:
        """Every distinct detail, `workers` at a time, with a bounded in-flight set.

        Only the number of outstanding futures is capped, never the wait for
        completion, so a slow advisory costs latency rather than a stalled
        queue. Failures stay per advisory: one 404 does not cancel its sisters.
        """
        keys: dict[tuple[str, str], str] = {}
        failed: dict[tuple[str, str], str] = {}

        def take(reference: tuple[str, str]) -> None:
            try:
                keys[reference] = self._detail_key(*reference)
            except OsvError as exc:
                failed[reference] = str(exc)

        if self.workers == 1 or len(references) <= 1:
            for reference in references:
                take(reference)
            return keys, failed
        queue = iter(references)
        with ThreadPoolExecutor(max_workers=self.workers, thread_name_prefix='osv-detail') as pool:
            in_flight = {pool.submit(take, reference): reference
                         for reference in islice(queue, self.workers * 2)}
            while in_flight:
                done, _ = wait(in_flight, return_when=FIRST_COMPLETED)
                for future in done:
                    in_flight.pop(future)
                    future.result()  # 只可能冒出 OsvError 之外的异常，维持串行时的语义
                    reference = next(queue, None)
                    if reference is not None:
                        in_flight[pool.submit(take, reference)] = reference
        return keys, failed

    def fetch(self, component: Component) -> FetchResult:
        return self.fetch_many((component,))[0]

    def fetch_many(self, components: Iterable[Component]) -> tuple[FetchResult, ...]:
        """One candidate request per `batch_size` distinct package/version pairs.

        Identical components share one sweep and one set of details, so a tree
        with twenty copies of one package still costs one query. Blocked
        components never enter a batch and produce no request at all.
        """
        components = tuple(components)
        results: list[FetchResult | None] = [None] * len(components)
        targets: dict[tuple[str, str, str], _Target] = {}
        waiting: dict[int, tuple[str, str, str]] = {}
        for position, component in enumerate(components):
            package = (component.ecosystem.value, _name(component.ecosystem, component.name))
            if component.source is Source.PRIVATE or (component.source is not Source.PUBLIC and package not in self.public_packages):
                results[position] = FetchResult(package, 'blocked', diagnostics=('package_not_explicitly_public',))
                continue
            identity = (package[0], package[1], component.version)
            if identity not in targets:
                scope, notes = self._scope(component)
                targets[identity] = _Target(package, component.version if scope == 'version' else '', scope, notes)
            waiting[position] = identity
        if targets:
            self._sweep(list(targets.values()))
            retry = [target for target in targets.values() if target.rejected]
            for target in retry:
                target.rejected = False
            if retry:
                self._sweep(retry)
        keys: dict[tuple[str, str], str] = {}
        failed: dict[tuple[str, str], str] = {}
        references = list({(advisory_id, modified)
                           for identity in targets
                           for advisory_id, modified in targets[identity].candidates.items()})
        if references:
            keys, failed = self._details(sorted(references))
        for position, identity in waiting.items():
            target = targets[identity]
            details = []
            for advisory_id, modified in sorted(target.candidates.items()):
                reference = (advisory_id, modified)
                if reference in keys:
                    details.append(keys[reference])
                else:
                    target.diagnostics.append(f'detail_{advisory_id}: {failed[reference]}')
            results[position] = FetchResult(
                target.package, 'partial' if target.diagnostics else 'complete', tuple(details),
                tuple(target.pages), tuple(target.diagnostics), target.scope, target.notes, target.version)
        return tuple(results)


def save_result(store: SnapshotStore, result: FetchResult) -> str:
    return store.put('sbom:osv-fetch-result/v1', json.dumps(asdict(result), sort_keys=True).encode())


def load_result(store: SnapshotStore, key: str) -> FetchResult:
    envelope = store.get(key)
    try:
        if envelope.source != 'sbom:osv-fetch-result/v1':
            raise ValueError()
        data = json.loads(envelope.raw)
    except (TypeError, ValueError, RecursionError):
        raise SnapshotError('invalid_fetch_manifest') from None
    return decode_result(store, data)


def decode_result(store: SnapshotStore, data: dict, verified: set[str] | None = None) -> FetchResult:
    """Validate both legacy and batched results. Share checks only within one replay."""
    try:
        package = data['package']
        if not isinstance(package, list) or len(package) != 2 or not all(isinstance(x, str) and x for x in package):
            raise ValueError()
        if data['status'] not in ('complete', 'partial', 'blocked'):
            raise ValueError()
        for field in ('advisory_snapshots', 'query_snapshots', 'diagnostics'):
            if not isinstance(data[field], list) or not all(isinstance(x, str) for x in data[field]):
                raise ValueError()
        if (data['status'] == 'complete') == bool(data['diagnostics']):
            raise ValueError()
        # Manifests written before the scope field existed are package sweeps.
        scope = data.get('scope', 'package')
        notes = data.get('notes', [])
        query_version = data.get('query_version', '')
        if not isinstance(query_version, str):
            raise ValueError()
        if scope not in SCOPES:
            raise ValueError()
        if not isinstance(notes, list) or not all(isinstance(x, str) for x in notes):
            raise ValueError()
        if any(note not in NOTES for note in notes) or (notes and scope != 'package'):
            raise ValueError()
        for reference in data['advisory_snapshots'] + data['query_snapshots']:
            if verified is not None and reference in verified:
                continue
            store.get(reference)
            if verified is not None:
                verified.add(reference)
        return FetchResult(tuple(package), data['status'], tuple(data['advisory_snapshots']),
                           tuple(data['query_snapshots']), tuple(data['diagnostics']),
                           scope, tuple(notes), query_version)
    except (ValueError, KeyError, TypeError):
        raise SnapshotError('invalid_fetch_manifest') from None
