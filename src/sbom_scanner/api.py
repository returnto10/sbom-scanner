"""Local HTTP API: submit a lockfile, read the stored result, download a report.

Deliberately small and local:
  * it binds to 127.0.0.1 unless told otherwise, and never proxies anything
  * it speaks JSON only, with stable machine-readable error codes
  * it calls the same ``scan_input`` path as the CLI, so the two entry points
    cannot disagree about a verdict
  * public packages stay denied unless the request explicitly opts in, which
    matches the CLI default rather than a friendlier one

``POST /v1/scans`` is synchronous: it answers with a result or an error.
``POST /v1/jobs`` is the queued path added in D2: it answers 202 and a worker
claims the job with a lease. The 202 is honest because the lease machinery
exists; a worker that never runs leaves a visible ``queued`` row, not a lie.

D3 turns the stored scans into a readable history: ``GET /v1/scans`` pages it
and ``GET /v1/scans/{id}/diff`` compares one run with the run before it for the
same input. The comparison is ``baseline.compare_views`` — the same function
``--baseline`` uses — so the API cannot explain a change differently from the
CLI. A diff never changes an exit code, and a missing earlier run is reported
as ``no_previous_run`` rather than as an empty diff that looks like "no change".
"""

from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import argparse
import hashlib
import json
from pathlib import Path
import re
import socket
import sys
import traceback
from urllib.parse import parse_qs, urlsplit

from sbom_scanner.baseline import BaselineError, baseline_from_payload, compare_views
from sbom_scanner.collector import git as git_collector
from sbom_scanner.jobs import JobError, JobQueue, public_view, request_digest
from sbom_scanner.report.html import render_html
from sbom_scanner.scanner import PublicPolicy, ScanConfig, ScanError, scan_input
from sbom_scanner.storage import Storage, StorageError
from sbom_scanner.vulndb.osv import OsvClient
from sbom_scanner.vulndb.snapshot import SnapshotStore

MAX_BODY_BYTES = 8 * 1024 * 1024
MAX_CONTENT_BYTES = MAX_BODY_BYTES
IDEMPOTENCY_KEY = re.compile(r'^[A-Za-z0-9._:-]{1,128}$')
SCOPES = ('version', 'package')
DEFAULT_PORT = 8765
VERSION = '0.1'


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str = '', allow: str = '') -> None:
        self.status = status
        self.code = code
        self.message = message
        self.allow = allow
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class ScanRequest:
    name: str
    content: str
    scope: str = 'version'
    workers: int = 8
    batch_size: int = 100
    public: bool = False

    def canonical(self) -> dict:
        """The exact bytes an idempotency hash covers; no derived fields."""
        return {'name': self.name, 'content_sha256': hashlib.sha256(self.content.encode()).hexdigest(),
                'content_bytes': len(self.content.encode()),
                'scope': self.scope, 'workers': self.workers,
                'batch_size': self.batch_size, 'public': self.public}


def _json_object(raw: bytes) -> dict:
    if len(raw) > MAX_BODY_BYTES:
        raise ApiError(413, 'body_too_large')
    try:
        body = json.loads(raw.decode('utf-8'))
    except UnicodeDecodeError:
        raise ApiError(400, 'body_not_utf8') from None
    except ValueError:
        raise ApiError(400, 'invalid_json') from None
    if not isinstance(body, dict):
        raise ApiError(400, 'invalid_body')
    return body


def _input_fields(body: dict) -> tuple[str, str]:
    """The lockfile body every request carries, validated the same way."""
    name = body.get('name')
    content = body.get('content')
    if not isinstance(name, str) or not name:
        raise ApiError(400, 'missing_name')
    if any(ch in name for ch in ('/', '\\')) or name in ('.', '..'):
        raise ApiError(400, 'invalid_name')
    if not isinstance(content, str) or not content:
        raise ApiError(400, 'missing_content')
    if len(content.encode()) > MAX_CONTENT_BYTES:
        raise ApiError(413, 'content_too_large')
    return name, content


def parse_request(raw: bytes) -> ScanRequest:
    body = _json_object(raw)
    name, content = _input_fields(body)

    scope = body.get('scope', 'version')
    if scope not in SCOPES:
        raise ApiError(400, 'invalid_scope')

    workers = _bounded_int(body.get('workers', 8), 'workers', 1, 32)
    batch_size = _bounded_int(body.get('batch_size', 100), 'batch_size', 1, 1000)
    public = body.get('public', False)
    if not isinstance(public, bool):
        raise ApiError(400, 'invalid_public_flag')

    return ScanRequest(name, content, scope, workers, batch_size, public)


def parse_job_request(raw: bytes) -> dict:
    """A queued job: either an inline lockfile or a repository to fetch one from."""
    body = _json_object(raw)
    repo_raw = body.get('repo')
    if repo_raw is None:
        name, content = _input_fields(body)
        repo = None
    else:
        if not isinstance(repo_raw, dict):
            raise ApiError(400, 'invalid_repo')
        url = repo_raw.get('url')
        if not isinstance(url, str) or not url:
            raise ApiError(400, 'missing_repo_url')
        try:
            git_collector.check_url(url)
        except git_collector.GitError as exc:
            raise ApiError(400, exc.code, exc.detail) from None
        ref = repo_raw.get('ref')
        path = repo_raw.get('path', 'package-lock.json')
        if ref is not None and (not isinstance(ref, str) or not ref):
            raise ApiError(400, 'invalid_repo_ref')
        if not isinstance(path, str) or not path:
            raise ApiError(400, 'invalid_repo_path')
        repo = {'url': url, 'ref': ref, 'path': path,
                'timeout_seconds': _bounded_int(repo_raw.get('timeout_seconds', 60),
                                                'repo_timeout_seconds', 1, 600)}
        name, content = path.rsplit('/', 1)[-1], None

    scope = body.get('scope', 'version')
    if scope not in SCOPES:
        raise ApiError(400, 'invalid_scope')
    public = body.get('public', False)
    if not isinstance(public, bool):
        raise ApiError(400, 'invalid_public_flag')

    return {
        'input_name': name,
        'content': content,
        'repo': repo,
        'request': {
            'scope': scope,
            'workers': _bounded_int(body.get('workers', 8), 'workers', 1, 32),
            'batch_size': _bounded_int(body.get('batch_size', 100), 'batch_size', 1, 1000),
            'public': public,
            'timeout_seconds': _bounded_int(body.get('timeout_seconds', 300),
                                            'timeout_seconds', 1, 3600),
        },
        'max_attempts': _bounded_int(body.get('max_attempts', 3), 'max_attempts', 1, 10),
    }


def _job_digest_body(job: dict) -> dict:
    """What an idempotency key covers: the source and everything that changes work."""
    source = ({'repo': job['repo']} if job['repo']
              else {'name': job['input_name'],
                    'content_sha256': hashlib.sha256((job['content'] or '').encode()).hexdigest()})
    return {'source': source, 'request': job['request'], 'max_attempts': job['max_attempts']}


def _bounded_int(value, field: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ApiError(400, f'invalid_{field}')
    if not low <= value <= high:
        raise ApiError(400, f'{field}_out_of_range')
    return value


def build_config(request: ScanRequest) -> ScanConfig:
    policy = PublicPolicy(mode='all') if request.public else PublicPolicy(mode='none')
    return ScanConfig(scope=request.scope, workers=request.workers,
                      batch_size=request.batch_size, policy=policy)


def run_scan(request: ScanRequest, store_path: str):
    """The only place the API touches the network; same code path as the CLI."""
    store = SnapshotStore(Path(store_path))
    config = build_config(request)
    client = OsvClient(store, scope=config.scope, workers=config.workers,
                       batch_size=config.batch_size)
    return scan_input(request.content, request.name, store=store, config=config,
                      client=client, store_path=store_path)


class ScanService:
    def __init__(self, storage, *, runner=run_scan, store_path: str = 'data/osv-cache',
                 renderer=render_html, queue=None) -> None:
        self.storage = storage
        self.runner = runner
        self.store_path = store_path
        self.renderer = renderer
        self.queue = queue if queue is not None else JobQueue(storage)

    def submit(self, request: ScanRequest, idempotency_key: str | None = None):
        """Return ``(status_code, body)``; the body is always a scan summary."""
        request_sha = hashlib.sha256(
            json.dumps(request.canonical(), sort_keys=True, separators=(',', ':')).encode()
        ).hexdigest()

        if idempotency_key:
            replay = self.storage.lookup_key(idempotency_key)
            if replay is not None:
                if replay['request_sha256'] != request_sha:
                    raise ApiError(409, 'idempotency_conflict',
                                   'the same key was used for a different request')
                summary = self.storage.get(replay['scan_id'])
                if summary is not None:
                    summary['idempotent_replay'] = True
                    return 200, summary
                # Unreachable in practice: idempotency_keys.scan_id is a foreign
                # key with ON DELETE CASCADE, so a key cannot outlive its scan.
                # Kept as a fallback so a pruned table cannot return a bare None.

        report = self.runner(request, self.store_path)
        html = self.renderer(report)
        scan_id, created = self.storage.save(report, html=html,
                                             idempotency_key=idempotency_key,
                                             request_sha256=request_sha if idempotency_key else None)
        summary = self.storage.get(scan_id)
        if summary is None:
            raise ApiError(500, 'scan_not_persisted')
        summary['idempotent_replay'] = not created
        return (201 if created else 200), summary

    def report(self, scan_id: str, fmt: str):
        stored = self.storage.report(scan_id, fmt)
        if stored is None:
            raise ApiError(404, 'report_not_found')
        return stored[1] if fmt == 'html' else stored[0]

    # -- queued work (D2) -----------------------------------------------
    def submit_job(self, job: dict, idempotency_key: str | None = None):
        """Return ``(status_code, body)``: 202 when created, 200 on a replay.

        Nothing runs here. The 202 is only a promise once a worker exists, which
        is the difference between D1 (synchronous) and this path.
        """
        digest = request_digest(_job_digest_body(job))
        try:
            row, created = self.queue.enqueue(
                input_name=job['input_name'], content=job['content'], repo=job['repo'],
                request=job['request'], max_attempts=job['max_attempts'],
                idempotency_key=idempotency_key, digest=digest)
        except JobError as exc:
            if exc.code == 'idempotency_conflict':
                raise ApiError(409, exc.code, exc.detail) from None
            raise ApiError(400, exc.code, exc.detail) from None
        body = public_view(row)
        body['idempotent_replay'] = not created
        return (202 if created else 200), body

    def get_job(self, job_id: str) -> dict:
        row = self.queue.get(job_id)
        if row is None:
            raise ApiError(404, 'job_not_found')
        return public_view(row)

    def cancel_job(self, job_id: str) -> dict:
        row = self.queue.cancel(job_id)
        if row is None:
            raise ApiError(404, 'job_not_found')
        return public_view(row)

    # -- history (D3) ---------------------------------------------------
    def list_scans(self, **filters) -> dict:
        """One page of history; the storage layer owns the paging rules."""
        page = self.storage.list_scans(**filters)
        page['filters'] = {name: value for name, value in filters.items()
                           if name not in ('limit', 'cursor') and value is not None}
        return page

    def diff(self, scan_id: str, against: str | None = None) -> dict:
        """Compare a stored scan with an earlier one, defaulting to the same input.

        ``diff`` is None with a ``reason`` when there is nothing to compare: an
        empty diff would read as "nothing changed", which is a different claim.
        """
        current = self.storage.get(scan_id)
        if current is None:
            raise ApiError(404, 'scan_not_found')
        if against is not None and against == scan_id:
            raise ApiError(400, 'baseline_is_current')
        if against is not None and self.storage.get(against) is None:
            raise ApiError(404, 'baseline_not_found')

        baseline_id = against if against is not None else self.storage.previous_scan(scan_id)
        body = {'scan': current, 'baseline': None, 'diff': None, 'reason': None,
                'selection': 'explicit' if against is not None else 'previous'}
        if baseline_id is None:
            body['reason'] = 'no_previous_run'
            return body

        previous, latest = self.storage.payload(baseline_id), self.storage.payload(scan_id)
        if previous is None or latest is None:
            # Both ids came from rows that exist, and payload is NOT NULL; a
            # miss here is a real integrity fault, not a client error.
            raise ApiError(500, 'scan_payload_missing')
        try:
            body['diff'] = compare_views(baseline_from_payload(previous),
                                         baseline_from_payload(latest)).as_json()
        except BaselineError as exc:
            raise ApiError(422, exc.code) from None
        body['baseline'] = self.storage.get(baseline_id)
        return body


class ApiServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, service: ScanService):
        self.service = service
        super().__init__(address, ApiHandler)


class ApiHandler(BaseHTTPRequestHandler):
    server_version = 'sbom-scanner-api/' + VERSION
    protocol_version = 'HTTP/1.1'
    timeout = 30

    # -- dispatch -------------------------------------------------------
    def do_GET(self):
        self._dispatch('GET')

    def do_POST(self):
        self._dispatch('POST')

    def do_PUT(self):
        self._dispatch('PUT')

    def do_DELETE(self):
        self._dispatch('DELETE')

    def do_PATCH(self):
        self._dispatch('PATCH')

    def _dispatch(self, method: str):
        self.body_read = False  # a keep-alive connection can carry multiple requests
        try:
            if self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length', [])) > 1:
                self.close_connection = True
                self.body_read = True  # ambiguous framing, never drain by a disputed length
                raise ApiError(400, 'invalid_content_length')
            self._route(method)
        except ApiError as exc:
            self._error(exc)
        except ScanError as exc:
            status = 413 if getattr(exc, 'code', '') == 'input_too_large' else 422
            self._error(ApiError(status, getattr(exc, 'code', 'scan_failed')))
        except StorageError as exc:
            self._storage_error(exc)
        except Exception:  # never leak a traceback to the client
            traceback.print_exc()
            self._error(ApiError(500, 'internal_error'))

    def _route(self, method: str):
        parts = [part for part in urlsplit(self.path).path.split('/') if part]
        query = parse_qs(urlsplit(self.path).query)

        if parts == ['healthz']:
            if method != 'GET':
                raise ApiError(405, 'method_not_allowed', 'use GET', allow='GET')
            healthy = self.server.service.storage.health()
            return self._send_json(200 if healthy else 503,
                                   {'status': 'ok' if healthy else 'degraded',
                                    'database': healthy})

        if len(parts) == 2 and parts[:2] == ['v1', 'scans']:
            if method == 'GET':
                return self._list_scans(query)
            if method != 'POST':
                raise ApiError(405, 'method_not_allowed', 'use GET or POST', allow='GET, POST')
            return self._submit()

        if len(parts) == 2 and parts[:2] == ['v1', 'jobs']:
            if method != 'POST':
                raise ApiError(405, 'method_not_allowed', 'use POST', allow='POST')
            return self._submit_job()

        if len(parts) == 3 and parts[:2] == ['v1', 'jobs']:
            if method != 'GET':
                raise ApiError(405, 'method_not_allowed', 'use GET', allow='GET')
            self._send_json(200, self.server.service.get_job(parts[2]))
            return

        if len(parts) == 4 and parts[:2] == ['v1', 'jobs'] and parts[3] == 'cancel':
            if method != 'POST':
                raise ApiError(405, 'method_not_allowed', 'use POST', allow='POST')
            self._send_json(202, self.server.service.cancel_job(parts[2]))
            return

        if len(parts) == 3 and parts[:2] == ['v1', 'scans']:
            if method != 'GET':
                raise ApiError(405, 'method_not_allowed', 'use GET', allow='GET')
            return self._get(parts[2])

        if len(parts) == 4 and parts[:2] == ['v1', 'scans'] and parts[3] == 'diff':
            if method != 'GET':
                raise ApiError(405, 'method_not_allowed', 'use GET', allow='GET')
            against = (query.get('against') or [None])[0]
            if against is not None and not re.fullmatch(r'[0-9a-f]{64}', against):
                raise ApiError(400, 'invalid_against')
            self._send_json(200, self.server.service.diff(parts[2], against))
            return

        if len(parts) == 4 and parts[:2] == ['v1', 'scans'] and parts[3] == 'report':
            if method != 'GET':
                raise ApiError(405, 'method_not_allowed', 'use GET', allow='GET')
            fmt = (query.get('format') or ['json'])[0]
            if fmt not in ('json', 'html'):
                raise ApiError(400, 'invalid_format', 'format is json or html')
            return self._download(parts[2], fmt)

        raise ApiError(404, 'not_found')

    # -- endpoints ------------------------------------------------------
    def _submit(self):
        raw = self._read_body()
        request = parse_request(raw)
        key = self._idempotency_key()
        status, summary = self.server.service.submit(request, key)
        self._send_json(status, summary, extra={'Location': f'/v1/scans/{summary["id"]}'})

    def _submit_job(self):
        raw = self._read_body()
        job = parse_job_request(raw)
        key = self._idempotency_key()
        status, body = self.server.service.submit_job(job, key)
        self._send_json(status, body, extra={'Location': f'/v1/jobs/{body["id"]}'})

    def _idempotency_key(self) -> str | None:
        key = self.headers.get('Idempotency-Key')
        if key is None:
            return None
        key = key.strip()
        if not IDEMPOTENCY_KEY.match(key):
            raise ApiError(400, 'invalid_idempotency_key')
        return key or None

    def _get(self, scan_id: str):
        summary = self.server.service.storage.get(scan_id)
        if summary is None:
            raise ApiError(404, 'scan_not_found')
        self._send_json(200, summary)

    def _list_scans(self, query: dict):
        def single(name: str):
            values = query.get(name)
            return values[0] if values else None

        raw_limit = single('limit')
        if raw_limit is None:
            limit = 20
        else:
            try:
                limit = int(raw_limit)
            except ValueError:
                raise ApiError(400, 'invalid_limit') from None
        self._send_json(200, self.server.service.list_scans(
            limit=limit, cursor=single('cursor'), input_sha256=single('input_sha256'),
            status=single('status'), mode=single('mode'), scope=single('scope')))

    def _download(self, scan_id: str, fmt: str):
        if fmt == 'html':
            html = self.server.service.report(scan_id, 'html')
            body = html.encode('utf-8')
            self._send(200, body, 'text/html; charset=utf-8',
                       {'X-Content-Type-Options': 'nosniff'})
            return
        payload = self.server.service.report(scan_id, 'json')
        self._send_json(200, payload)

    # -- plumbing -------------------------------------------------------
    def _read_body(self) -> bytes:
        length = self.headers.get('Content-Length')
        if length is None:
            raise ApiError(411, 'length_required')
        try:
            size = int(length)
        except ValueError:
            raise ApiError(400, 'invalid_content_length') from None
        if size < 0:
            raise ApiError(400, 'invalid_content_length')
        if size > MAX_BODY_BYTES:
            raise ApiError(413, 'body_too_large')
        raw = self.rfile.read(size)
        if len(raw) != size:
            raise ApiError(400, 'truncated_body')
        self.body_read = True
        return raw

    def _send_json(self, status: int, body: dict, extra: dict | None = None):
        raw = json.dumps(body, ensure_ascii=False, sort_keys=True).encode('utf-8')
        self._send(status, raw, 'application/json; charset=utf-8', extra)

    def _drain_body(self):
        """Read and discard a body we are not going to parse.

        Closing while the client is still writing turns into a reset on Windows
        and can lose the response, so an early rejection drains first.
        """
        if getattr(self, 'body_read', False):
            return
        declared = self.headers.get('Content-Length')
        if not declared:
            return
        try:
            size = int(declared)
        except ValueError:
            return
        if size <= 0 or size > min(MAX_BODY_BYTES, 65536):
            return
        try:
            self.connection.settimeout(0.2)
            self.body_read = len(self.rfile.read(size)) == size
        except OSError:
            return
        finally:
            self.connection.settimeout(self.timeout)

    def _send(self, status: int, raw: bytes, content_type: str, extra: dict | None = None):
        self._drain_body()
        # If the body was too large to drain, the connection cannot be reused:
        # the next request would start inside the left-over bytes.
        if not getattr(self, 'body_read', False):
            if (self.headers.get('Content-Length') or '0') != '0':
                self.close_connection = True
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Cache-Control', 'no-store')
        if self.close_connection:
            self.send_header('Connection', 'close')
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(raw)
        if self.close_connection and not self.body_read:
            # Deliver the rejection before discarding a bounded amount of pending
            # input. Windows can otherwise reset the connection and lose the 413.
            try:
                self.wfile.flush()
                self.connection.shutdown(socket.SHUT_WR)
                self.connection.settimeout(0.2)
                self.rfile.read1(65536)
            except OSError:
                pass

    def _error(self, exc: ApiError):
        extra = {'Allow': exc.allow} if exc.allow else None
        self._send_json(exc.status, {'error': {'code': exc.code, 'message': exc.message}},
                        extra=extra)

    def _storage_error(self, exc: StorageError):
        if exc.code == 'idempotency_conflict':
            self._error(ApiError(409, exc.code, 'the same key was used for a different request'))
            return
        if exc.code.startswith('database_'):
            self._error(ApiError(503, exc.code, 'storage is not available'))
            return
        if exc.code in ('invalid_cursor', 'invalid_limit', 'invalid_status',
                        'invalid_mode', 'invalid_scope', 'invalid_input_sha256'):
            self._error(ApiError(400, exc.code))
            return
        self._error(ApiError(500, exc.code))

    def log_message(self, fmt, *args):
        sys.stderr.write('%s %s\n' % (self.address_string(), fmt % args))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog='sbom-scanner-api',
                                     description='local API over the scanner and PostgreSQL')
    parser.add_argument('--dsn', help='PostgreSQL DSN (default: SBOM_DSN or POSTGRES_* env)')
    parser.add_argument('--host', default='127.0.0.1', help='bind address (loopback only by default)')
    parser.add_argument('--port', type=int, default=DEFAULT_PORT, help='bind port')
    parser.add_argument('--store', default='data/osv-cache', help='evidence directory')
    parser.add_argument('--no-migrate', action='store_true', help='skip the startup migration')
    args = parser.parse_args(argv)

    try:
        storage = Storage(args.dsn)
    except StorageError as exc:
        print(f'error: {exc.code}', file=sys.stderr)
        return 2

    if not args.no_migrate:
        try:
            applied = storage.migrate()
        except StorageError as exc:
            print(f'error: {exc.code}', file=sys.stderr)
            return 2
        print('migrations: ' + (', '.join(applied) if applied else 'up to date'))

    service = ScanService(storage, store_path=args.store)
    try:
        server = ApiServer((args.host, args.port), service)
    except OSError as exc:
        print(f'error: bind: {exc.strerror or exc}', file=sys.stderr)
        return 2
    print(f'listening on http://{args.host}:{server.server_port}')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
