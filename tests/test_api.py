"""D1 API contract: status codes, error codes, idempotent retries, downloads.

No database and no network here. The storage layer is a stub with the same
method signatures, and the scan runner is a lambda, so these tests are about
the HTTP contract only. The database itself is covered in test_storage.
"""

from http.client import HTTPConnection
import hashlib
import io
import json
import socket
import threading
import unittest
from pathlib import Path
from unittest import mock

from sbom_scanner import api, scanner, storage
from sbom_scanner.scanner import ScanError
from sbom_scanner.storage import StorageError
from test_storage import FakeReport, scan_id


class StubStorage:
    """Same shape as storage.Storage; no PostgreSQL, no I/O."""

    def __init__(self, *, fail: str | None = None) -> None:
        self.rows = {}
        self.keys = {}
        self.fail = fail

    def _maybe_fail(self, where: str):
        if self.fail == where:
            raise StorageError('database_unreachable')

    def health(self) -> bool:
        return self.fail != 'health'

    def lookup_key(self, key):
        self._maybe_fail('lookup')
        return self.keys.get(key)

    def save(self, report, *, html=None, idempotency_key=None, request_sha256=None):
        self._maybe_fail('save')
        payload = report.payload()
        sid = payload['scan']['id']
        if idempotency_key and idempotency_key in self.keys:
            held = self.keys[idempotency_key]
            if held['request_sha256'] != request_sha256:
                raise StorageError('idempotency_conflict')
            return held['scan_id'], False
        created = sid not in self.rows
        self.rows.setdefault(sid, {
            'id': sid, 'status': 'complete', 'exit_code': 1,
            'counts': payload['summary'], 'coverage': payload['coverage']['status'],
            'payload': payload, 'html': html,
            'input': payload['input'], 'mode': payload['scan']['mode'],
            'scope': payload['scan']['config']['scope'],
            'verdict_digest': payload['scan']['verdict_digest'],
            'created_at': '2026-12-13T00:00:00Z',
            'generated_at': payload['scan'].get('generated_at', '2026-12-13T00:00:00Z'),
            'tool': payload['scan'].get('tool'), 'manifest': None, 'store': None,
            'public': payload['scan'].get('config', {}).get('public', {'mode': None, 'packages': []}),
        })
        if idempotency_key:
            self.keys[idempotency_key] = {'scan_id': sid, 'request_sha256': request_sha256}
        return sid, created

    def get(self, sid):
        self._maybe_fail('get')
        row = self.rows.get(sid)
        if row is None:
            return None
        return {k: row[k] for k in ('id', 'created_at', 'input', 'mode', 'scope', 'status',
                                    'exit_code', 'counts', 'coverage', 'verdict_digest')}

    def report(self, sid, fmt='json'):
        self._maybe_fail('report')
        row = self.rows.get(sid)
        if row is None:
            return None
        if fmt == 'html':
            return (row['payload'], row['html']) if row['html'] else None
        return row['payload'], row['html']

    # -- history, with the storage module's own paging rules -------------
    def put(self, payload: dict, *, created_at: str | None = None) -> str:
        """Insert a stored payload without going through a scan."""
        sid = payload['scan']['id']
        self.rows[sid] = {
            'id': sid,
            'created_at': created_at or f'2026-12-13T00:00:{len(self.rows):02d}Z',
            'input': payload['input'], 'mode': payload['scan']['mode'],
            'scope': payload['scan']['config']['scope'],
            'status': 'incomplete' if payload['coverage']['status'] == 'partial' else 'complete',
            'exit_code': storage.exit_code_for(payload), 'counts': payload['summary'],
            'coverage': payload['coverage']['status'],
            'verdict_digest': payload['scan']['verdict_digest'],
            'generated_at': payload['scan']['generated_at'],
            'tool': payload['scan'].get('tool'),
            'public': payload['scan'].get('config', {}).get('public', {}),
            'manifest': payload.get('evidence', {}).get('manifest'),
            'store': payload.get('evidence', {}).get('store'),
            'payload': payload, 'html': '<!DOCTYPE html>',
        }
        return sid

    def payload(self, sid):
        row = self.rows.get(sid)
        return None if row is None else row['payload']

    def _select(self, *, input_sha256=None, status=None, mode=None, scope=None):
        rows = []
        for row in self.rows.values():
            if input_sha256 is not None and row['input']['sha256'] != input_sha256:
                continue
            if status is not None and row['coverage'] != status:
                continue
            if mode is not None and row['mode'] != mode:
                continue
            if scope is not None and row['scope'] != scope:
                continue
            rows.append(row)
        rows.sort(key=lambda row: (row['created_at'], row['id']), reverse=True)
        return rows

    def list_scans(self, *, limit=20, cursor=None, input_sha256=None, status=None,
                   mode=None, scope=None):
        self._maybe_fail('list')
        if (not isinstance(limit, int) or isinstance(limit, bool)
                or not 1 <= limit <= storage.MAX_PAGE):
            raise StorageError('invalid_limit')
        if status is not None and status not in storage.LIST_FIELDS:
            raise StorageError('invalid_status')
        if mode is not None and mode not in storage.LIST_MODES:
            raise StorageError('invalid_mode')
        if scope is not None and scope not in ('version', 'package'):
            raise StorageError('invalid_scope')
        if input_sha256 is not None and storage.SHA256_HEX.match(input_sha256) is None:
            raise StorageError('invalid_input_sha256')
        rows = self._select(input_sha256=input_sha256, status=status, mode=mode, scope=scope)
        if cursor is not None:
            moment, last = storage.decode_cursor(cursor)
            rows = [row for row in rows if (row['created_at'], row['id']) < (moment, last)]
        page = rows[:limit]
        return {'scans': [self._summary(row) for row in page],
                'next_cursor': storage.encode_cursor(page[-1]['created_at'], page[-1]['id'])
                               if len(rows) > limit else None,
                'limit': limit}

    def previous_scan(self, sid):
        self._maybe_fail('previous')
        row = self.rows.get(sid)
        if row is None:
            return None
        older = [other for other in self._select(input_sha256=row['input']['sha256'])
                 if (other['created_at'], other['id']) < (row['created_at'], row['id'])]
        return older[0]['id'] if older else None

    @staticmethod
    def _summary(row):
        return {name: row[name] for name in
                ('id', 'created_at', 'generated_at', 'tool', 'input', 'mode', 'scope',
                 'public', 'status', 'exit_code', 'counts', 'coverage', 'verdict_digest',
                 'manifest', 'store')}


def body(name='package-lock.json', content='{"lockfileVersion": 3}', **overrides):
    payload = {'name': name, 'content': content}
    payload.update(overrides)
    return json.dumps(payload).encode()


def stored_component(key, name, version, assessments=(), *, status='complete',
                     lookup_scope='version'):
    return {'key': key, 'ecosystem': key.split(':')[0], 'name': name, 'version': version,
            'lookup': {'status': status, 'scope': lookup_scope, 'notes': [], 'diagnostics': []},
            'occurrences': [],
            'assessments': [{'advisory': advisory, 'verdict': verdict, 'reason': reason,
                             'fixed': [], 'evidence': [], 'snapshot': 'e' * 64}
                            for advisory, verdict, reason in assessments]}


def stored_payload(sid, components=(), *, input_sha='a' * 64, generated='2026-12-13T00:00:00Z',
                   digest=None, scope='version', coverage='complete', mode='online',
                   name='package-lock.json'):
    affected = sum(1 for item in components for entry in item['assessments']
                   if entry['verdict'] == 'affected')
    return {
        'schema': 'sbom.scan/v1',
        'scan': {'id': sid, 'verdict_digest': digest or hashlib.sha256(sid.encode()).hexdigest(),
                 'generated_at': generated, 'tool': scanner.TOOL, 'mode': mode,
                 'config': {'scope': scope, 'workers': 8, 'batch_size': 100,
                            'public': {'mode': 'none', 'packages': []}}},
        'input': {'name': name, 'sha256': input_sha, 'bytes': 32},
        'coverage': {'status': coverage, 'parse': coverage,
                     'parse_diagnostics': [], 'reasons': []},
        'summary': {'components': len(components), 'occurrences': len(components),
                    'affected': affected, 'unknown': 0},
        'components': list(components),
        'evidence': {'manifest': 'd' * 64, 'store': 'data/osv-cache'},
        'baseline': None,
    }


class ApiTestBase(unittest.TestCase):
    runner = staticmethod(lambda request, store_path: FakeReport(scan_id(request.content)))

    def setUp(self):
        self.storage = StubStorage()
        self.service = api.ScanService(self.storage, runner=type(self).runner,
                                       renderer=lambda report: '<html>stub</html>')
        self.server = api.ApiServer(('127.0.0.1', 0), self.service)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_port
        self._quiet = mock.patch.object(api.ApiHandler, 'log_message', lambda *a, **k: None)
        self._quiet.start()

    def tearDown(self):
        self._quiet.stop()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)

    def call(self, method, path, payload=None, headers=None):
        conn = HTTPConnection('127.0.0.1', self.port, timeout=15)
        try:
            conn.request(method, path, body=payload, headers=headers or {})
            response = conn.getresponse()
            raw = response.read()
            return response.status, dict(response.getheaders()), raw
        finally:
            conn.close()

    def json_call(self, method, path, payload=None, headers=None):
        status, headers, raw = self.call(method, path, payload, headers)
        return status, headers, json.loads(raw.decode('utf-8'))


class HealthTests(ApiTestBase):
    def test_health_reports_the_database(self):
        status, _, payload = self.json_call('GET', '/healthz')
        self.assertEqual(status, 200)
        self.assertEqual(payload, {'status': 'ok', 'database': True})

    def test_health_is_green_only_when_storage_answers(self):
        self.storage.fail = 'health'
        status, _, payload = self.json_call('GET', '/healthz')
        self.assertEqual(status, 503)
        self.assertEqual(payload['status'], 'degraded')

    def test_health_rejects_post(self):
        status, headers, payload = self.json_call('POST', '/healthz', b'{}')
        self.assertEqual(status, 405)
        self.assertEqual(headers['Allow'], 'GET')
        self.assertEqual(payload['error']['code'], 'method_not_allowed')


class SubmitTests(ApiTestBase):
    def test_submit_returns_201_with_location(self):
        status, headers, payload = self.json_call('POST', '/v1/scans', body())
        self.assertEqual(status, 201)
        self.assertEqual(headers['Location'], f'/v1/scans/{payload["id"]}')
        self.assertEqual(payload['status'], 'complete')
        self.assertEqual(payload['exit_code'], 1)
        self.assertFalse(payload['idempotent_replay'])

    def test_submit_passes_the_request_through_to_the_config(self):
        seen = {}

        def runner(request, store_path):
            seen.update(request.canonical())
            seen['public'] = request.public
            return FakeReport(scan_id(request.content))

        self.service.runner = runner
        status, _, _ = self.json_call('POST', '/v1/scans',
                                      body(scope='package', workers=2, batch_size=50, public=True))
        self.assertEqual(status, 201)
        self.assertEqual(seen['scope'], 'package')
        self.assertEqual(seen['workers'], 2)
        self.assertEqual(seen['batch_size'], 50)
        self.assertTrue(seen['public'])

    def test_submit_validates_the_body(self):
        cases = [
            (b'{', 'invalid_json'),
            (json.dumps({'name': 'x'}).encode(), 'missing_content'),
            (json.dumps({'content': 'x'}).encode(), 'missing_name'),
            (body(name='../etc/passwd'), 'invalid_name'),
            (body(name='a/b.json'), 'invalid_name'),
            (body(scope='all'), 'invalid_scope'),
            (body(workers=0), 'workers_out_of_range'),
            (body(workers=999), 'workers_out_of_range'),
            (body(batch_size=1001), 'batch_size_out_of_range'),
            (body(workers='8'), 'invalid_workers'),
            (body(public='yes'), 'invalid_public_flag'),
        ]
        for payload, code in cases:
            with self.subTest(code=code, payload=payload[:40]):
                status, _, answer = self.json_call('POST', '/v1/scans', payload)
                self.assertEqual(status, 400)
                self.assertEqual(answer['error']['code'], code)

    def test_oversized_body_is_refused_before_reading_it(self):
        with mock.patch.object(api, 'MAX_BODY_BYTES', 16):
            status, _, payload = self.json_call('POST', '/v1/scans', body())
        self.assertEqual(status, 413)
        self.assertEqual(payload['error']['code'], 'body_too_large')

    def test_oversized_declaration_does_not_wait_for_body(self):
        conn = HTTPConnection('127.0.0.1', self.port, timeout=3)
        try:
            conn.putrequest('POST', '/v1/scans')
            conn.putheader('Content-Length', str(api.MAX_BODY_BYTES + 1))
            conn.endheaders()
            response = conn.getresponse()
            self.assertEqual(response.status, 413)
            self.assertEqual(response.getheader('Connection'), 'close')
            self.assertEqual(json.loads(response.read())['error']['code'], 'body_too_large')
        finally:
            conn.close()

    def test_ambiguous_lengths_are_rejected(self):
        conn = HTTPConnection('127.0.0.1', self.port, timeout=3)
        try:
            conn.putrequest('POST', '/v1/scans')
            conn.putheader('Content-Length', '3')
            conn.putheader('Content-Length', '5')
            conn.endheaders()
            response = conn.getresponse()
            self.assertEqual(response.status, 400)
            self.assertEqual(response.getheader('Connection'), 'close')
            self.assertEqual(json.loads(response.read())['error']['code'], 'invalid_content_length')
        finally:
            conn.close()

    def test_missing_content_length_is_411(self):
        conn = HTTPConnection('127.0.0.1', self.port, timeout=15)
        try:
            conn.putrequest('POST', '/v1/scans', skip_accept_encoding=True)
            conn.putheader('Content-Type', 'application/json')
            conn.endheaders()
            response = conn.getresponse()
            raw = response.read()
        finally:
            conn.close()
        self.assertEqual(response.status, 411)
        self.assertEqual(json.loads(raw)['error']['code'], 'length_required')

    def test_scan_failure_is_422_and_stores_nothing(self):
        def runner(request, store_path):
            raise ScanError('unreadable_input')

        self.service.runner = runner
        status, _, payload = self.json_call('POST', '/v1/scans', body())
        self.assertEqual(status, 422)
        self.assertEqual(payload['error']['code'], 'unreadable_input')
        self.assertEqual(self.storage.rows, {})

    def test_storage_outage_is_503(self):
        self.storage.fail = 'save'
        status, _, payload = self.json_call('POST', '/v1/scans', body())
        self.assertEqual(status, 503)
        self.assertEqual(payload['error']['code'], 'database_unreachable')

    def test_unknown_path_and_wrong_method(self):
        status, _, payload = self.json_call('GET', '/v1/nope')
        self.assertEqual(status, 404)
        self.assertEqual(payload['error']['code'], 'not_found')

        status, headers, payload = self.json_call('DELETE', '/v1/scans')
        self.assertEqual(status, 405)
        self.assertEqual(headers['Allow'], 'GET, POST')

    def test_read_only_endpoints_reject_writes(self):
        sid = self.json_call('POST', '/v1/scans', body())[2]['id']
        for path in (f'/v1/scans/{sid}', f'/v1/scans/{sid}/report'):
            with self.subTest(path=path):
                status, headers, payload = self.json_call('POST', path, b'{}')
                self.assertEqual(status, 405)
                self.assertEqual(headers['Allow'], 'GET')
                self.assertEqual(payload['error']['code'], 'method_not_allowed')

    def test_verbs_without_a_handler_still_get_a_json_answer(self):
        for method in ('PUT', 'PATCH'):
            with self.subTest(method=method):
                status, _, payload = self.json_call(method, '/v1/scans', b'{}')
                self.assertEqual(status, 405)
                self.assertEqual(payload['error']['code'], 'method_not_allowed')

    def test_broken_content_length_is_a_400(self):
        for declared, code in (('abc', 'invalid_content_length'), ('-1', 'invalid_content_length')):
            with self.subTest(declared=declared):
                conn = HTTPConnection('127.0.0.1', self.port, timeout=15)
                try:
                    conn.putrequest('POST', '/v1/scans', skip_accept_encoding=True)
                    conn.putheader('Content-Length', declared)
                    conn.endheaders()
                    raw = conn.getresponse().read()
                finally:
                    conn.close()
                self.assertEqual(json.loads(raw)['error']['code'], code)

    def test_a_truncated_body_is_refused_not_scanned(self):
        conn = HTTPConnection('127.0.0.1', self.port, timeout=15)
        try:
            conn.putrequest('POST', '/v1/scans', skip_accept_encoding=True)
            conn.putheader('Content-Type', 'application/json')
            conn.putheader('Content-Length', '500')
            conn.endheaders()
            conn.send(b'{"name":')
            conn.sock.shutdown(socket.SHUT_WR)
            response = conn.getresponse()
            raw = response.read()
        finally:
            conn.close()
        self.assertEqual(response.status, 400)
        self.assertEqual(json.loads(raw)['error']['code'], 'truncated_body')
        self.assertEqual(self.storage.rows, {})

    def test_an_unexpected_failure_is_a_500_without_a_traceback(self):
        def runner(request, store_path):
            raise RuntimeError('boom')

        self.service.runner = runner
        with mock.patch.object(api.traceback, 'print_exc'):
            status, _, payload = self.json_call('POST', '/v1/scans', body())
        self.assertEqual(status, 500)
        self.assertEqual(payload['error']['code'], 'internal_error')
        self.assertNotIn('boom', json.dumps(payload))

    def test_a_row_that_vanishes_after_write_is_a_500(self):
        original = self.storage.save

        def save_then_lose(report, **kwargs):
            original(report, **kwargs)
            self.storage.rows.clear()
            return report.payload()['scan']['id'], True

        self.storage.save = save_then_lose
        status, _, payload = self.json_call('POST', '/v1/scans', body())
        self.assertEqual(status, 500)
        self.assertEqual(payload['error']['code'], 'scan_not_persisted')

    def test_a_key_claimed_by_a_racing_request_is_a_409(self):
        def lose_the_race(report, **kwargs):
            raise StorageError('idempotency_conflict')

        self.storage.save = lose_the_race
        status, _, payload = self.json_call('POST', '/v1/scans', body(),
                                            {'Idempotency-Key': 'race-1'})
        self.assertEqual(status, 409)
        self.assertEqual(payload['error']['code'], 'idempotency_conflict')

    def test_an_unclassified_storage_error_is_a_500(self):
        def unknown(report, **kwargs):
            raise StorageError('something_else')

        self.storage.save = unknown
        status, _, payload = self.json_call('POST', '/v1/scans', body())
        self.assertEqual(status, 500)
        self.assertEqual(payload['error']['code'], 'something_else')


class IdempotencyTests(ApiTestBase):
    def test_retry_with_the_same_key_and_body_returns_the_first_scan(self):
        first = self.json_call('POST', '/v1/scans', body(), {'Idempotency-Key': 'abc-1'})
        second = self.json_call('POST', '/v1/scans', body(), {'Idempotency-Key': 'abc-1'})
        self.assertEqual(first[0], 201)
        self.assertEqual(second[0], 200)
        self.assertEqual(second[2]['id'], first[2]['id'])
        self.assertTrue(second[2]['idempotent_replay'])
        self.assertEqual(len(self.storage.rows), 1)

    def test_same_key_with_a_different_body_is_a_conflict(self):
        self.json_call('POST', '/v1/scans', body(content='one'), {'Idempotency-Key': 'abc-2'})
        status, _, payload = self.json_call('POST', '/v1/scans', body(content='two'),
                                            {'Idempotency-Key': 'abc-2'})
        self.assertEqual(status, 409)
        self.assertEqual(payload['error']['code'], 'idempotency_conflict')

    def test_malformed_key_is_refused(self):
        status, _, payload = self.json_call('POST', '/v1/scans', body(),
                                            {'Idempotency-Key': 'x' * 200})
        self.assertEqual(status, 400)
        self.assertEqual(payload['error']['code'], 'invalid_idempotency_key')

    def test_scan_with_same_id_is_not_duplicated_without_a_key(self):
        first = self.json_call('POST', '/v1/scans', body(content='same'))
        second = self.json_call('POST', '/v1/scans', body(content='same'))
        self.assertEqual(first[2]['id'], second[2]['id'])
        self.assertEqual(second[0], 200)
        self.assertEqual(len(self.storage.rows), 1)


class ReadAndDownloadTests(ApiTestBase):
    def setUp(self):
        super().setUp()
        self.status, _, self.created = self.json_call('POST', '/v1/scans', body())
        self.sid = self.created['id']

    def test_get_returns_the_summary(self):
        status, _, payload = self.json_call('GET', f'/v1/scans/{self.sid}')
        self.assertEqual(status, 200)
        self.assertEqual(payload['id'], self.sid)
        self.assertEqual(payload['input']['name'], 'package-lock.json')

    def test_get_unknown_id_is_404(self):
        status, _, payload = self.json_call('GET', '/v1/scans/' + 'f' * 64)
        self.assertEqual(status, 404)
        self.assertEqual(payload['error']['code'], 'scan_not_found')

    def test_a_malformed_id_is_404_not_a_server_error(self):
        for bad in ('not-a-uuid', '..%2F..%2Fetc', '0' * 12):
            with self.subTest(bad=bad):
                status, _, payload = self.json_call('GET', f'/v1/scans/{bad}')
                self.assertEqual(status, 404)
                self.assertEqual(payload['error']['code'], 'scan_not_found')

    def test_download_json_returns_the_payload(self):
        status, headers, payload = self.json_call('GET', f'/v1/scans/{self.sid}/report')
        self.assertEqual(status, 200)
        self.assertIn('application/json', headers['Content-Type'])
        self.assertEqual(payload['scan']['id'], self.sid)

    def test_download_html_is_served_as_text_and_not_sniffed(self):
        status, headers, raw = self.call('GET', f'/v1/scans/{self.sid}/report?format=html')
        self.assertEqual(status, 200)
        self.assertIn('text/html', headers['Content-Type'])
        self.assertEqual(headers['X-Content-Type-Options'], 'nosniff')
        self.assertEqual(raw, b'<html>stub</html>')

    def test_download_rejects_unknown_format(self):
        status, _, payload = self.json_call('GET', f'/v1/scans/{self.sid}/report?format=pdf')
        self.assertEqual(status, 400)
        self.assertEqual(payload['error']['code'], 'invalid_format')

    def test_download_missing_html_is_404(self):
        self.storage.rows[self.sid]['html'] = None
        status, _, payload = self.json_call('GET', f'/v1/scans/{self.sid}/report?format=html')
        self.assertEqual(status, 404)
        self.assertEqual(payload['error']['code'], 'report_not_found')

    def test_report_of_unknown_scan_is_404(self):
        status, _, payload = self.json_call('GET', '/v1/scans/' + 'e' * 64 + '/report')
        self.assertEqual(status, 404)

    def test_read_outage_is_503(self):
        self.storage.fail = 'report'
        status, _, payload = self.json_call('GET', f'/v1/scans/{self.sid}/report')
        self.assertEqual(status, 503)
        self.assertEqual(payload['error']['code'], 'database_unreachable')


class StubJobQueue:
    """The queue the API sees: enqueue/get/cancel, no PostgreSQL, no leases."""

    def __init__(self) -> None:
        self.jobs = {}
        self.keys = {}
        self.counter = 0

    def _row(self, body, job_id, *, state='queued'):
        return {
            'id': job_id, 'state': state, 'created_at': None, 'updated_at': None,
            'input_name': body['input_name'], 'source': 'repo' if body['repo'] else 'content',
            'repo': body['repo'], 'request': body['request'], 'attempts': 0,
            'max_attempts': body['max_attempts'], 'available_at': None,
            'lease_owner': None, 'lease_token': 0, 'lease_expires_at': None,
            'heartbeat_at': None, 'scan_id': None, 'error': None,
            'cancel_requested': False, 'content': body['content'],
        }

    def enqueue(self, *, input_name, content, repo, request, max_attempts,
                idempotency_key=None, digest=None):
        if idempotency_key and idempotency_key in self.keys:
            held = self.keys[idempotency_key]
            if held['digest'] != digest:
                raise api.JobError('idempotency_conflict', 'different request')
            return self._row(held['body'], held['id'], state=held['state']), False
        self.counter += 1
        job_id = f'{self.counter:032x}'
        body = {'input_name': input_name, 'content': content, 'repo': repo,
                'request': request, 'max_attempts': max_attempts}
        row = self._row(body, job_id)
        self.jobs[job_id] = row
        if idempotency_key:
            self.keys[idempotency_key] = {'digest': digest, 'id': job_id, 'body': body,
                                          'state': 'queued'}
        return row, True

    def get(self, job_id):
        return self.jobs.get(job_id)

    def cancel(self, job_id):
        row = self.jobs.get(job_id)
        if row is None:
            return None
        row['cancel_requested'] = True
        if row['state'] == 'queued':
            row['state'] = 'cancelled'
        self.jobs[job_id]['state'] = row['state']
        return row


class JobEndpointTests(ApiTestBase):
    def setUp(self):
        super().setUp()
        self.queue = StubJobQueue()
        self.service.queue = self.queue

    def job(self, **overrides):
        payload = {'name': 'package-lock.json', 'content': '{"lockfileVersion": 3}'}
        payload.update(overrides)
        return json.dumps(payload).encode()

    def test_submit_answers_202_with_a_pollable_id(self):
        status, headers, payload = self.json_call('POST', '/v1/jobs', self.job())
        self.assertEqual(status, 202)
        self.assertEqual(headers['Location'], f'/v1/jobs/{payload["id"]}')
        self.assertEqual(payload['state'], 'queued')
        self.assertEqual(payload['max_attempts'], 3)
        self.assertNotIn('content', payload, 'the lockfile body is not echoed back')
        self.assertNotIn('lease_token', payload)

    def test_the_default_deny_policy_survives_into_the_queue(self):
        _, _, payload = self.json_call('POST', '/v1/jobs', self.job())
        self.assertEqual(payload['request']['public'], False)

    def test_a_replayed_key_returns_the_same_job_with_200(self):
        first = self.json_call('POST', '/v1/jobs', self.job(), {'Idempotency-Key': 'j-1'})
        second = self.json_call('POST', '/v1/jobs', self.job(), {'Idempotency-Key': 'j-1'})
        self.assertEqual(first[0], 202)
        self.assertEqual(second[0], 200)
        self.assertEqual(second[2]['id'], first[2]['id'])
        self.assertTrue(second[2]['idempotent_replay'])
        self.assertEqual(len(self.queue.jobs), 1)

    def test_the_same_key_with_a_different_body_is_a_conflict(self):
        self.json_call('POST', '/v1/jobs', self.job(content='one'), {'Idempotency-Key': 'j-2'})
        status, _, payload = self.json_call('POST', '/v1/jobs', self.job(content='two'),
                                            {'Idempotency-Key': 'j-2'})
        self.assertEqual(status, 409)
        self.assertEqual(payload['error']['code'], 'idempotency_conflict')

    def test_a_repository_source_is_queued_without_a_body(self):
        payload = json.dumps({'repo': {'url': 'https://example.com/a/b.git', 'ref': 'main',
                                      'path': 'web/package-lock.json'}}).encode()
        status, _, answer = self.json_call('POST', '/v1/jobs', payload)
        self.assertEqual(status, 202)
        self.assertEqual(answer['source'], 'repo')
        self.assertEqual(answer['input_name'], 'package-lock.json')
        self.assertEqual(answer['request']['public'], False)

    def test_repositories_outside_http_and_file_are_refused(self):
        payload = json.dumps({'repo': {'url': 'ssh://git@example.com/a/b.git'}}).encode()
        status, _, answer = self.json_call('POST', '/v1/jobs', payload)
        self.assertEqual(status, 400)
        self.assertEqual(answer['error']['code'], 'git_url_unsupported')

    def test_bad_job_options_are_refused(self):
        cases = [
            (self.job(timeout_seconds=0), 'timeout_seconds_out_of_range'),
            (self.job(max_attempts=0), 'max_attempts_out_of_range'),
            (self.job(max_attempts=11), 'max_attempts_out_of_range'),
            (json.dumps({'repo': {'url': ''}}).encode(), 'missing_repo_url'),
            (json.dumps({'repo': 'https://x/y'}).encode(), 'invalid_repo'),
            (json.dumps({'repo': {'url': 'https://x/y', 'path': ''}}).encode(), 'invalid_repo_path'),
        ]
        for payload, code in cases:
            with self.subTest(code=code):
                status, _, answer = self.json_call('POST', '/v1/jobs', payload)
                self.assertEqual(status, 400)
                self.assertEqual(answer['error']['code'], code)

    def test_polling_a_job_reports_its_state(self):
        _, _, created = self.json_call('POST', '/v1/jobs', self.job())
        status, _, payload = self.json_call('GET', f'/v1/jobs/{created["id"]}')
        self.assertEqual(status, 200)
        self.assertEqual(payload['state'], 'queued')
        self.assertNotIn('lease_owner', payload)

    def test_polling_an_unknown_job_is_404(self):
        status, _, payload = self.json_call('GET', '/v1/jobs/' + '0' * 32)
        self.assertEqual(status, 404)
        self.assertEqual(payload['error']['code'], 'job_not_found')

    def test_cancelling_a_queued_job_takes_effect_immediately(self):
        _, _, created = self.json_call('POST', '/v1/jobs', self.job())
        status, _, payload = self.json_call('POST', f'/v1/jobs/{created["id"]}/cancel', b'{}')
        self.assertEqual(status, 202)
        self.assertEqual(payload['state'], 'cancelled')
        self.assertTrue(payload['cancel_requested'])

    def test_cancelling_an_unknown_job_is_404(self):
        status, _, payload = self.json_call('POST', '/v1/jobs/' + '1' * 32 + '/cancel', b'{}')
        self.assertEqual(status, 404)

    def test_job_endpoints_declare_their_method(self):
        status, headers, payload = self.json_call('GET', '/v1/jobs')
        self.assertEqual(status, 405)
        self.assertEqual(headers['Allow'], 'POST')
        status, headers, _ = self.json_call('DELETE', f'/v1/jobs/{"a" * 32}')
        self.assertEqual(status, 405)
        self.assertEqual(headers['Allow'], 'GET')
        status, headers, _ = self.json_call('GET', f'/v1/jobs/{"a" * 32}/cancel')
        self.assertEqual(status, 405)
        self.assertEqual(headers['Allow'], 'POST')


class RequestParsingTests(unittest.TestCase):
    def test_canonical_hash_ignores_formatting_but_not_content(self):
        one = api.parse_request(body(content='abc'))
        same = api.parse_request(body(content='abc'))
        other = api.parse_request(body(content='abd'))
        self.assertEqual(one.canonical(), same.canonical())
        self.assertNotEqual(one.canonical()['content_sha256'],
                            other.canonical()['content_sha256'])

    def test_non_utf8_body_is_refused(self):
        with self.assertRaises(api.ApiError) as caught:
            api.parse_request(b'\xff\xfe{')
        self.assertEqual((caught.exception.status, caught.exception.code), (400, 'body_not_utf8'))

    def test_defaults_match_the_cli(self):
        request = api.parse_request(body())
        self.assertEqual((request.scope, request.workers, request.batch_size, request.public),
                         ('version', 8, 100, False))

    def test_a_body_that_is_not_an_object_is_refused(self):
        for raw in (b'[]', b'"text"', b'null', b'3'):
            with self.subTest(raw=raw):
                with self.assertRaises(api.ApiError) as caught:
                    api.parse_request(raw)
                self.assertEqual((caught.exception.status, caught.exception.code),
                                 (400, 'invalid_body'))

    def test_size_limits_are_enforced_before_parsing(self):
        with mock.patch.object(api, 'MAX_BODY_BYTES', 16):
            with self.assertRaises(api.ApiError) as caught:
                api.parse_request(body())
        self.assertEqual((caught.exception.status, caught.exception.code), (413, 'body_too_large'))

        with mock.patch.object(api, 'MAX_CONTENT_BYTES', 4):
            with self.assertRaises(api.ApiError) as caught:
                api.parse_request(body(content='0123456789'))
        self.assertEqual((caught.exception.status, caught.exception.code), (413, 'content_too_large'))

    def test_public_policy_stays_deny_by_default(self):
        denied = api.build_config(api.parse_request(body()))
        allowed = api.build_config(api.parse_request(body(public=True)))
        self.assertEqual(denied.policy.mode, 'none')
        self.assertEqual(allowed.policy.mode, 'all')

    def test_run_scan_wires_request_into_the_same_client_the_cli_uses(self):
        seen = {}
        fake_client = mock.Mock(name='client')

        def fake_scan(content, name, **kwargs):
            seen['content'] = content
            seen['name'] = name
            seen.update(kwargs)
            return 'report'

        with mock.patch.object(api, 'SnapshotStore') as store_cls, \
                mock.patch.object(api, 'OsvClient', return_value=fake_client) as client_cls, \
                mock.patch.object(api, 'scan_input', side_effect=fake_scan):
            result = api.run_scan(api.parse_request(
                body(scope='package', workers=3, batch_size=7, public=True)), 'data/cache')

        self.assertEqual(result, 'report')
        store_cls.assert_called_once_with(Path('data/cache'))
        self.assertEqual(client_cls.call_args.kwargs,
                         {'scope': 'package', 'workers': 3, 'batch_size': 7})
        self.assertEqual(seen['content'], '{"lockfileVersion": 3}')
        self.assertEqual(seen['config'].policy.mode, 'all')
        self.assertEqual(seen['store_path'], 'data/cache')
        self.assertIs(seen['store'], store_cls.return_value)


class ProcessTests(unittest.TestCase):
    """Startup failures must be exit codes, not tracebacks."""

    def test_missing_driver_is_exit_2(self):
        with mock.patch.object(api, 'Storage', side_effect=StorageError('driver_missing')), \
                mock.patch('sys.stderr', new_callable=io.StringIO) as err:
            self.assertEqual(api.main(['--no-migrate']), 2)
        self.assertIn('driver_missing', err.getvalue())

    def test_migration_failure_is_exit_2(self):
        broken = mock.Mock()
        broken.migrate.side_effect = StorageError('migration_checksum_mismatch')
        with mock.patch.object(api, 'Storage', return_value=broken), \
                mock.patch('sys.stderr', new_callable=io.StringIO):
            self.assertEqual(api.main([]), 2)

    def test_busy_port_is_exit_2(self):
        import socket
        squatter = socket.socket()
        squatter.bind(('127.0.0.1', 0))
        squatter.listen(1)
        port = squatter.getsockname()[1]
        try:
            with mock.patch('sys.stderr', new_callable=io.StringIO), \
                    mock.patch('sys.stdout', new_callable=io.StringIO):
                self.assertEqual(api.main(['--no-migrate', '--port', str(port)]), 2)
        finally:
            squatter.close()

    def test_interrupt_shuts_down_cleanly(self):
        with mock.patch.object(api.ApiServer, 'serve_forever', side_effect=KeyboardInterrupt), \
                mock.patch('sys.stdout', new_callable=io.StringIO):
            self.assertEqual(api.main(['--no-migrate', '--port', '0']), 0)


class HistoryApiTests(ApiTestBase):
    """D3: the stored scans are readable as a history, and a diff says why."""

    def store(self, seed, *, created_at=None, **fields):
        sid = hashlib.sha256(seed.encode()).hexdigest()
        self.storage.put(stored_payload(sid, **fields), created_at=created_at)
        return sid

    def test_list_is_newest_first_and_bounded(self):
        first = self.store('one', created_at='2026-12-13T00:00:01Z')
        second = self.store('two', created_at='2026-12-13T00:00:02Z')
        third = self.store('three', created_at='2026-12-13T00:00:03Z')
        status, _, payload = self.json_call('GET', '/v1/scans')
        self.assertEqual(status, 200)
        self.assertEqual([row['id'] for row in payload['scans']], [third, second, first])
        self.assertIsNone(payload['next_cursor'])
        self.assertEqual(payload['limit'], 20)
        self.assertEqual(payload['filters'], {})

    def test_paging_does_not_repeat_or_skip_a_row(self):
        stored = [self.store(f'page-{index}',
                             created_at=f'2026-12-13T00:00:0{index}Z') for index in range(5)]
        seen, cursor = [], None
        for _ in range(10):  # far more pages than exist; the loop must end
            path = '/v1/scans?limit=2' + (f'&cursor={cursor}' if cursor else '')
            status, _, page = self.json_call('GET', path)
            self.assertEqual(status, 200)
            seen.extend(row['id'] for row in page['scans'])
            cursor = page['next_cursor']
            if cursor is None:
                break
        self.assertIsNone(cursor)
        self.assertEqual(seen, list(reversed(stored)))
        self.assertEqual(len(set(seen)), len(stored))

    def test_filters_narrow_the_page_and_are_echoed(self):
        wanted = 'b' * 64
        self.store('mine', input_sha=wanted)
        self.store('other', input_sha='c' * 64)
        status, _, payload = self.json_call('GET', f'/v1/scans?input_sha256={wanted}')
        self.assertEqual(status, 200)
        self.assertEqual([row['id'] for row in payload['scans']], [self.store_id('mine')])
        self.assertEqual(payload['filters'], {'input_sha256': wanted})

    def store_id(self, seed):
        return hashlib.sha256(seed.encode()).hexdigest()

    def test_bad_list_parameters_are_client_errors(self):
        cases = [('limit=0', 'invalid_limit'), ('limit=201', 'invalid_limit'),
                 ('limit=abc', 'invalid_limit'), ('cursor=not-a-cursor', 'invalid_cursor'),
                 ('status=bogus', 'invalid_status'), ('mode=bogus', 'invalid_mode'),
                 ('scope=bogus', 'invalid_scope'), ('input_sha256=zz', 'invalid_input_sha256')]
        for query, code in cases:
            with self.subTest(query=query):
                status, _, payload = self.json_call('GET', '/v1/scans?' + query)
                self.assertEqual(status, 400)
                self.assertEqual(payload['error']['code'], code)

    def diff(self, scan_id, query=''):
        return self.json_call('GET', f'/v1/scans/{scan_id}/diff{query}')

    def test_diff_defaults_to_the_earlier_run_of_the_same_input(self):
        old = self.store('run-1', created_at='2026-12-13T00:00:01Z', components=[
            stored_component('npm:lodash@4.17.0', 'lodash', '4.17.0',
                             [('GHSA-A', 'affected', 'matched_affected_data')])])
        new = self.store('run-2', created_at='2026-12-13T00:00:02Z', components=[
            stored_component('npm:lodash@4.17.21', 'lodash', '4.17.21',
                             [('GHSA-A', 'not_affected', 'outside_affected_data')])])
        status, _, payload = self.diff(new)
        self.assertEqual(status, 200)
        self.assertEqual(payload['selection'], 'previous')
        self.assertEqual(payload['baseline']['id'], old)
        self.assertEqual(payload['diff']['baseline']['id'], old)
        self.assertEqual(payload['diff']['current']['id'], new)
        self.assertTrue(payload['diff']['comparable'])
        self.assertEqual([item['kind'] for item in payload['diff']['changes']],
                         ['component_upgraded'])

    def test_a_different_input_is_not_a_default_baseline(self):
        self.store('other-input', created_at='2026-12-13T00:00:01Z', input_sha='f' * 64)
        latest = self.store('mine', created_at='2026-12-13T00:00:02Z')
        status, _, payload = self.diff(latest)
        self.assertEqual(status, 200)
        self.assertIsNone(payload['diff'])
        self.assertIsNone(payload['baseline'])
        self.assertEqual(payload['reason'], 'no_previous_run')

    def test_diff_can_name_its_baseline_explicitly(self):
        old = self.store('a', created_at='2026-12-13T00:00:01Z', input_sha='f' * 64)
        new = self.store('b', created_at='2026-12-13T00:00:02Z')
        status, _, payload = self.diff(new, f'?against={old}')
        self.assertEqual(status, 200)
        self.assertEqual(payload['selection'], 'explicit')
        self.assertTrue(payload['diff']['input_changed'])

    def test_unknown_or_nonsense_baselines_are_refused(self):
        sid = self.store('only', created_at='2026-12-13T00:00:01Z')
        cases = [('?against=' + '0' * 64, 404, 'baseline_not_found'),
                 ('?against=nope', 400, 'invalid_against'),
                 (f'?against={sid}', 400, 'baseline_is_current')]
        for query, status_code, code in cases:
            with self.subTest(query=query):
                status, _, payload = self.diff(sid, query)
                self.assertEqual(status, status_code)
                self.assertEqual(payload['error']['code'], code)

    def test_diff_on_a_missing_scan_is_404(self):
        status, _, payload = self.diff('0' * 64)
        self.assertEqual(status, 404)
        self.assertEqual(payload['error']['code'], 'scan_not_found')

    def test_diff_rejects_a_stored_payload_it_cannot_read(self):
        older = self.store('broken', created_at='2026-12-13T00:00:01Z')
        latest = self.store('fine', created_at='2026-12-13T00:00:02Z')
        self.storage.rows[older]['payload'] = {'schema': 'something/else'}
        status, _, payload = self.diff(latest)
        self.assertEqual(status, 422)
        self.assertEqual(payload['error']['code'], 'invalid_baseline')

    def test_history_is_read_only_for_writes(self):
        sid = self.store('frozen')
        for path in (f'/v1/scans/{sid}/diff',):
            with self.subTest(path=path):
                status, headers, payload = self.json_call('POST', path, b'{}')
                self.assertEqual(status, 405)
                self.assertEqual(headers['Allow'], 'GET')
                self.assertEqual(payload['error']['code'], 'method_not_allowed')


if __name__ == '__main__':
    unittest.main()
