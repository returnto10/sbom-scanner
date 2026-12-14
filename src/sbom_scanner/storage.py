"""PostgreSQL persistence for scan results.

The CLI keeps evidence and history on disk. This module gives the service one
row per scan, so a result can be read by another process without the filesystem
and a retried submit cannot create a duplicate.

Design limits, stated on purpose:
  * rows are immutable; a scan id that already exists is never overwritten
  * schema changes go through numbered files in ``migrations/``, applied in
    order, each with a checksum that must not change afterwards
  * nothing here decides whether a scan may run, and nothing here hides a
    failure behind a default value
"""

from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
import base64
import hashlib
import json
import os
import re

try:  # optional extra: the CLI must keep working without the driver installed
    import psycopg
    from psycopg import errors as pg_errors
    from psycopg.rows import dict_row
    HAS_DRIVER = True
except ImportError:  # pragma: no cover - exercised only without the extra
    psycopg = None
    pg_errors = None
    dict_row = None
    HAS_DRIVER = False

DEFAULT_HOST = '127.0.0.1'
DEFAULT_PORT = 5432
MIGRATION_FILE = re.compile(r'^(\d{4})_[a-z0-9_]+\.sql$')
SHA256_HEX = re.compile(r'^[0-9a-f]{64}$')
MAX_PAGE = 200
LIST_FIELDS = ('complete', 'incomplete')
LIST_MODES = ('online', 'offline', 'cached')

# Same mapping the CLI uses, kept here so the API cannot invent a fourth state.
EXIT_CLEAN, EXIT_FINDINGS, EXIT_INCOMPLETE = 0, 1, 2


class StorageError(RuntimeError):
    """Stable code, never a rendered payload."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def dsn_from_env(env: dict | None = None) -> str:
    """SBOM_DSN wins; otherwise assemble a loopback DSN from the POSTGRES_* vars."""
    env = os.environ if env is None else env
    explicit = env.get('SBOM_DSN')
    if explicit:
        return explicit
    user = env.get('POSTGRES_USER', 'sbom')
    password = env.get('POSTGRES_PASSWORD', 'sbom_local_only')
    database = env.get('POSTGRES_DB', 'sbom')
    host = env.get('POSTGRES_HOST', DEFAULT_HOST)
    port = env.get('POSTGRES_PORT', str(DEFAULT_PORT))
    return f'postgresql://{user}:{password}@{host}:{port}/{database}'


def default_migrations_dir() -> Path:
    """Repository ``migrations/``; SBOM_MIGRATIONS_DIR overrides it."""
    override = os.environ.get('SBOM_MIGRATIONS_DIR')
    if override:
        return Path(override)
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / 'migrations'
        if candidate.is_dir():
            return candidate
    return here.parents[2] / 'migrations'


def migration_files(directory: Path) -> list[Path]:
    directory = Path(directory)
    if not directory.is_dir():
        raise StorageError('migrations_missing')
    files = sorted(p for p in directory.iterdir() if p.is_file() and MIGRATION_FILE.match(p.name))
    if not files:
        raise StorageError('migrations_missing')
    versions = [p.name[:4] for p in files]
    if len(set(versions)) != len(versions):
        raise StorageError('migration_version_duplicate')
    return files


def checksum(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def exit_code_for(payload: dict) -> int:
    """Coverage outranks findings: an incomplete run is never reported as clean."""
    coverage = payload.get('coverage', {}).get('status')
    if coverage == 'partial':
        return EXIT_INCOMPLETE
    return EXIT_FINDINGS if payload.get('summary', {}).get('affected') else EXIT_CLEAN


def _now_iso(value) -> str:
    if hasattr(value, 'isoformat'):
        return value.isoformat(timespec='seconds').replace('+00:00', 'Z')
    return str(value)


def _exact_iso(value) -> str:
    """Keyset cursors need the microseconds ``_now_iso`` drops.

    Two scans inserted in the same second are still two rows; a cursor that
    rounds them together would either repeat one or skip one.
    """
    if hasattr(value, 'isoformat'):
        return value.isoformat().replace('+00:00', 'Z')
    return str(value)


def encode_cursor(created_at, scan_id: str) -> str:
    raw = json.dumps({'t': _exact_iso(created_at), 'i': scan_id}, sort_keys=True).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip('=')


def decode_cursor(cursor: str) -> tuple[str, str]:
    """Return ``(created_at, scan_id)``; anything else is a client error."""
    try:
        padded = cursor + '=' * (-len(cursor) % 4)
        body = json.loads(base64.urlsafe_b64decode(padded.encode()).decode('utf-8'))
        moment, scan_id = body['t'], body['i']
    except (ValueError, KeyError, TypeError, UnicodeError):
        raise StorageError('invalid_cursor') from None
    if not isinstance(moment, str) or not isinstance(scan_id, str) or not SHA256_HEX.match(scan_id):
        raise StorageError('invalid_cursor')
    try:
        datetime.fromisoformat(moment.replace('Z', '+00:00'))
    except ValueError:
        raise StorageError('invalid_cursor') from None
    return moment, scan_id


class Storage:
    def __init__(self, dsn: str | None = None, migrations_dir: Path | None = None) -> None:
        if not HAS_DRIVER:
            raise StorageError('driver_missing')
        self.dsn = dsn or dsn_from_env()
        self.migrations_dir = Path(migrations_dir) if migrations_dir else default_migrations_dir()

    # -- connections ----------------------------------------------------
    @contextmanager
    def _connection(self):
        try:
            conn = psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5)
        except psycopg.OperationalError as exc:
            raise StorageError(_connection_code(exc)) from None
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def transaction(self):
        """A commit-or-rollback scope, for callers that must fence a write."""
        with self._connection() as conn, conn.transaction():
            yield conn

    # -- schema ---------------------------------------------------------
    def migrate(self) -> list[str]:
        """Apply pending migrations; return the versions applied by this call."""
        with self.transaction() as conn:
            conn.execute("""
                create table if not exists schema_migrations (
                    version     text        primary key,
                    checksum    text        not null,
                    applied_at  timestamptz not null default now()
                )
            """)
            rows = conn.execute('select version, checksum from schema_migrations').fetchall()
            applied = {row['version']: row['checksum'] for row in rows}

            pending = []
            for path in migration_files(self.migrations_dir):
                version = path.name[:4]
                digest = checksum(path)
                recorded = applied.get(version)
                if recorded is not None:
                    if recorded != digest:
                        raise StorageError('migration_checksum_mismatch')
                    continue
                body = path.read_text(encoding='utf-8')
                conn.execute(body)
                conn.execute('insert into schema_migrations (version, checksum) values (%s, %s)',
                             (version, digest))
                pending.append(version)
            return pending

    def health(self) -> bool:
        try:
            with self._connection() as conn:
                conn.execute('select 1').fetchone()
            return True
        except StorageError:
            return False

    # -- writes ---------------------------------------------------------
    def save(self, report, *, html: str | None = None,
             idempotency_key: str | None = None,
             request_sha256: str | None = None) -> tuple[str, bool]:
        """Insert one scan; return ``(scan_id, created)``.

        ``created`` is False when the id or the idempotency key already existed.
        An existing row is never rewritten: the first observation of a
        fingerprint is the one that stays.
        """
        with self.transaction() as conn:
            if idempotency_key:
                existing = self._replay(conn, idempotency_key, request_sha256)
                if existing is not None:
                    return existing, False

            scan_id, created = self.insert_scan(conn, report, html=html)

            if idempotency_key:
                claimed = conn.execute("""
                    insert into idempotency_keys (key, request_sha256, scan_id)
                    values (%s, %s, %s)
                    on conflict (key) do nothing
                    returning key
                """, (idempotency_key, request_sha256, scan_id)).fetchone()
                if claimed is None:
                    # Another request already owns this key. Same body is a
                    # replay; a different body is a client error, and rolling
                    # back also discards the scan we just ran for it.
                    row = conn.execute('select request_sha256 from idempotency_keys where key = %s',
                                       (idempotency_key,)).fetchone()
                    if row is not None and row['request_sha256'] != request_sha256:
                        raise StorageError('idempotency_conflict')
            return scan_id, created

    def insert_scan(self, conn, report, *, html: str | None = None) -> tuple[str, bool]:
        """Insert one scan on a caller-owned transaction; no commit here.

        Split out so a worker can insert the result inside the same transaction
        that fences its lease: either both land, or neither does.
        """
        payload = report.payload()
        scan_id = payload['scan']['id']
        if not SHA256_HEX.match(scan_id):
            raise StorageError('invalid_scan_id')
        status = 'incomplete' if payload['coverage']['status'] == 'partial' else 'complete'
        exit_code = exit_code_for(payload)

        inserted = conn.execute("""
            insert into scans (id, input_name, input_sha256, input_bytes, mode, scope,
                               status, exit_code, counts, verdict_digest, payload, html)
            values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            on conflict (id) do nothing
            returning id
        """, (scan_id, payload['input']['name'], payload['input']['sha256'],
              payload['input']['bytes'], payload['scan']['mode'],
              payload['scan']['config']['scope'], status, exit_code,
              json.dumps(payload['summary'], sort_keys=True),
              payload['scan']['verdict_digest'], json.dumps(payload), html)).fetchone()
        return scan_id, inserted is not None

    def _replay(self, conn, key: str, request_sha256: str | None):
        row = conn.execute('select scan_id, request_sha256 from idempotency_keys where key = %s',
                           (key,)).fetchone()
        if row is None:
            return None
        if request_sha256 and row['request_sha256'] != request_sha256:
            raise StorageError('idempotency_conflict')
        return row['scan_id']

    # -- reads ----------------------------------------------------------
    def lookup_key(self, key: str) -> dict | None:
        """Which scan a retried request already produced; None when unseen."""
        with self._connection() as conn:
            row = conn.execute('select scan_id, request_sha256 from idempotency_keys where key = %s',
                               (key,)).fetchone()
        return None if row is None else {'scan_id': row['scan_id'],
                                        'request_sha256': row['request_sha256']}

    def get(self, scan_id: str) -> dict | None:
        if not SHA256_HEX.match(scan_id or ''):
            return None  # no row can match; skip the round trip
        with self._connection() as conn:
            row = conn.execute("""
                select id, created_at, input_name, input_sha256, input_bytes, mode, scope,
                       status, exit_code, counts, verdict_digest,
                       payload -> 'coverage' as coverage
                from scans where id = %s
            """, (scan_id,)).fetchone()
        return None if row is None else _summary(row)

    def report(self, scan_id: str, fmt: str = 'json'):
        """Return ``(payload, html)``; whichever is missing comes back as None."""
        if not SHA256_HEX.match(scan_id or ''):
            return None
        with self._connection() as conn:
            row = conn.execute('select payload, html from scans where id = %s',
                               (scan_id,)).fetchone()
        if row is None:
            return None
        if fmt == 'html':
            return (row['payload'], row['html']) if row['html'] is not None else None
        return row['payload'], row['html']

    # -- history reads (D3) ---------------------------------------------
    def list_scans(self, *, limit: int = 20, cursor: str | None = None,
                   input_sha256: str | None = None, status: str | None = None,
                   mode: str | None = None, scope: str | None = None) -> dict:
        """One page of scan summaries, newest first, keyset-paginated.

        The cursor is ``(created_at, id)`` and not an offset: rows are inserted
        while a client pages, and an offset would silently skip one. ``limit``
        is a ceiling, not a promise — a caller asking for more than exists gets
        only what exists.
        """
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_PAGE:
            raise StorageError('invalid_limit')
        if status is not None and status not in LIST_FIELDS:
            raise StorageError('invalid_status')
        if mode is not None and mode not in LIST_MODES:
            raise StorageError('invalid_mode')
        if scope is not None and scope not in ('version', 'package'):
            raise StorageError('invalid_scope')
        if input_sha256 is not None and not SHA256_HEX.match(input_sha256):
            raise StorageError('invalid_input_sha256')

        clauses, params = [], []
        for column, value in (('input_sha256', input_sha256), ('status', status),
                              ('mode', mode), ('scope', scope)):
            if value is not None:
                clauses.append(f'{column} = %s')
                params.append(value)
        if cursor is not None:
            moment, last_id = decode_cursor(cursor)
            clauses.append('(created_at, id) < (%s::timestamptz, %s)')
            params.extend([moment, last_id])
        where = ' and '.join(clauses) if clauses else 'true'

        with self._connection() as conn:
            rows = conn.execute(LIST_SQL.format(where=where), (*params, limit + 1)).fetchall()
        page = rows[:limit]
        return {
            'scans': [_list_row(row) for row in page],
            'next_cursor': encode_cursor(page[-1]['created_at'], page[-1]['id'])
                           if len(rows) > limit else None,
            'limit': limit,
        }

    def previous_scan(self, scan_id: str) -> str | None:
        """The run immediately before this one for the same input, if any.

        Ordering is ``(created_at, id)`` so a diff has a defined baseline even
        when two runs of one input land in the same second.
        """
        if not SHA256_HEX.match(scan_id or ''):
            return None
        with self._connection() as conn:
            current = conn.execute(
                'select input_sha256, created_at from scans where id = %s',
                (scan_id,)).fetchone()
            if current is None:
                return None
            row = conn.execute("""
                select id from scans
                where input_sha256 = %s and (created_at, id) < (%s::timestamptz, %s)
                order by created_at desc, id desc
                limit 1
            """, (current['input_sha256'], _exact_iso(current['created_at']), scan_id)).fetchone()
        return None if row is None else row['id']

    def payload(self, scan_id: str) -> dict | None:
        stored = self.report(scan_id, 'json')
        return None if stored is None else stored[0]


LIST_SQL = """
    select id, created_at, input_name, input_sha256, input_bytes, mode, scope,
           status, exit_code, counts, verdict_digest,
           payload -> 'coverage' as coverage,
           payload -> 'scan' -> 'config' -> 'public' as public,
           payload #>> '{{scan,generated_at}}' as generated_at,
           payload #>> '{{scan,tool}}' as tool,
           payload #>> '{{evidence,manifest}}' as manifest,
           payload #>> '{{evidence,store}}' as store
    from scans
    where {where}
    order by created_at desc, id desc
    limit %s
"""


def _summary(row: dict) -> dict:
    coverage = row['coverage'] or {}
    return {
        'id': row['id'],
        'created_at': _now_iso(row['created_at']),
        'input': {'name': row['input_name'], 'sha256': row['input_sha256'],
                  'bytes': row['input_bytes']},
        'mode': row['mode'],
        'scope': row['scope'],
        'status': row['status'],
        'exit_code': row['exit_code'],
        'counts': row['counts'],
        'coverage': coverage.get('status'),
        'verdict_digest': row['verdict_digest'],
    }


def _list_row(row: dict) -> dict:
    """A summary plus what a history listing needs to be comparable with a file.

    ``generated_at`` comes from the payload, not from ``created_at``: the row is
    inserted when the service finishes, but the report says when it ran, and a
    history listing must not relabel one as the other. ``manifest`` and ``store``
    travel along so one listing shape works for both sources.
    """
    coverage = row['coverage'] or {}
    public = row['public'] or {}
    return {
        'id': row['id'],
        'created_at': _now_iso(row['created_at']),
        'generated_at': row['generated_at'],
        'tool': row['tool'],
        'input': {'name': row['input_name'], 'sha256': row['input_sha256'],
                  'bytes': row['input_bytes']},
        'mode': row['mode'],
        'scope': row['scope'],
        'public': {'mode': public.get('mode'), 'packages': public.get('packages') or []},
        'status': row['status'],
        'exit_code': row['exit_code'],
        'counts': row['counts'],
        'coverage': coverage.get('status'),
        'verdict_digest': row['verdict_digest'],
        'manifest': row['manifest'],
        'store': row['store'],
    }


def _connection_code(exc) -> str:
    text = str(exc)
    if 'does not exist' in text or '不存在' in text:
        return 'database_missing'
    if 'authentication' in text or 'password' in text:
        return 'database_auth_failed'
    if 'Connection refused' in text or 'could not connect' in text:
        return 'database_unreachable'
    return 'database_unavailable'
