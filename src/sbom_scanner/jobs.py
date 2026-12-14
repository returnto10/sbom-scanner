"""The job queue: claim with SKIP LOCKED, write back only under a live lease.

Why the fencing token exists
----------------------------
A worker can be paused (GC, laptop lid, a 90 s network stall) long enough for
its lease to expire. If it then woke up and wrote, two workers would both claim
success for the same job, and the "one job, one result" promise would be a
story rather than a property. So every claim increments ``lease_token``, and
every write a worker makes is conditional on ``(id, lease_token, state='running')``.
A stale worker's UPDATE matches zero rows; it must throw its result away.

What this module does not do
----------------------------
It never runs a scan. It only moves rows between states, so it can be tested
against a real database without touching the network.
"""

from datetime import timedelta
import json
import secrets
import hashlib

from sbom_scanner.storage import StorageError

TERMINAL = ('succeeded', 'failed', 'cancelled')

# Retryable failures: the input is fine, the world was not. Everything else
# stays terminal so we do not loop on a lockfile that will never parse.
# ``worker_shutdown`` is here because a graceful stop is not the job's fault:
# the scan was interrupted, not wrong, so it belongs back in the queue.
RETRYABLE = ('scan_timeout', 'git_timeout', 'git_unavailable', 'git_failed',
             'lease_lost', 'upstream_unavailable', 'internal_error',
             'worker_shutdown')


class JobError(RuntimeError):
    """Stable code; the message is for a human reading the queue, not a client."""

    def __init__(self, code: str, detail: str = '') -> None:
        self.code = code
        self.detail = detail
        super().__init__(code)


class LeaseLost(JobError):
    """The row no longer belongs to this worker; discard whatever it produced."""

    def __init__(self) -> None:
        super().__init__('lease_lost', 'the lease expired or another worker took over')


def new_id() -> str:
    return secrets.token_hex(16)


def request_digest(body: dict) -> str:
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(',', ':')).encode()
    ).hexdigest()


def backoff_seconds(attempts: int) -> int:
    """1, 2, 4, 8 ... capped at a minute. Mirrored by ``_BACKOFF_SQL`` below."""
    return min(2 ** max(attempts - 1, 0), 60)


class JobQueue:
    def __init__(self, storage) -> None:
        self.storage = storage

    # -- submitting -----------------------------------------------------
    def enqueue(self, *, input_name: str | None, content: str | None, repo: dict | None,
                request: dict, max_attempts: int = 3,
                idempotency_key: str | None = None, digest: str | None = None) -> tuple[dict, bool]:
        """Create a job; return ``(row, created)``.

        With an idempotency key, the same key and the same digest return the
        existing job (``created=False``); the same key with a different digest
        is a conflict, because the caller is retrying something else.
        """
        if (content is None) == (repo is None):
            raise JobError('invalid_source', 'exactly one of content or repo is required')

        with self.storage.transaction() as conn:
            if idempotency_key:
                existing = conn.execute(
                    'select * from jobs where idempotency_key = %s', (idempotency_key,)
                ).fetchone()
                if existing is not None:
                    if digest and existing['request_sha256'] != digest:
                        raise JobError('idempotency_conflict',
                                       'the same key was used for a different request')
                    return _job(existing), False

            row = conn.execute("""
                insert into jobs (id, input_name, content, repo, request, max_attempts,
                                  idempotency_key, request_sha256)
                values (%s, %s, %s, %s, %s, %s, %s, %s)
                returning *
            """, (new_id(), input_name, content, json.dumps(repo) if repo else None,
                  json.dumps(request), max_attempts, idempotency_key, digest)).fetchone()
            return _job(row), True

    # -- claiming -------------------------------------------------------
    def claim(self, owner: str, lease_seconds: int) -> dict | None:
        """Take one job, or None when there is nothing to do right now.

        ``FOR UPDATE SKIP LOCKED`` is the whole point: a second worker steps over
        a row the first one is holding instead of blocking behind it.
        """
        with self.storage.transaction() as conn:
            row = conn.execute("""
                with candidate as (
                    select id
                      from jobs
                     where attempts < max_attempts
                       and available_at <= now()
                       and not cancel_requested
                       and (state = 'queued'
                            or (state = 'running' and lease_expires_at <= now()))
                     order by available_at, created_at
                     limit 1
                     for update skip locked
                )
                update jobs j
                   set state = 'running',
                       lease_owner = %s,
                       lease_token = j.lease_token + 1,
                       attempts = j.attempts + 1,
                       lease_expires_at = now() + %s,
                       heartbeat_at = now(),
                       updated_at = now()
                  from candidate c
                 where j.id = c.id
                returning j.*
            """, (owner, timedelta(seconds=lease_seconds))).fetchone()
        return None if row is None else _job(row)

    # -- writing back ---------------------------------------------------
    def heartbeat(self, job_id: str, token: int, lease_seconds: int) -> bool:
        """Extend the lease; False means the lease is gone and work must stop.

        Liveness is decided by the token, not by the clock: an expired lease that
        nobody has reclaimed still belongs to its worker, so a short stall costs
        nothing. The moment another worker claims the job the token moves and
        every later heartbeat, completion and failure of the old one stops
        matching.
        """
        with self.storage.transaction() as conn:
            row = conn.execute("""
                update jobs
                   set heartbeat_at = now(),
                       lease_expires_at = now() + %s,
                       updated_at = now()
                 where id = %s and lease_token = %s and state = 'running'
                returning id
            """, (timedelta(seconds=lease_seconds), job_id, token)).fetchone()
        return row is not None

    def cancel_requested(self, job_id: str) -> bool:
        with self.storage.transaction() as conn:
            row = conn.execute('select cancel_requested from jobs where id = %s',
                               (job_id,)).fetchone()
        return bool(row and row['cancel_requested'])

    def complete(self, job_id: str, token: int, report, *, html: str | None = None) -> dict:
        """Store the scan and mark the job done, in one fenced transaction.

        Order matters twice over: the fence runs *before* the insert, so a worker
        that lost its lease cannot leave a scan row behind, and the scan is
        inserted *before* ``scan_id`` is filled in, because that column is a
        foreign key to the row we are about to create. Both statements share one
        transaction, so a failure leaves neither behind.
        """
        with self.storage.transaction() as conn:
            fenced = conn.execute("""
                update jobs
                   set state = 'succeeded', updated_at = now(),
                       error_code = null, error_detail = null
                 where id = %s and lease_token = %s and state = 'running'
                returning id
            """, (job_id, token)).fetchone()
            if fenced is None:
                raise LeaseLost()
            scan_id, _created = self.storage.insert_scan(conn, report, html=html)
            row = conn.execute("""
                update jobs set scan_id = %s, lease_owner = null,
                                lease_expires_at = null, updated_at = now()
                 where id = %s
                returning *
            """, (scan_id, job_id)).fetchone()
        return _job(row)

    def fail(self, job_id: str, token: int, code: str, detail: str = '') -> dict:
        """Record a failure; retry with backoff while attempts remain.

        The retry decision is made by the database from the stored counters, not
        by the worker's own memory, so a worker that miscounts cannot loop.
        """
        retryable = code in RETRYABLE
        with self.storage.transaction() as conn:
            row = conn.execute("""
                update jobs
                   set state = case when %s and attempts < max_attempts then 'queued' else 'failed' end,
                       available_at = case when %s and attempts < max_attempts
                                           then now() + make_interval(
                                                secs => least(power(2, greatest(attempts - 1, 0)), 60))
                                           else available_at end,
                       error_code = %s,
                       error_detail = %s,
                       lease_owner = null,
                       lease_expires_at = null,
                       updated_at = now()
                 where id = %s and lease_token = %s and state = 'running'
                returning *
            """, (retryable, retryable, code, detail[:2000], job_id, token)).fetchone()
            if row is None:
                raise LeaseLost()
        return _job(row)

    def cancel(self, job_id: str) -> dict | None:
        """Cancel a job: queued ones stop now, running ones at their next beat."""
        with self.storage.transaction() as conn:
            row = conn.execute("""
                update jobs
                   set cancel_requested = true,
                       state = case when state = 'queued' then 'cancelled' else state end,
                       updated_at = now()
                 where id = %s and state in ('queued', 'running')
                returning *
            """, (job_id,)).fetchone()
            if row is None:
                row = conn.execute('select * from jobs where id = %s', (job_id,)).fetchone()
        return None if row is None else _job(row)

    def cancelled(self, job_id: str, token: int) -> bool:
        """Mark a job cancelled on behalf of the worker that noticed the flag."""
        with self.storage.transaction() as conn:
            row = conn.execute("""
                update jobs
                   set state = 'cancelled', updated_at = now(),
                       lease_owner = null, lease_expires_at = null
                 where id = %s and lease_token = %s and state = 'running'
                returning id
            """, (job_id, token)).fetchone()
        return row is not None

    def sweep(self) -> int:
        """Cancel running jobs that asked to stop but whose worker never came back."""
        with self.storage.transaction() as conn:
            rows = conn.execute("""
                update jobs
                   set state = 'cancelled', updated_at = now(),
                       lease_owner = null, lease_expires_at = null
                 where state = 'running' and cancel_requested
                   and lease_expires_at <= now()
                returning id
            """).fetchall()
        return len(rows)

    # -- reading --------------------------------------------------------
    def get(self, job_id: str) -> dict | None:
        with self.storage.transaction() as conn:
            row = conn.execute('select * from jobs where id = %s', (job_id,)).fetchone()
        return None if row is None else _job(row)

    def counts(self) -> dict:
        with self.storage.transaction() as conn:
            rows = conn.execute('select state, count(*) as n from jobs group by state').fetchall()
        return {row['state']: row['n'] for row in rows}


def _job(row: dict) -> dict:
    """The public shape: no lease internals beyond the token the owner needs."""
    request = row['request'] or {}
    return {
        'id': row['id'],
        'state': row['state'],
        'created_at': row['created_at'],
        'updated_at': row['updated_at'],
        'input_name': row['input_name'],
        'source': 'repo' if row['repo'] else 'content',
        'repo': row['repo'],
        'request': request,
        'attempts': row['attempts'],
        'max_attempts': row['max_attempts'],
        'available_at': row['available_at'],
        'lease_owner': row['lease_owner'],
        'lease_token': row['lease_token'],
        'lease_expires_at': row['lease_expires_at'],
        'heartbeat_at': row['heartbeat_at'],
        'scan_id': row['scan_id'],
        'error': ({'code': row['error_code'], 'detail': row['error_detail']}
                  if row['error_code'] else None),
        'cancel_requested': row['cancel_requested'],
        # kept out of the public view: the body itself can be megabytes
        'content': row['content'],
    }


def public_view(job: dict) -> dict:
    """What a client is allowed to see: no lockfile body, no lease bookkeeping."""
    view = {k: v for k, v in job.items()
            if k not in ('content', 'lease_token', 'lease_owner', 'repo')}
    for key in ('created_at', 'updated_at', 'available_at', 'lease_expires_at', 'heartbeat_at'):
        if view.get(key) is not None and hasattr(view[key], 'isoformat'):
            view[key] = view[key].isoformat(timespec='seconds').replace('+00:00', 'Z')
    return view


__all__ = ['JobError', 'JobQueue', 'LeaseLost', 'TERMINAL', 'RETRYABLE',
           'backoff_seconds', 'new_id', 'public_view', 'request_digest']
