-- 0002: a job queue with leases, so a scan can outlive one HTTP request.
--
-- Three ideas hold this together:
--   * claim uses FOR UPDATE SKIP LOCKED, so two workers take two jobs instead
--     of one worker blocking on the row the other already holds
--   * lease_token is a fencing token. It increments on every claim, and every
--     write a worker makes must match (id, lease_token, state='running'). A
--     worker whose lease expired therefore cannot insert a scan or mark the
--     job done: its UPDATE matches zero rows and it has to discard its work.
--   * the input is stored, not referenced. A worker must not depend on the
--     submitting process still being alive, or on its filesystem.

create table jobs (
    id                  text        primary key check (id ~ '^[0-9a-f]{32}$'),
    created_at          timestamptz not null default now(),
    updated_at          timestamptz not null default now(),
    state               text        not null default 'queued'
                                    check (state in ('queued', 'running',
                                                     'succeeded', 'failed', 'cancelled')),

    -- exactly one source: a lockfile body, or a repository to fetch it from
    input_name          text,
    content             text,
    repo                jsonb,
    check ((content is not null) or (repo is not null)),

    -- scope, workers, batch_size, public, timeout_seconds
    request             jsonb       not null,

    attempts            integer     not null default 0 check (attempts >= 0),
    max_attempts        integer     not null default 3 check (max_attempts between 1 and 10),
    available_at        timestamptz not null default now(),

    lease_owner         text,
    lease_token         bigint      not null default 0,
    lease_expires_at    timestamptz,
    heartbeat_at        timestamptz,

    scan_id             text        references scans (id) on delete set null,
    error_code          text,
    error_detail        text,
    cancel_requested    boolean     not null default false,

    -- opt-in replay: the same key and the same body return the same job
    idempotency_key     text        unique,
    request_sha256      text        check (request_sha256 ~ '^[0-9a-f]{64}$')
);

-- The claim query filters on exactly these columns; queued work is the hot set,
-- running work only matters once its lease has run out.
create index jobs_claim_idx on jobs (available_at, created_at)
    where state in ('queued', 'running');

create index jobs_created_idx on jobs (created_at desc);
