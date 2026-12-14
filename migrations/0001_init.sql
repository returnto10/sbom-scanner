-- 0001: first schema. One row per scan, with the full report payload kept
-- intact so a later replay or baseline never depends on the filesystem.
--
-- The API is the only writer. Rows are immutable: a re-run of the same input
-- creates a new scan id, because "the same input" is not "the same moment".
--
-- schema_migrations is maintained by storage.migrate(), not by a migration:
-- it has to exist before the first one runs.

-- The scan id is a sha256 over input, config, evidence and verdicts. It is not
-- a random uuid: the same fingerprint must be reproducible offline, and the
-- history files use the same name.
create table scans (
    id              text        primary key check (id ~ '^[0-9a-f]{64}$'),
    created_at      timestamptz not null default now(),
    input_name      text        not null,
    input_sha256    text        not null check (input_sha256 ~ '^[0-9a-f]{64}$'),
    input_bytes     bigint      not null check (input_bytes >= 0),
    mode            text        not null,
    scope           text        not null check (scope in ('version', 'package')),
    status          text        not null check (status in ('complete', 'incomplete')),
    exit_code       integer     not null check (exit_code between 0 and 2),
    counts          jsonb       not null,
    verdict_digest  text        not null check (verdict_digest ~ '^[0-9a-f]{64}$'),
    payload         jsonb       not null,
    html            text
);

create index scans_created_at_idx on scans (created_at desc);
create index scans_input_sha_idx on scans (input_sha256);
create index scans_verdict_idx on scans (verdict_digest);

-- Idempotency is opt-in: a client that retries a POST with the same key and
-- the same body gets the first result back instead of a duplicate scan.
create table idempotency_keys (
    key             text        primary key,
    request_sha256  text        not null check (request_sha256 ~ '^[0-9a-f]{64}$'),
    scan_id         text        not null references scans (id) on delete cascade,
    created_at      timestamptz not null default now()
);

create index idempotency_keys_created_at_idx on idempotency_keys (created_at desc);
