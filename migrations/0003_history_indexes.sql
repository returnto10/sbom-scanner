-- 0003: make the history reads cheap and their order deterministic.
--
-- Two access shapes back the history API and the CLI bridge:
--   * newest first, keyset-paginated on (created_at, id) so a page boundary
--     cannot skip or repeat a row when two scans share a timestamp
--   * the run immediately before a given one for the same input, which is the
--     baseline a diff defaults to
--
-- scans_created_at_idx from 0001 only covers created_at; the id column makes
-- the tie-break part of the index instead of a sort on top of it.

create index if not exists scans_history_idx on scans (created_at desc, id desc);

create index if not exists scans_input_history_idx
    on scans (input_sha256, created_at desc, id desc);
