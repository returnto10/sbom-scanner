"""Immutable content-addressed evidence; hashes detect corruption, not trust."""

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile


class SnapshotError(ValueError):
    pass


# Ceiling for one stored object file (a JSON envelope around ≤8 MB of raw
# bytes). Reading is sized to the file, never to this ceiling: see `_read_upto`.
MAX_PAYLOAD_BYTES = 16 * 1024 * 1024


def _read_upto(path: Path, limit: int) -> bytes:
    """Read at most `limit + 1` bytes, asking only for what is actually there.

    `read(n)` allocates all `n` bytes before it knows the file is shorter, so
    asking for the ceiling made every `get` touch `limit` bytes of heap for a
    file of a few KB. Warm E1 runs read the cache twice per advisory
    (`cached_detail` then `_detail_key`), and those 16 MB buffers overlapped
    across the detail workers: measured 2026-12 as 40-60 MB of extra peak RSS
    over a cold run, saturating at ~150 MB regardless of sample size. `+1`
    keeps an oversized file detectable after the read instead of before it.
    """
    with path.open('rb') as stream:
        return stream.read(min(os.fstat(stream.fileno()).st_size, limit) + 1)


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _encode(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')


@dataclass(frozen=True, slots=True)
class Snapshot:
    source: str
    fetched_at: str
    raw: bytes
    sha256: str


class SnapshotStore:
    """One-process cache with atomic files; data under root must remain private."""

    def __init__(self, root: Path, *, clock=_utc_now):
        self.root = Path(root)
        self.clock = clock

    def _write(self, path: Path, raw: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(dir=path.parent, prefix='.writing-')
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def put(self, source: str, raw: bytes) -> str:
        if not isinstance(raw, bytes) or len(raw) > 8 * 1024 * 1024:
            raise SnapshotError('invalid_snapshot_payload')
        payload = _encode({'format': 1, 'source': source, 'fetched_at': self.clock(),
                           'sha256': _digest(raw), 'raw': base64.b64encode(raw).decode('ascii')})
        key = _digest(payload)
        self._write(self.root / 'objects' / f'{key}.json', payload)
        return key

    def get(self, key: str) -> Snapshot:
        if not isinstance(key, str) or re.fullmatch('[0-9a-f]{64}', key) is None:
            raise SnapshotError('invalid_snapshot_key')
        try:
            payload = _read_upto(self.root / 'objects' / f'{key}.json', MAX_PAYLOAD_BYTES)
            if len(payload) > MAX_PAYLOAD_BYTES or _digest(payload) != key:
                raise SnapshotError('snapshot_hash_mismatch')
            item = json.loads(payload)
            raw = base64.b64decode(item['raw'], validate=True)
            if item['format'] != 1 or _digest(raw) != item['sha256']:
                raise SnapshotError('snapshot_payload_mismatch')
            if not isinstance(item['source'], str) or not isinstance(item['fetched_at'], str):
                raise SnapshotError('invalid_snapshot_metadata')
            return Snapshot(item['source'], item['fetched_at'], raw, item['sha256'])
        except (OSError, KeyError, TypeError, ValueError, RecursionError) as exc:
            raise SnapshotError('invalid_or_missing_snapshot') from exc

    def _cache_path(self, advisory_id: str, modified: str) -> Path:
        return self.root / 'detail-index' / (_digest(_encode([advisory_id, modified])) + '.json')

    def cache_detail(self, advisory_id: str, modified: str, key: str) -> None:
        self.get(key)
        self._write(self._cache_path(advisory_id, modified), _encode({'snapshot': key}))

    def cached_detail(self, advisory_id: str, modified: str) -> str | None:
        try:
            payload = _read_upto(self._cache_path(advisory_id, modified), 4096)
            item = json.loads(payload)
            key = item['snapshot']
            self.get(key)
            return key
        except (OSError, ValueError, KeyError, TypeError):
            return None
