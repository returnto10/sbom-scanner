import hashlib
import tempfile
import tracemalloc
from pathlib import Path
import unittest
from unittest import mock

from sbom_scanner.vulndb import snapshot as snapshot_module
from sbom_scanner.vulndb.snapshot import SnapshotError, SnapshotStore


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = SnapshotStore(Path(self.tmp.name), clock=lambda: '2026-12-09T00:00:00Z')

    def test_roundtrip_original_bytes_and_time(self):
        raw = b'{ "value": 42 }\n'
        key = self.store.put('https://api.osv.dev/v1/querybatch', raw)
        loaded = self.store.get(key)
        self.assertEqual(loaded.raw, raw)
        self.assertEqual(loaded.fetched_at, '2026-12-09T00:00:00Z')
        self.assertEqual(self.store.put(loaded.source, raw), key)

    def test_tamper_rejected(self):
        key = self.store.put('test', b'{}')
        path = Path(self.tmp.name) / 'objects' / f'{key}.json'
        path.write_text('{}')
        with self.assertRaises(SnapshotError):
            self.store.get(key)

    def test_untrusted_keys_never_become_paths(self):
        for key in ('../secret', 'A' * 64, '', 'nope'):
            with self.subTest(key=key), self.assertRaises(SnapshotError):
                self.store.get(key)

    def test_cache_reopen_and_corruption_is_miss(self):
        key = self.store.put('detail', b'{}')
        self.store.cache_detail('ID-1', 'm1', key)
        reopened = SnapshotStore(Path(self.tmp.name))
        self.assertEqual(reopened.cached_detail('ID-1', 'm1'), key)
        self.assertIsNone(reopened.cached_detail('ID-1', 'm2'))
        (Path(self.tmp.name) / 'objects' / f'{key}.json').write_bytes(b'bad')
        self.assertIsNone(reopened.cached_detail('ID-1', 'm1'))

    def test_reads_are_sized_to_the_file_not_to_the_ceiling(self):
        # `read(n)` allocates all n bytes before it sees the file is shorter, so
        # asking for the 16 MB ceiling made every get touch 16 MB. Measured
        # 2026-12: warm scans peaked 40-60 MB above cold ones for that reason
        # alone. A few KB of object must not cost megabytes of heap.
        key = self.store.put('detail', b'x' * 4000)
        tracemalloc.start()
        try:
            self.assertEqual(len(self.store.get(key).raw), 4000)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 1024 * 1024, f'get allocated {peak} bytes for a 5 KB file')

    def test_a_payload_past_the_ceiling_is_still_rejected(self):
        # The ceiling outlived the size-aware read: the read stops at limit+1,
        # so an oversized object is refused rather than truncated into something
        # that hashes right. A real 16 MB fixture would hit the same branch
        # slower, so the ceiling is lowered instead of the file grown.
        blob = b'{"raw":""}' * 200
        key = hashlib.sha256(blob).hexdigest()
        objects = Path(self.tmp.name) / 'objects'
        objects.mkdir(exist_ok=True)
        (objects / f'{key}.json').write_bytes(blob)
        with mock.patch.object(snapshot_module, 'MAX_PAYLOAD_BYTES', 1024):
            with self.assertRaises(SnapshotError):
                self.store.get(key)
