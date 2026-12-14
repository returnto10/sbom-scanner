"""Recorded scan history and the only sanctioned way to skip a refresh.

History keeps one full report payload per scan id, so a baseline can be found
by identity instead of by remembering a file path. Reuse is deliberately
narrow: same input bytes, same tool, same semantic config, same evidence
store, a previous *complete online* run, and a caller-chosen window.

A reused report keeps the original fingerprint and carries ``scan.reuse`` with
the data age, so "reused" can never be read as "scanned just now". Everything
that does not satisfy every condition falls through to a real scan.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import tempfile

SCHEMA = 'sbom.scan/v1'
MODES = ('online', 'offline', 'cached')
COVERAGES = ('complete', 'partial')
SCOPES = ('version', 'package')
REUSE_STATES = ('reused', 'disabled', 'no_history', 'input_changed', 'previous_incomplete',
                'previous_not_online', 'tool_changed', 'config_changed', 'store_changed',
                'expired')

_HEX = re.compile(r'[0-9a-f]{64}')
_PATH = re.compile(r'[0-9a-f]{64}\.json')


class CacheError(ValueError):
    """Stable code; never echoes report content."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class HistoryEntry:
    scan_id: str
    generated_at: str
    mode: str
    tool: str
    coverage: str
    scope: str
    policy: tuple[str, tuple[str, ...]]
    input_name: str
    input_sha256: str
    manifest: str
    store: str
    counts: dict
    path: Path

    def as_json(self) -> dict:
        return {'scan_id': self.scan_id, 'generated_at': self.generated_at, 'mode': self.mode,
                'tool': self.tool, 'coverage': self.coverage, 'scope': self.scope,
                'public': {'mode': self.policy[0], 'packages': list(self.policy[1])},
                'input': {'name': self.input_name, 'sha256': self.input_sha256},
                'manifest': self.manifest, 'store': self.store, 'counts': self.counts}


@dataclass(frozen=True, slots=True)
class ReuseDecision:
    """Why a refresh was skipped, or why it was not; `entry` is never a guess."""

    state: str
    entry: HistoryEntry | None = None
    age_seconds: int | None = None
    window_seconds: int = 0

    @property
    def reused(self) -> bool:
        return self.state == 'reused'


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    text = value[:-1] + '+00:00' if value.endswith('Z') else value
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def humanize(seconds: int) -> str:
    """Age and window are read by humans; keep the unit next to the number."""
    if seconds < 60:
        return f'{seconds} 秒'
    if seconds < 3600:
        return f'{seconds // 60} 分钟'
    if seconds < 86400:
        hours = seconds / 3600
        return f'{hours:.1f}'.rstrip('0').rstrip('.') + ' 小时'
    days = seconds / 86400
    return f'{days:.1f}'.rstrip('0').rstrip('.') + ' 天'


def _fields(payload: object) -> dict:
    """Collect only the fields history and reuse reason about, strictly typed."""
    if not isinstance(payload, dict) or payload.get('schema') != SCHEMA:
        raise CacheError('invalid_report')
    try:
        scan, input_info = payload['scan'], payload['input']
        public = scan['config']['public']
        packages = public['packages']
        if not isinstance(packages, list):
            # A bare string would iterate into characters and look like a list.
            raise CacheError('invalid_report')
        fields = {
            'id': scan['id'], 'generated_at': scan['generated_at'], 'tool': scan['tool'],
            'mode': scan['mode'], 'scope': scan['config']['scope'],
            'policy': (public['mode'], tuple(packages)),
            'coverage': payload['coverage']['status'],
            'input_name': input_info['name'], 'input_sha256': input_info['sha256'],
            'manifest': payload['evidence']['manifest'], 'store': payload['evidence']['store'],
            'counts': payload['summary'],
        }
    except (KeyError, TypeError):
        raise CacheError('invalid_report') from None
    for name in ('id', 'input_sha256', 'manifest'):
        if not isinstance(fields[name], str) or _HEX.fullmatch(fields[name]) is None:
            raise CacheError('invalid_report')
    if not all(isinstance(fields[name], str) for name in ('tool', 'input_name', 'store', 'generated_at')):
        raise CacheError('invalid_report')
    if fields['mode'] not in MODES or fields['coverage'] not in COVERAGES:
        raise CacheError('invalid_report')
    if fields['scope'] not in SCOPES or fields['policy'][0] not in ('all', 'none', 'list'):
        raise CacheError('invalid_report')
    if not isinstance(fields['policy'][1], tuple) or not all(isinstance(x, str) for x in fields['policy'][1]):
        raise CacheError('invalid_report')
    if not isinstance(fields['counts'], dict) or _parse_time(fields['generated_at']) is None:
        raise CacheError('invalid_report')
    return fields


def _write(path: Path, raw: bytes) -> None:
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


def record_report(directory: Path, payload: object) -> Path:
    """Store one report payload; only an online run may become history.

    Offline replays and cached runs recreate an existing conclusion, so they
    carry no new evidence and must not be recorded as if they had scanned.
    """
    fields = _fields(payload)
    if fields['mode'] != 'online':
        raise CacheError('not_recordable')
    directory = Path(directory)
    path = directory / f"{fields['id']}.json"
    _write(path, json.dumps(payload, indent=2, ensure_ascii=False).encode() + b'\n')
    return path


def _entry(path: Path) -> HistoryEntry:
    try:
        payload = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError, UnicodeError):
        raise CacheError('unreadable_entry') from None
    fields = _fields(payload)
    if fields['id'] != path.stem:
        raise CacheError('history_id_mismatch')
    return HistoryEntry(fields['id'], fields['generated_at'], fields['mode'], fields['tool'],
                        fields['coverage'], fields['scope'], fields['policy'],
                        fields['input_name'], fields['input_sha256'], fields['manifest'],
                        fields['store'], fields['counts'], path)


def list_history(directory: Path) -> tuple[tuple[HistoryEntry, ...], tuple[str, ...]]:
    """Newest first; corrupt entries are reported, never silently dropped."""
    directory = Path(directory)
    if not directory.is_dir():
        return (), ()
    entries, problems = [], []
    for path in sorted(directory.iterdir()):
        if not _PATH.fullmatch(path.name):
            continue
        try:
            entries.append(_entry(path))
        except CacheError as exc:
            problems.append(f'{path.name}: {exc.code}')
    entries.sort(key=lambda item: (_parse_time(item.generated_at), item.scan_id), reverse=True)
    return tuple(entries), tuple(problems)


def load_entry(directory: Path, scan_id: str) -> dict:
    if not isinstance(scan_id, str) or _HEX.fullmatch(scan_id) is None:
        raise CacheError('invalid_scan_id')
    path = Path(directory) / f'{scan_id}.json'
    try:
        payload = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError, UnicodeError):
        raise CacheError('unknown_scan_id') from None
    if _fields(payload)['id'] != scan_id:
        raise CacheError('history_id_mismatch')
    return payload


def _same_config(entry: HistoryEntry, scope: str, policy: tuple[str, tuple[str, ...]]) -> bool:
    return entry.scope == scope and entry.policy == policy


def find_reusable(directory: Path, *, input_sha: str, tool: str, scope: str,
                  policy: tuple[str, tuple[str, ...]], store: str, max_age_seconds: int,
                  now: datetime | None = None) -> ReuseDecision:
    """Decide whether the newest run of this exact input may stand in for a refresh.

    Only an *online, complete* report is eligible. A newer partial run blocks
    reuse instead of being skipped over, because falling back to an older clean
    result would hide the fact that the last attempt failed.
    """
    if max_age_seconds <= 0:
        return ReuseDecision('disabled')
    entries, problems = list_history(directory)
    if problems:
        return ReuseDecision('previous_incomplete', window_seconds=max_age_seconds)
    if not entries:
        return ReuseDecision('no_history', window_seconds=max_age_seconds)
    same_input = [entry for entry in entries if entry.input_sha256 == input_sha]
    if not same_input:
        return ReuseDecision('input_changed', entries[0], window_seconds=max_age_seconds)
    newest = same_input[0]
    age = None
    moment = _parse_time(newest.generated_at)
    if moment is not None:
        current = now or datetime.now(timezone.utc)
        elapsed = (current - moment).total_seconds()
        if elapsed < 0 or elapsed > max_age_seconds:
            return ReuseDecision('expired', newest, int(elapsed) if elapsed >= 0 else None,
                                 max_age_seconds)
        age = int(elapsed)
        # Second-resolution timestamps cannot order a simultaneous failed refresh.
        if any(entry.coverage != 'complete' and _parse_time(entry.generated_at) == moment
               for entry in same_input):
            return ReuseDecision('previous_incomplete', newest, age, max_age_seconds)
    if newest.mode != 'online':
        return ReuseDecision('previous_not_online', newest, age, max_age_seconds)
    if newest.tool != tool:
        return ReuseDecision('tool_changed', newest, age, max_age_seconds)
    if not _same_config(newest, scope, policy):
        return ReuseDecision('config_changed', newest, age, max_age_seconds)
    if newest.store != store:
        return ReuseDecision('store_changed', newest, age, max_age_seconds)
    if newest.coverage != 'complete':
        return ReuseDecision('previous_incomplete', newest, age, max_age_seconds)
    if age is None or age > max_age_seconds:
        return ReuseDecision('expired', newest, age, max_age_seconds)
    return ReuseDecision('reused', newest, age, max_age_seconds)
