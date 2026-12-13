"""The TAXII server's view of what the high side received, kept in SQLite.

The view is the union of all streams (ADR 7): an object is in the collection while at least
one stream holds it. Each stream holds what its last snapshot carried plus what its deltas
added since, exactly as the hash list counts it. Only the latest version of an object is
kept; that is all a STIX consumer acts on, and TAXII does not require a server to keep
older ones.

Passive versions (revoked, or expired by ``valid_until``) are served as long as a stream
holds them and for ``keep_ended_days`` after they arrived, so that a client that fetched an
indicator earlier learns that it ended. An active object that no stream holds any more is
dropped at once.

The receiver updates the index as a sink, transfer by transfer; the TAXII server only reads
it. If the index is lost, ``rebuild`` replays the archive: for every stream, its last snapshot
and the deltas after it. Endings that arrived before those snapshots are not replayed.

``date_added`` is the receiver's clock when a version entered the index, made strictly
increasing so that it can serve as the pagination key. It orders the server's own answers and
plays no part in deciding what is in force.
"""

import json
import logging
import re
import sqlite3
import threading
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from crossfeed.contract import Kind, Manifest
from crossfeed.errors import CrossfeedError
from crossfeed.high.allowlist import AllowList
from crossfeed.stix import is_passive, observable_from_pattern

log = logging.getLogger(__name__)

SCHEMA_VERSION = 1
SCHEMA = """
CREATE TABLE objects (
    id TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    version TEXT NOT NULL,
    version_us INTEGER NOT NULL,
    spec_version TEXT NOT NULL,
    body TEXT NOT NULL,
    added INTEGER NOT NULL UNIQUE,
    passive INTEGER NOT NULL,
    observable_type TEXT,
    observable_value TEXT
);
CREATE INDEX objects_observable ON objects (observable_type, observable_value);
CREATE TABLE held (
    stream TEXT NOT NULL,
    id TEXT NOT NULL,
    PRIMARY KEY (stream, id)
) WITHOUT ROWID;
CREATE INDEX held_id ON held (id);
CREATE TABLE streams (
    name TEXT PRIMARY KEY,
    epoch INTEGER NOT NULL,
    sequence INTEGER NOT NULL
);
"""

ARCHIVE_NAME = re.compile(r"^(\d{12})-(snapshot|delta)\.json$")
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


class TaxiiIndexError(CrossfeedError):
    pass


def to_micros(moment: datetime) -> int:
    delta = moment - EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def from_micros(value: int) -> datetime:
    return EPOCH + timedelta(microseconds=value)


def taxii_time(value: int) -> str:
    """A date_added or version in microseconds, as a TAXII timestamp."""
    return from_micros(value).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_taxii_time(value: str) -> int:
    """Microseconds since the epoch; ValueError for anything but a UTC timestamp."""
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z", value)
    if match is None:
        raise ValueError(f"not a UTC timestamp: {value[:40]!r}")
    whole = datetime.fromisoformat(match.group(1)).replace(tzinfo=UTC)
    # STIX allows any precision; finer than a microsecond is cut off.
    fraction = (match.group(2) or "").ljust(6, "0")[:6]
    return to_micros(whole) + int(fraction)


@dataclass(frozen=True)
class Entry:
    id: str
    version: str
    added: int
    body: str


@dataclass
class Page:
    entries: list[Entry] = field(default_factory=list)
    more: bool = False
    next: str | None = None


def connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
    db.execute("PRAGMA journal_mode = WAL")
    db.execute("PRAGMA synchronous = NORMAL")
    db.execute("PRAGMA busy_timeout = 5000")
    return db


def describe(obj: Any) -> tuple | None:
    """The index row for one STIX object, or None if it cannot be indexed."""
    if not isinstance(obj, dict):
        return None
    object_id, kind = obj.get("id"), obj.get("type")
    if not isinstance(object_id, str) or not isinstance(kind, str) or len(object_id) > 256:
        return None
    version = obj.get("modified") or obj.get("created")
    try:
        version_us = parse_taxii_time(version) if isinstance(version, str) else None
        passive = is_passive(obj)
    except ValueError:
        return None
    if version_us is None:
        return None
    observable = None
    if kind == "indicator" and isinstance(obj.get("pattern"), str):
        observable = observable_from_pattern(obj["pattern"])
    spec = obj.get("spec_version", "2.1")
    return (
        object_id,
        kind,
        version,
        version_us,
        spec if isinstance(spec, str) else "2.1",
        json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False),
        int(passive),
        None if observable is None else str(observable[0]),
        None if observable is None else observable[1],
    )


class TaxiiIndex:
    """Writes the index; one writer at a time, the receiver. Also usable as a sink."""

    def __init__(
        self,
        path: Path,
        keep_ended_days: int = 30,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.path = path
        self.keep_ended = timedelta(days=keep_ended_days)
        self.clock = clock
        self.db = connect(path)
        version = self.db.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            self.db.executescript(SCHEMA)
            self.db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        elif version != SCHEMA_VERSION:
            raise TaxiiIndexError(
                f"index {path} has schema {version}, expected {SCHEMA_VERSION}; delete it to "
                "rebuild it from the archive"
            )

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> "TaxiiIndex":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def apply(self, manifest: Manifest, bundle: dict[str, Any]) -> None:
        self.apply_bundle(manifest.stream, manifest.epoch, manifest.sequence, manifest.kind, bundle)

    def apply_bundle(
        self,
        stream: str,
        epoch: int,
        sequence: int,
        kind: Kind,
        bundle: dict[str, Any],
        now: datetime | None = None,
    ) -> None:
        rows = []
        for obj in bundle.get("objects", []):
            row = describe(obj)
            if row is None:
                log.warning("%s/%d/%d: object not indexed", stream, epoch, sequence)
            else:
                rows.append(row)
        now = now or self.clock()
        db = self.db
        db.execute("BEGIN IMMEDIATE")
        try:
            last = db.execute("SELECT max(added) FROM objects").fetchone()[0] or 0
            stamp = max(to_micros(now), last + 1)
            if kind is Kind.SNAPSHOT:
                db.execute("DELETE FROM held WHERE stream = ?", (stream,))
            for offset, row in enumerate(rows):
                db.execute(
                    "INSERT INTO objects (id, type, version, version_us, spec_version, body,"
                    " passive, observable_type, observable_value, added)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                    " ON CONFLICT (id) DO UPDATE SET type = excluded.type,"
                    " version = excluded.version, version_us = excluded.version_us,"
                    " spec_version = excluded.spec_version, body = excluded.body,"
                    " passive = excluded.passive, observable_type = excluded.observable_type,"
                    " observable_value = excluded.observable_value, added = excluded.added"
                    " WHERE excluded.version_us > objects.version_us",
                    (*row, stamp + offset),
                )
                db.execute("INSERT OR IGNORE INTO held VALUES (?, ?)", (stream, row[0]))
            db.execute(
                "INSERT INTO streams VALUES (?, ?, ?) ON CONFLICT (name) DO UPDATE"
                " SET epoch = excluded.epoch, sequence = excluded.sequence",
                (stream, epoch, sequence),
            )
            cutoff = to_micros(now - self.keep_ended)
            db.execute(
                "DELETE FROM objects WHERE NOT EXISTS (SELECT 1 FROM held WHERE held.id = "
                "objects.id) AND (passive = 0 OR added < ?)",
                (cutoff,),
            )
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise

    def streams(self) -> dict[str, tuple[int, int]]:
        rows = self.db.execute("SELECT name, epoch, sequence FROM streams")
        return {name: (epoch, sequence) for name, epoch, sequence in rows}


def archived_transfers(archive: Path) -> list[tuple[float, str, int, int, Kind, Path]]:
    """What a rebuild replays: per stream, the last snapshot of its last epoch and the deltas
    after it, ordered by when they were written."""
    replay = []
    if not archive.is_dir():
        return replay
    for stream_dir in sorted(p for p in archive.iterdir() if p.is_dir()):
        epochs = sorted(p for p in stream_dir.iterdir() if p.is_dir() and p.name.isdigit())
        if not epochs:
            continue
        files = []
        for path in epochs[-1].iterdir():
            match = ARCHIVE_NAME.match(path.name)
            if match:
                files.append((int(match.group(1)), Kind(match.group(2)), path))
        snapshots = [sequence for sequence, kind, _ in files if kind is Kind.SNAPSHOT]
        if not snapshots:
            log.warning("archive %s has no snapshot in its last epoch; skipped", stream_dir)
            continue
        start = max(snapshots)
        epoch = int(epochs[-1].name)
        for sequence, kind, path in sorted(files):
            if sequence >= start:
                written = path.stat().st_mtime
                replay.append((written, stream_dir.name, epoch, sequence, kind, path))
    replay.sort(key=lambda item: item[:4])
    return replay


def rebuild(path: Path, archive: Path, keep_ended_days: int = 30) -> int:
    """Build the index at ``path`` from the archive; returns the number of transfers read.

    The index is built next to its final name and moved into place, so a reader never sees
    a half-built one.
    """
    building = path.with_name(path.name + ".building")
    for leftover in (building, Path(f"{building}-wal"), Path(f"{building}-shm")):
        leftover.unlink(missing_ok=True)
    transfers = archived_transfers(archive)
    with TaxiiIndex(building, keep_ended_days) as index:
        for written, stream, epoch, sequence, kind, file in transfers:
            bundle = json.loads(file.read_text("utf-8"))
            when = datetime.fromtimestamp(written, UTC)
            index.apply_bundle(stream, epoch, sequence, kind, bundle, now=when)
        index.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    for stale in (path, Path(f"{path}-wal"), Path(f"{path}-shm")):
        stale.unlink(missing_ok=True)
    building.replace(path)
    Path(f"{building}-wal").unlink(missing_ok=True)
    Path(f"{building}-shm").unlink(missing_ok=True)
    log.info("index %s rebuilt from %d archived transfers", path, len(transfers))
    return len(transfers)


class IndexReader:
    """Queries for the TAXII server, with the allow list applied to every answer."""

    def __init__(self, path: Path, allow_list: AllowList | None = None) -> None:
        if not path.exists():
            raise TaxiiIndexError(f"index {path} does not exist; start the receiver with it first")
        self.path = path
        self.allow_list = allow_list
        # Requests run on several threads; one connection, used under a lock, is enough for
        # a read-only server of this size. The connection writes only its own temp table.
        self.lock = threading.Lock()
        self.db = connect(path)
        self.db.execute(
            "CREATE TEMP TABLE cleared (type TEXT, value TEXT, PRIMARY KEY (type, value))"
        )
        self._load_cleared()

    def close(self) -> None:
        self.db.close()

    def _load_cleared(self) -> None:
        entries = [] if self.allow_list is None else sorted(self.allow_list.entries)
        self.db.execute("DELETE FROM temp.cleared")
        self.db.executemany(
            "INSERT INTO temp.cleared VALUES (?, ?)", [(str(k), v) for k, v in entries]
        )

    def refresh(self) -> None:
        if self.allow_list is not None and self.allow_list.refresh():
            self._load_cleared()

    def page(
        self,
        *,
        limit: int,
        added_after: int | None = None,
        after: int | None = None,
        ids: Sequence[str] = (),
        types: Sequence[str] = (),
        versions: Iterable[int] = (),
        spec_versions: Sequence[str] = (),
    ) -> Page:
        """Entries in date_added order. ``after`` is the position a ``next`` token carries;
        ``versions`` empty means any version, which is the one version kept."""
        with self.lock:
            self.refresh()
            return self._page(limit, added_after, after, ids, types, versions, spec_versions)

    def _page(self, limit, added_after, after, ids, types, versions, spec_versions) -> Page:
        where = [
            "(EXISTS (SELECT 1 FROM held WHERE held.id = o.id) OR o.passive = 1)",
            "NOT EXISTS (SELECT 1 FROM temp.cleared c"
            " WHERE c.type = o.observable_type AND c.value = o.observable_value)",
        ]
        params: list[Any] = []
        start = max(value for value in (added_after, after, -1) if value is not None)
        where.append("o.added > ?")
        params.append(start)
        for column, values in (
            ("o.id", ids),
            ("o.type", types),
            ("o.version_us", list(versions)),
            ("o.spec_version", spec_versions),
        ):
            if values:
                where.append(f"{column} IN ({', '.join('?' for _ in values)})")
                params.extend(values)
        # The clauses are fixed text; every value the client sent is a bound parameter.
        query = "SELECT o.id, o.version, o.added, o.body FROM objects o WHERE "  # noqa: S608
        rows = self.db.execute(
            query + " AND ".join(where) + " ORDER BY o.added LIMIT ?",
            (*params, limit + 1),
        ).fetchall()
        entries = [Entry(*row) for row in rows[:limit]]
        more = len(rows) > limit
        return Page(entries, more, str(entries[-1].added) if more else None)
