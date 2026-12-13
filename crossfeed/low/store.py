"""Low side indicator store: current STIX objects per source, and what was sent on each stream.

Each source has its own object for a value (ADR 7): its own id, body and lifecycle. Two
feeds that report the same value never overwrite each other, and one feed dropping a value
says nothing about the other; receivers join the sources.

Change detection ignores ``modified``: the producer stamps every object it builds, so
comparing whole objects would turn every collection run into a full delta. An object gets a
new version, and is marked pending for the next transfer on its stream, only when its
content or its state changes.

Each indicator is in one of three states (ADR 6):

- active: in force.
- expired: a version with ``valid_until`` equal to its ``modified`` was issued. That happens
  when its source left it out of ``expire_after_missing`` consecutive full reads, or when
  the source has not reported it for longer than the age limit of its type. A recent read
  never expires anything. When the source reports it again, a new version without
  ``valid_until`` makes it active again under the same id.
- revoked: the source said it is a false positive. STIX does not allow a new version of a
  revoked object, so the generation counter of the value moves on at once; if the source
  reports the value again later, it is issued under the id of that next generation.

Expired and revoked objects are pruned once a snapshot of their stream without them has been
sent and ``prune_inactive_after_days`` have passed since; the generation counter outlives
them.
"""

import dataclasses
import hashlib
import json
import sqlite3
from collections.abc import Iterable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from crossfeed.contract.canonical import canonical_json
from crossfeed.errors import CrossfeedError
from crossfeed.low.sources.base import Mode
from crossfeed.low.streams import Stream, shard_of
from crossfeed.stix.indicator import MAX_LABELS, Indicator
from crossfeed.stix.normalize import parse_stix_time, stix_time, to_stix

# 3: indicators are created by their source's identity, not the producer's.
SCHEMA_VERSION = 3
SCHEMA = """
CREATE TABLE IF NOT EXISTS objects (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    key TEXT NOT NULL,
    type TEXT NOT NULL,
    generation INTEGER NOT NULL,
    body BLOB NOT NULL,
    content_sha256 TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    missed INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'active',
    inactive_since TEXT,
    pending INTEGER NOT NULL DEFAULT 1,
    UNIQUE (source, key, generation)
);
CREATE INDEX IF NOT EXISTS objects_source ON objects (source, state);
CREATE INDEX IF NOT EXISTS objects_age ON objects (state, type, last_seen);
CREATE INDEX IF NOT EXISTS objects_pending ON objects (source) WHERE pending = 1;
CREATE TABLE IF NOT EXISTS generations (
    source TEXT NOT NULL,
    key TEXT NOT NULL,
    generation INTEGER NOT NULL,
    PRIMARY KEY (source, key)
);
CREATE TABLE IF NOT EXISTS runs (
    source TEXT NOT NULL,
    mode TEXT NOT NULL,
    at TEXT NOT NULL,
    PRIMARY KEY (source, mode)
);
CREATE TABLE IF NOT EXISTS attempts (
    source TEXT NOT NULL,
    mode TEXT NOT NULL,
    at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS streams (
    name TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    shard INTEGER NOT NULL,
    shards INTEGER NOT NULL,
    open INTEGER NOT NULL,
    snapshot_bytes INTEGER
);
CREATE TABLE IF NOT EXISTS sent (
    stream TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    sequence INTEGER NOT NULL,
    kind TEXT NOT NULL,
    created TEXT NOT NULL,
    object_count INTEGER NOT NULL,
    object_ids_sha256 TEXT NOT NULL,
    PRIMARY KEY (stream, epoch, sequence)
);
"""
# Per stream: enough history for the last snapshot of any sensible schedule.
KEEP_SENT_ROWS = 1000


class StoreError(CrossfeedError):
    """The indicator store cannot be opened or updated."""


@dataclasses.dataclass
class ApplyResult:
    added: int = 0
    updated: int = 0
    unchanged: int = 0
    reactivated: int = 0
    expired: int = 0
    revoked: int = 0
    refused: int = 0


@dataclasses.dataclass
class Changes:
    """What changed for one source since a point in time, by the store's own clock.

    ``added`` and ``ended`` count objects that were respectively absent and active at that
    point; an object that came and went in between is in neither count but still in
    ``objects``, which holds the current version of everything that changed.
    """

    added: int = 0
    changed: int = 0
    ended: int = 0
    objects: list[dict[str, Any]] = dataclasses.field(default_factory=list)


@dataclasses.dataclass(frozen=True)
class StreamRecord:
    """What the store knows about a stream it has sent on."""

    stream: Stream
    open: bool
    snapshot_bytes: int | None


def merge_duplicates(indicators: Iterable[Indicator]) -> list[Indicator]:
    """Fold rows for the same observable into one, independent of their order.

    Feeds list the same value more than once with different details. Letting the last row
    win would make the stored version depend on row order, and every read a change. A
    false-positive flag on any of the rows wins.
    """
    groups: dict[tuple[str, str], list[Indicator]] = {}
    for indicator in indicators:
        groups.setdefault((indicator.type, indicator.value), []).append(indicator)
    merged = []
    for group in groups.values():
        if len(group) == 1:
            merged.append(group[0])
            continue
        seen = [i.first_seen for i in group if i.first_seen is not None]
        confidence = [i.confidence for i in group if i.confidence is not None]
        families = sorted({i.malware_family for i in group if i.malware_family})
        labels = sorted({label for i in group for label in i.labels})[:MAX_LABELS]
        merged.append(
            dataclasses.replace(
                group[0],
                first_seen=min(seen) if seen else None,
                confidence=max(confidence) if confidence else None,
                malware_family=families[0] if families else None,
                labels=tuple(labels),
                revoked=any(i.revoked for i in group),
            )
        )
    return merged


def content_digest(obj: dict[str, Any]) -> str:
    content = {key: value for key, value in obj.items() if key != "modified"}
    return hashlib.sha256(canonical_json(content)).hexdigest()


def next_version_time(previous: dict[str, Any], now: datetime) -> str:
    """A new version's ``modified``: strictly after the old one, and after ``valid_from``.

    The second bound keeps ``valid_until = modified`` later than ``valid_from``, as STIX
    requires, even when a feed dated an indicator ahead of our clock.
    """
    floor = max(parse_stix_time(previous["modified"]), parse_stix_time(previous["valid_from"]))
    return stix_time(max(now, floor + timedelta(milliseconds=1)))


class _Transaction:
    def __init__(self, db: sqlite3.Connection) -> None:
        self.db = db

    def __enter__(self) -> None:
        self.db.execute("BEGIN IMMEDIATE")

    def __exit__(self, kind, value, traceback) -> None:
        self.db.execute("COMMIT" if kind is None else "ROLLBACK")


class Store:
    def __init__(self, path: Path, max_objects: int, durable: bool = True) -> None:
        """``durable=False`` skips the fsync after each transaction; for tests only."""
        self.max_objects = max_objects
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.db = sqlite3.connect(path, isolation_level=None)
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute(f"PRAGMA synchronous={'FULL' if durable else 'OFF'}")
            version = self.db.execute("PRAGMA user_version").fetchone()[0]
            exists = self.db.execute(
                "SELECT 1 FROM sqlite_master WHERE name = 'objects'"
            ).fetchone()
            if version != SCHEMA_VERSION and (version != 0 or exists):
                raise StoreError(
                    f"store {path} has schema {version}, expected {SCHEMA_VERSION}; move it away"
                )
            self.db.executescript(SCHEMA)
            self.db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        except sqlite3.Error as error:
            raise StoreError(f"cannot open store {path}: {error}") from None
        self.db.create_function("shard", 2, shard_of, deterministic=True)

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # Reads from sources -----------------------------------------------------------------

    def apply(
        self,
        source: str,
        mode: Mode,
        indicators: Iterable[Indicator],
        now: datetime,
        expire_after_missing: int,
    ) -> ApplyResult:
        """Record one read of a source in a single transaction."""
        result = ApplyResult()
        db = self.db
        with _Transaction(db):
            db.execute("CREATE TEMP TABLE IF NOT EXISTS seen (key TEXT PRIMARY KEY)")
            db.execute("DELETE FROM seen")
            count = db.execute("SELECT count(*) FROM objects").fetchone()[0]
            for indicator in merge_duplicates(indicators):
                key = f"{indicator.type}:{indicator.value}"
                if indicator.revoked:
                    self._revoke(source, key, now, result)
                    continue
                count += self._upsert(source, key, indicator, now, count, result)
                db.execute("INSERT OR IGNORE INTO seen VALUES (?)", (key,))
            if mode is Mode.FULL:
                self._count_misses(source, expire_after_missing, now, result)
            db.execute(
                "INSERT INTO runs VALUES (?, ?, ?) "
                "ON CONFLICT (source, mode) DO UPDATE SET at = excluded.at",
                (source, str(mode), stix_time(now)),
            )
        return result

    def generation(self, source: str, key: str) -> int:
        row = self.db.execute(
            "SELECT generation FROM generations WHERE source = ? AND key = ?", (source, key)
        ).fetchone()
        return 0 if row is None else row[0]

    def _current(self, source: str, key: str, generation: int):
        return self.db.execute(
            "SELECT id, body, content_sha256, state FROM objects"
            " WHERE source = ? AND key = ? AND generation = ?",
            (source, key, generation),
        ).fetchone()

    def _upsert(self, source, key, indicator, now, count, result) -> int:
        db = self.db
        stamp = stix_time(now)
        generation = self.generation(source, key)
        obj = to_stix(indicator, now, source=source, generation=generation)
        row = self._current(source, key, generation)
        if row is None:
            if count >= self.max_objects:
                result.refused += 1
                return 0
            db.execute(
                "INSERT INTO objects (id, source, key, type, generation, body, content_sha256,"
                " first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    obj["id"],
                    source,
                    key,
                    str(indicator.type),
                    generation,
                    canonical_json(obj),
                    content_digest(obj),
                    stamp,
                    stamp,
                ),
            )
            result.added += 1
            return 1
        object_id, body, old_digest, state = row
        previous = json.loads(body)
        # STIX keeps created fixed across versions. Without a first_seen from the feed,
        # valid_from would otherwise be "now" on every read and every read a change.
        obj["created"] = previous["created"]
        if indicator.first_seen is None:
            obj["valid_from"] = previous["valid_from"]
        if state == "expired" or content_digest(obj) != old_digest:
            obj["modified"] = next_version_time(previous, now)
            db.execute(
                "UPDATE objects SET body = ?, content_sha256 = ?, state = 'active',"
                " inactive_since = NULL, pending = 1 WHERE id = ?",
                (canonical_json(obj), content_digest(obj), object_id),
            )
            if state == "expired":
                result.reactivated += 1
            else:
                result.updated += 1
        else:
            result.unchanged += 1
        db.execute("UPDATE objects SET last_seen = ?, missed = 0 WHERE id = ?", (stamp, object_id))
        return 0

    def _set_inactive(self, object_id: str, body: bytes, state: str, now: datetime) -> None:
        obj = json.loads(body)
        obj["modified"] = next_version_time(obj, now)
        if state == "revoked":
            obj["revoked"] = True
        else:
            obj["valid_until"] = obj["modified"]
        self.db.execute(
            "UPDATE objects SET body = ?, content_sha256 = ?, state = ?, inactive_since = ?,"
            " pending = 1 WHERE id = ?",
            (canonical_json(obj), content_digest(obj), state, stix_time(now), object_id),
        )

    def _revoke(self, source: str, key: str, now: datetime, result: ApplyResult) -> None:
        """A definite false positive: final for this id, next generation for the value."""
        generation = self.generation(source, key)
        row = self._current(source, key, generation)
        if row is None:
            return
        self._set_inactive(row[0], row[1], "revoked", now)
        self.db.execute(
            "INSERT INTO generations VALUES (?, ?, ?) "
            "ON CONFLICT (source, key) DO UPDATE SET generation = excluded.generation",
            (source, key, generation + 1),
        )
        result.revoked += 1

    def _count_misses(self, source, expire_after_missing, now, result) -> None:
        db = self.db
        db.execute(
            "UPDATE objects SET missed = missed + 1 "
            "WHERE source = ? AND state = 'active' AND key NOT IN (SELECT key FROM seen)",
            (source,),
        )
        gone = db.execute(
            "SELECT id, body FROM objects WHERE source = ? AND state = 'active' AND missed >= ?",
            (source, expire_after_missing),
        ).fetchall()
        for object_id, body in gone:
            self._set_inactive(object_id, body, "expired", now)
        result.expired += len(gone)

    def expire_aged(self, now: datetime, max_age_days: dict[str, int]) -> int:
        """Expire active indicators their source has not reported for longer than the limit."""
        expired = 0
        with _Transaction(self.db):
            for kind, days in sorted(max_age_days.items()):
                if days <= 0:
                    continue
                cutoff = stix_time(now - timedelta(days=days))
                rows = self.db.execute(
                    "SELECT id, body FROM objects"
                    " WHERE state = 'active' AND type = ? AND last_seen < ?",
                    (kind, cutoff),
                ).fetchall()
                for object_id, body in rows:
                    self._set_inactive(object_id, body, "expired", now)
                expired += len(rows)
        return expired

    # Transfers --------------------------------------------------------------------------

    def snapshot_objects(self, stream: Stream) -> list[dict[str, Any]]:
        """Every active object of the stream, and the last version of any that ended since
        the stream's previous transfer.

        A snapshot due right after an indicator ended would otherwise drop it silently. The
        hash list cannot tell the difference, but a TAXII client that already holds the
        indicator learns that it ended only from that version.
        """
        rows = self.db.execute(
            "SELECT body FROM objects WHERE source = ? AND (state = 'active' OR pending = 1)"
            " AND shard(id, ?) = ? ORDER BY id",
            (stream.source, stream.shards, stream.shard),
        )
        return [json.loads(row[0]) for row in rows]

    def changes_since(self, stream: Stream, since: datetime | None) -> Changes:
        """Objects of the stream with a version newer than ``since``, from any kind of read.

        A new version is stamped with the read that made it: ``first_seen`` for a new
        object, ``inactive_since`` for an ending, ``modified`` for anything else. Pending
        flags cannot answer this, because transfers clear them every cycle. One stream at a
        time, like a snapshot, so that memory stays bounded by the size of a shard.
        """
        stamp = "" if since is None else stix_time(since)
        rows = self.db.execute(
            "SELECT body, first_seen > :at, state FROM objects WHERE source = :source"
            " AND shard(id, :shards) = :shard AND (first_seen > :at OR inactive_since > :at"
            " OR json_extract(CAST(body AS TEXT), '$.modified') > :at) ORDER BY id",
            {"source": stream.source, "shards": stream.shards, "shard": stream.shard, "at": stamp},
        )
        changes = Changes()
        for body, new, state in rows:
            changes.objects.append(json.loads(body))
            if state == "active":
                if new:
                    changes.added += 1
                else:
                    changes.changed += 1
            elif not new:
                changes.ended += 1
        return changes

    def missing(self, source: str) -> int:
        """Active objects the source left out of its latest full read, not yet expired."""
        return self.db.execute(
            "SELECT count(*) FROM objects WHERE source = ? AND state = 'active' AND missed > 0",
            (source,),
        ).fetchone()[0]

    def active_count(self, source: str) -> int:
        return self.db.execute(
            "SELECT count(*) FROM objects WHERE source = ? AND state = 'active'", (source,)
        ).fetchone()[0]

    def pending_objects(self, stream: Stream) -> list[dict[str, Any]]:
        """Objects of the stream with a version the receiver has not been sent yet."""
        rows = self.db.execute(
            "SELECT body FROM objects WHERE source = ? AND pending = 1"
            " AND shard(id, ?) = ? ORDER BY id",
            (stream.source, stream.shards, stream.shard),
        )
        return [json.loads(row[0]) for row in rows]

    def mark_sent(
        self,
        stream: Stream,
        epoch: int,
        sequence: int,
        kind: str,
        created: str,
        object_ids: list[str],
        *,
        closing: bool = False,
        decoded_bytes: int | None = None,
    ) -> None:
        """Record a transfer and clear what it carried from the stream's next delta.

        A snapshot carries every active object of its stream and every pending ending, and
        the receiver replaces its view of the stream with it, so a snapshot clears the whole
        stream. A closing snapshot is empty and clears nothing:
        whatever was on the stream now belongs to another one, or to a source that is off.
        """
        digest = hashlib.sha256("\n".join(sorted(object_ids)).encode()).hexdigest()
        db = self.db
        with _Transaction(db):
            db.execute(
                "INSERT INTO sent VALUES (?, ?, ?, ?, ?, ?, ?)",
                (stream.name, epoch, sequence, kind, created, len(object_ids), digest),
            )
            if kind == "snapshot":
                if not closing:
                    db.execute(
                        "UPDATE objects SET pending = 0"
                        " WHERE pending = 1 AND source = ? AND shard(id, ?) = ?",
                        (stream.source, stream.shards, stream.shard),
                    )
                db.execute(
                    "INSERT INTO streams VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (name) DO UPDATE"
                    " SET source = excluded.source, shard = excluded.shard,"
                    " shards = excluded.shards, open = excluded.open,"
                    " snapshot_bytes = excluded.snapshot_bytes",
                    (
                        stream.name,
                        stream.source,
                        stream.shard,
                        stream.shards,
                        int(not closing),
                        decoded_bytes,
                    ),
                )
            else:
                db.executemany(
                    "UPDATE objects SET pending = 0 WHERE id = ?", [(i,) for i in object_ids]
                )
            db.execute(
                "DELETE FROM sent WHERE stream = ? AND rowid NOT IN (SELECT rowid FROM sent"
                " WHERE stream = ? ORDER BY epoch DESC, sequence DESC LIMIT ?)",
                (stream.name, stream.name, KEEP_SENT_ROWS),
            )

    def record_snapshot_size(self, stream: Stream, decoded_bytes: int) -> None:
        """Remember the size of a snapshot that could not be sent, for the metrics.

        A stream that never sent a snapshot is recorded as closed, so it is still treated as
        one that needs its first snapshot.
        """
        with _Transaction(self.db):
            self.db.execute(
                "INSERT INTO streams VALUES (?, ?, ?, ?, 0, ?)"
                " ON CONFLICT (name) DO UPDATE SET snapshot_bytes = excluded.snapshot_bytes",
                (stream.name, stream.source, stream.shard, stream.shards, decoded_bytes),
            )

    def streams(self) -> list[StreamRecord]:
        rows = self.db.execute(
            "SELECT source, shard, shards, open, snapshot_bytes FROM streams ORDER BY name"
        )
        return [
            StreamRecord(Stream(source, shard, shards), bool(is_open), size)
            for source, shard, shards, is_open, size in rows
        ]

    def prune(self, now: datetime, after_days: int, streams: Iterable[Stream]) -> int:
        """Drop inactive objects once a snapshot of their stream after they ended is old
        enough; later snapshots no longer carry them.

        Only objects whose last version went out are considered. Generation counters stay,
        so a pruned revoked id is never issued again.
        """
        cutoff = now - timedelta(days=after_days)
        doomed = []
        for stream in streams:
            snapshots = sorted(
                datetime.fromisoformat(row[0])
                for row in self.db.execute(
                    "SELECT created FROM sent WHERE stream = ? AND kind = 'snapshot'",
                    (stream.name,),
                )
            )
            for object_id, since in self.db.execute(
                "SELECT id, inactive_since FROM objects WHERE source = ? AND state != 'active'"
                " AND pending = 0 AND shard(id, ?) = ?",
                (stream.source, stream.shards, stream.shard),
            ):
                inactive = parse_stix_time(since)
                first = next((s for s in snapshots if s > inactive), None)
                if first is not None and first <= cutoff:
                    doomed.append((object_id,))
        with _Transaction(self.db):
            self.db.executemany("DELETE FROM objects WHERE id = ?", doomed)
        return len(doomed)

    def last_snapshot(self, stream: str, epoch: int) -> datetime | None:
        row = self.db.execute(
            "SELECT max(created) FROM sent WHERE stream = ? AND epoch = ? AND kind = 'snapshot'",
            (stream, epoch),
        ).fetchone()
        return None if row[0] is None else datetime.fromisoformat(row[0])

    def deltas_since_snapshot(self, stream: str, limit: int) -> list[tuple[int, int]]:
        """(epoch, sequence) of the stream's last ``limit`` deltas after its latest snapshot,
        oldest first.

        Older deltas are of no use to anyone: a receiver that missed the snapshot after them
        cannot get past it with deltas, and one that has it has them.
        """
        latest = self.latest_sent(stream)
        if latest is None or limit <= 0:
            return []
        epoch = latest[0]
        row = self.db.execute(
            "SELECT max(sequence) FROM sent WHERE stream = ? AND epoch = ? AND kind = 'snapshot'",
            (stream, epoch),
        ).fetchone()
        if row[0] is None:
            return []
        rows = self.db.execute(
            "SELECT sequence FROM sent WHERE stream = ? AND epoch = ? AND kind = 'delta'"
            " AND sequence > ? ORDER BY sequence DESC LIMIT ?",
            (stream, epoch, row[0], limit),
        )
        return sorted((epoch, sequence) for (sequence,) in rows)

    def latest_sent(self, stream: str) -> tuple[int, int] | None:
        row = self.db.execute(
            "SELECT epoch, sequence FROM sent WHERE stream = ? ORDER BY epoch DESC, sequence DESC",
            (stream,),
        ).fetchone()
        return None if row is None else (row[0], row[1])

    # Schedule ---------------------------------------------------------------------------

    def last_run(self, source: str, mode: Mode) -> datetime | None:
        row = self.db.execute(
            "SELECT at FROM runs WHERE source = ? AND mode = ?", (source, str(mode))
        ).fetchone()
        return None if row is None else datetime.fromisoformat(row[0])

    def record_attempt(self, source: str, mode: Mode, now: datetime) -> None:
        with _Transaction(self.db):
            self.db.execute(
                "INSERT INTO attempts VALUES (?, ?, ?)", (source, str(mode), stix_time(now))
            )
            self.db.execute(
                "DELETE FROM attempts WHERE at < ?", (stix_time(now - timedelta(days=2)),)
            )

    def attempts(self, source: str, mode: Mode, since: datetime) -> list[datetime]:
        rows = self.db.execute(
            "SELECT at FROM attempts WHERE source = ? AND mode = ? AND at >= ? ORDER BY at",
            (source, str(mode), stix_time(since)),
        )
        return [datetime.fromisoformat(row[0]) for row in rows]

    def counts(self) -> dict[str, int]:
        rows = dict(self.db.execute("SELECT state, count(*) FROM objects GROUP BY state"))
        pending = self.db.execute("SELECT count(*) FROM objects WHERE pending = 1").fetchone()[0]
        return {
            "active": rows.get("active", 0),
            "expired": rows.get("expired", 0),
            "revoked": rows.get("revoked", 0),
            "pending": pending,
        }
