"""Low side indicator store: current STIX objects, who reports them, and what was sent.

Change detection ignores ``modified``: the producer stamps every object it builds, so
comparing whole objects would turn every collection run into a full delta. An object gets a
new version, and is marked pending for the next delta, only when its content or its state
changes.

Each indicator is in one of three states (ADR 6):

- active: in force.
- expired: a version with ``valid_until`` equal to its ``modified`` was issued. That happens
  when every full-mode source that reported it missed it in ``expire_after_missing``
  consecutive full reads, or when nobody reported it for longer than the age limit of its
  type. A recent read never expires anything. When the indicator is reported again, a new
  version without ``valid_until`` makes it active again under the same id.
- revoked: a source said it is a false positive. STIX does not allow a new version of a
  revoked object, so the generation counter of the value moves on at once; if the value is
  reported again later, it is issued under the id of that next generation.

Expired and revoked objects are pruned once a snapshot without them has been sent and
``prune_inactive_after_days`` have passed since; the generation counter outlives them.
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
from crossfeed.stix.indicator import MAX_LABELS, Indicator
from crossfeed.stix.normalize import parse_stix_time, stix_time, to_stix

SCHEMA_VERSION = 1
SCHEMA = """
CREATE TABLE IF NOT EXISTS objects (
    id TEXT PRIMARY KEY,
    key TEXT NOT NULL,
    type TEXT NOT NULL,
    generation INTEGER NOT NULL,
    body BLOB NOT NULL,
    content_sha256 TEXT NOT NULL,
    owner TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'active',
    inactive_since TEXT,
    pending INTEGER NOT NULL DEFAULT 1,
    UNIQUE (key, generation)
);
CREATE INDEX IF NOT EXISTS objects_state ON objects (state, type, last_seen);
CREATE INDEX IF NOT EXISTS objects_pending ON objects (pending) WHERE pending = 1;
CREATE TABLE IF NOT EXISTS generations (
    key TEXT PRIMARY KEY,
    generation INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sightings (
    source TEXT NOT NULL,
    key TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    missed INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (source, key)
);
CREATE INDEX IF NOT EXISTS sightings_key ON sightings (key);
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
# Enough history for the last snapshot of any sensible schedule; older rows are dropped.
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
        producer_id: str,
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
                    self._revoke(key, now, result)
                    continue
                count += self._upsert(source, key, indicator, producer_id, now, count, result)
                db.execute("INSERT OR IGNORE INTO seen VALUES (?)", (key,))
            if mode is Mode.FULL:
                self._count_misses(source, expire_after_missing, now, result)
            db.execute(
                "INSERT INTO runs VALUES (?, ?, ?) "
                "ON CONFLICT (source, mode) DO UPDATE SET at = excluded.at",
                (source, str(mode), stix_time(now)),
            )
        return result

    def generation(self, key: str) -> int:
        row = self.db.execute("SELECT generation FROM generations WHERE key = ?", (key,)).fetchone()
        return 0 if row is None else row[0]

    def _current(self, key: str):
        return self.db.execute(
            "SELECT id, body, content_sha256, owner, state FROM objects"
            " WHERE key = ? AND generation = ?",
            (key, self.generation(key)),
        ).fetchone()

    def _upsert(self, source, key, indicator, producer_id, now, count, result) -> int:
        db = self.db
        stamp = stix_time(now)
        generation = self.generation(key)
        obj = to_stix(indicator, producer_id, now, generation)
        row = self._current(key)
        if row is None:
            if count >= self.max_objects:
                result.refused += 1
                return 0
            db.execute(
                "INSERT INTO objects (id, key, type, generation, body, content_sha256, owner,"
                " first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    obj["id"],
                    key,
                    str(indicator.type),
                    generation,
                    canonical_json(obj),
                    content_digest(obj),
                    source,
                    stamp,
                    stamp,
                ),
            )
            result.added += 1
        else:
            object_id, body, old_digest, owner, state = row
            previous = json.loads(body)
            # STIX keeps created fixed across versions. Without a first_seen from the feed,
            # valid_from would otherwise be "now" on every read and every read a change.
            obj["created"] = previous["created"]
            if indicator.first_seen is None:
                obj["valid_from"] = previous["valid_from"]
            digest = content_digest(obj)
            # One object per value: when two feeds report it with different details, the
            # body follows the source that reported it first while that source still does,
            # instead of flipping between them on every run.
            owner_reports = (
                owner == source
                or db.execute(
                    "SELECT 1 FROM sightings WHERE source = ? AND key = ?", (owner, key)
                ).fetchone()
            )
            changed = digest != old_digest and (owner == source or not owner_reports)
            if state == "expired" or changed:
                obj["modified"] = next_version_time(previous, now)
                db.execute(
                    "UPDATE objects SET body = ?, content_sha256 = ?, owner = ?,"
                    " state = 'active', inactive_since = NULL, pending = 1 WHERE id = ?",
                    (canonical_json(obj), content_digest(obj), source, object_id),
                )
                if state == "expired":
                    result.reactivated += 1
                else:
                    result.updated += 1
            else:
                result.unchanged += 1
            db.execute("UPDATE objects SET last_seen = ? WHERE id = ?", (stamp, object_id))
        db.execute(
            "INSERT INTO sightings (source, key, last_seen, missed) VALUES (?, ?, ?, 0) "
            "ON CONFLICT (source, key) DO UPDATE SET last_seen = excluded.last_seen, missed = 0",
            (source, key, stamp),
        )
        return 1 if row is None else 0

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

    def _revoke(self, key: str, now: datetime, result: ApplyResult) -> None:
        """A definite false positive: final for this id, next generation for the value."""
        db = self.db
        row = self._current(key)
        db.execute("DELETE FROM sightings WHERE key = ?", (key,))
        if row is None:
            return
        self._set_inactive(row[0], row[1], "revoked", now)
        db.execute(
            "INSERT INTO generations VALUES (?, ?) "
            "ON CONFLICT (key) DO UPDATE SET generation = excluded.generation",
            (key, self.generation(key) + 1),
        )
        result.revoked += 1

    def _count_misses(self, source, expire_after_missing, now, result) -> None:
        db = self.db
        db.execute(
            "UPDATE sightings SET missed = missed + 1 "
            "WHERE source = ? AND key NOT IN (SELECT key FROM seen)",
            (source,),
        )
        limit = (source, expire_after_missing)
        gone = [
            row[0]
            for row in db.execute(
                "SELECT key FROM sightings WHERE source = ? AND missed >= ?", limit
            )
        ]
        db.execute("DELETE FROM sightings WHERE source = ? AND missed >= ?", limit)
        for key in gone:
            if db.execute("SELECT 1 FROM sightings WHERE key = ?", (key,)).fetchone():
                continue
            row = self._current(key)
            if row is not None and row[4] == "active":
                self._set_inactive(row[0], row[1], "expired", now)
                result.expired += 1

    def expire_aged(self, now: datetime, max_age_days: dict[str, int]) -> int:
        """Expire active indicators nobody reported for longer than their type's limit."""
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

    def pending_objects(self) -> list[dict[str, Any]]:
        rows = self.db.execute("SELECT body FROM objects WHERE pending = 1 ORDER BY id")
        return [json.loads(row[0]) for row in rows]

    def active_objects(self) -> list[dict[str, Any]]:
        rows = self.db.execute("SELECT body FROM objects WHERE state = 'active' ORDER BY id")
        return [json.loads(row[0]) for row in rows]

    def mark_sent(
        self,
        stream: str,
        epoch: int,
        sequence: int,
        kind: str,
        created: str,
        object_ids: list[str],
    ) -> None:
        """Record a transfer and clear what it carried from the next delta.

        A snapshot carries every active object and the receiver replaces its view with it,
        which also settles expirations and revocations, so a snapshot clears everything.
        """
        digest = hashlib.sha256("\n".join(sorted(object_ids)).encode()).hexdigest()
        db = self.db
        with _Transaction(db):
            db.execute(
                "INSERT INTO sent VALUES (?, ?, ?, ?, ?, ?, ?)",
                (stream, epoch, sequence, kind, created, len(object_ids), digest),
            )
            if kind == "snapshot":
                db.execute("UPDATE objects SET pending = 0 WHERE pending = 1")
            else:
                db.executemany(
                    "UPDATE objects SET pending = 0 WHERE id = ?", [(i,) for i in object_ids]
                )
            db.execute(
                "DELETE FROM sent WHERE rowid NOT IN"
                " (SELECT rowid FROM sent ORDER BY epoch DESC, sequence DESC LIMIT ?)",
                (KEEP_SENT_ROWS,),
            )

    def prune(self, now: datetime, after_days: int) -> int:
        """Drop inactive objects once a snapshot without them is ``after_days`` old.

        Only objects whose last version went out are considered. Generation counters stay,
        so a pruned revoked id is never issued again.
        """
        snapshots = sorted(
            datetime.fromisoformat(row[0])
            for row in self.db.execute("SELECT created FROM sent WHERE kind = 'snapshot'")
        )
        cutoff = now - timedelta(days=after_days)
        doomed = []
        for object_id, key, state, since in self.db.execute(
            "SELECT id, key, state, inactive_since FROM objects"
            " WHERE state != 'active' AND pending = 0"
        ):
            inactive = parse_stix_time(since)
            first = next((s for s in snapshots if s > inactive), None)
            if first is not None and first <= cutoff:
                doomed.append((object_id, key, state))
        with _Transaction(self.db):
            for object_id, key, state in doomed:
                self.db.execute("DELETE FROM objects WHERE id = ?", (object_id,))
                if state == "expired":
                    self.db.execute("DELETE FROM sightings WHERE key = ?", (key,))
        return len(doomed)

    def last_snapshot(self, stream: str, epoch: int) -> datetime | None:
        row = self.db.execute(
            "SELECT max(created) FROM sent WHERE stream = ? AND epoch = ? AND kind = 'snapshot'",
            (stream, epoch),
        ).fetchone()
        return None if row[0] is None else datetime.fromisoformat(row[0])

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
