"""Low side indicator store: current STIX objects, who reports them, and what was sent.

Change detection ignores ``modified``: the producer stamps every object it builds, so
comparing whole objects would turn every collection run into a full delta. An object gets a
new version, and is marked pending for the next delta, only when its content changes, when
it is new, or when it is revoked.

Revocation follows the read modes of the sources (see ``sources/base.py``). Each source that
reports an indicator holds a sighting of it. A recent read only refreshes sightings. A full
read counts, for every sighting of that source missing from the export, one more miss; after
``revoke_after`` consecutive misses the source no longer reports the indicator. An indicator
nobody reports any more is revoked. Sightings of recent-only sources are never dropped, so an
indicator such a source reported is never revoked.

Revocation is permanent, as STIX 2.1 requires: no later version of a revoked object may be
created. An indicator that shows up again after it was revoked is counted and left alone.
"""

import dataclasses
import hashlib
import json
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from crossfeed.contract.canonical import canonical_json
from crossfeed.errors import CrossfeedError
from crossfeed.low.sources.base import Mode
from crossfeed.stix.indicator import MAX_LABELS, Indicator
from crossfeed.stix.normalize import stix_time, to_stix

SCHEMA = """
CREATE TABLE IF NOT EXISTS objects (
    id TEXT PRIMARY KEY,
    body BLOB NOT NULL,
    content_sha256 TEXT NOT NULL,
    owner TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    pending INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS objects_pending ON objects (pending) WHERE pending = 1;
CREATE TABLE IF NOT EXISTS sightings (
    source TEXT NOT NULL,
    id TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    missed INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (source, id)
);
CREATE INDEX IF NOT EXISTS sightings_id ON sightings (id);
CREATE TABLE IF NOT EXISTS runs (
    source TEXT NOT NULL,
    mode TEXT NOT NULL,
    at TEXT NOT NULL,
    PRIMARY KEY (source, mode)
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


class StoreError(CrossfeedError):
    """The indicator store cannot be opened or updated."""


@dataclass
class ApplyResult:
    added: int = 0
    updated: int = 0
    unchanged: int = 0
    revoked: int = 0
    refused: int = 0
    seen_after_revocation: int = 0


def merge_duplicates(indicators: Iterable[Indicator]) -> list[Indicator]:
    """Fold rows for the same observable into one, independent of their order.

    Feeds list the same value more than once with different details. Letting the last row
    win would make the stored version depend on row order, and every read a change.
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


def later_than(previous: str, now: datetime) -> str:
    """A version's ``modified`` must be strictly later than the one it replaces."""
    floor = datetime.strptime(previous, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
    return stix_time(max(now, floor + timedelta(milliseconds=1)))


class Store:
    def __init__(self, path: Path, max_objects: int) -> None:
        self.max_objects = max_objects
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.db = sqlite3.connect(path, isolation_level=None)
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.executescript(SCHEMA)
        except sqlite3.Error as error:
            raise StoreError(f"cannot open store {path}: {error}") from None

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def apply(
        self,
        source: str,
        mode: Mode,
        indicators: Iterable[Indicator],
        now: datetime,
        producer_id: str,
        revoke_after: int,
    ) -> ApplyResult:
        """Record one read of a source in a single transaction."""
        result = ApplyResult()
        stamp = stix_time(now)
        db = self.db
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute("CREATE TEMP TABLE IF NOT EXISTS seen (id TEXT PRIMARY KEY)")
            db.execute("DELETE FROM seen")
            count = db.execute("SELECT count(*) FROM objects").fetchone()[0]
            for indicator in merge_duplicates(indicators):
                obj = to_stix(indicator, producer_id, now)
                count += self._upsert(source, obj, indicator, stamp, now, count, result)
                db.execute("INSERT OR IGNORE INTO seen VALUES (?)", (obj["id"],))
            if mode is Mode.FULL:
                self._count_misses(source, revoke_after, now, result)
            db.execute(
                "INSERT INTO runs VALUES (?, ?, ?) "
                "ON CONFLICT (source, mode) DO UPDATE SET at = excluded.at",
                (source, str(mode), stamp),
            )
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
        return result

    def _upsert(self, source, obj, indicator, stamp, now, count, result) -> int:
        db = self.db
        row = db.execute(
            "SELECT body, content_sha256, owner, revoked FROM objects WHERE id = ?", (obj["id"],)
        ).fetchone()
        if row is not None:
            previous = json.loads(row[0])
            # STIX keeps created fixed across versions. Without a first_seen from the feed,
            # valid_from would otherwise be "now" on every read and every read a change.
            obj["created"] = previous["created"]
            if indicator.first_seen is None:
                obj["valid_from"] = previous["valid_from"]
        digest = content_digest(obj)
        if row is None:
            if count >= self.max_objects:
                result.refused += 1
                return 0
            db.execute(
                "INSERT INTO objects (id, body, content_sha256, owner, first_seen, last_seen)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (obj["id"], canonical_json(obj), digest, source, stamp, stamp),
            )
            result.added += 1
        elif row[3]:
            result.seen_after_revocation += 1
            return 0
        else:
            body, old_digest, owner = row[0], row[1], row[2]
            # One object per id: when two feeds report the same value with different details,
            # the body follows the source that reported it first while that source still
            # does, instead of flipping between them on every run.
            owner_reports = (
                owner == source
                or db.execute(
                    "SELECT 1 FROM sightings WHERE source = ? AND id = ?", (owner, obj["id"])
                ).fetchone()
            )
            if digest != old_digest and owner_reports and owner != source:
                result.unchanged += 1
            elif digest != old_digest:
                obj["modified"] = later_than(json.loads(body)["modified"], now)
                db.execute(
                    "UPDATE objects SET body = ?, content_sha256 = ?, owner = ?, last_seen = ?,"
                    " pending = 1 WHERE id = ?",
                    (canonical_json(obj), digest, source, stamp, obj["id"]),
                )
                result.updated += 1
            else:
                result.unchanged += 1
            db.execute("UPDATE objects SET last_seen = ? WHERE id = ?", (stamp, obj["id"]))
        db.execute(
            "INSERT INTO sightings (source, id, last_seen, missed) VALUES (?, ?, ?, 0) "
            "ON CONFLICT (source, id) DO UPDATE SET last_seen = excluded.last_seen, missed = 0",
            (source, obj["id"], stamp),
        )
        return 1 if row is None else 0

    def _count_misses(self, source, revoke_after, now, result) -> None:
        db = self.db
        db.execute(
            "UPDATE sightings SET missed = missed + 1 "
            "WHERE source = ? AND id NOT IN (SELECT id FROM seen)",
            (source,),
        )
        gone = [
            row[0]
            for row in db.execute(
                "SELECT id FROM sightings WHERE source = ? AND missed >= ?", (source, revoke_after)
            )
        ]
        db.execute("DELETE FROM sightings WHERE source = ? AND missed >= ?", (source, revoke_after))
        for object_id in gone:
            if db.execute("SELECT 1 FROM sightings WHERE id = ?", (object_id,)).fetchone():
                continue
            row = db.execute(
                "SELECT body FROM objects WHERE id = ? AND revoked = 0", (object_id,)
            ).fetchone()
            if row is None:
                continue
            obj = json.loads(row[0])
            obj["revoked"] = True
            obj["modified"] = later_than(obj["modified"], now)
            db.execute(
                "UPDATE objects SET body = ?, content_sha256 = ?, revoked = 1, pending = 1"
                " WHERE id = ?",
                (canonical_json(obj), content_digest(obj), object_id),
            )
            result.revoked += 1

    def pending_objects(self) -> list[dict[str, Any]]:
        rows = self.db.execute("SELECT body FROM objects WHERE pending = 1 ORDER BY id")
        return [json.loads(row[0]) for row in rows]

    def active_objects(self) -> list[dict[str, Any]]:
        rows = self.db.execute("SELECT body FROM objects WHERE revoked = 0 ORDER BY id")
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

        A snapshot carries every active object, and a revocation is settled by a snapshot
        too (the receiver replaces its view), so a snapshot clears everything pending.
        """
        digest = hashlib.sha256("\n".join(sorted(object_ids)).encode()).hexdigest()
        db = self.db
        db.execute("BEGIN IMMEDIATE")
        try:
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
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise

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

    def last_run(self, source: str, mode: Mode) -> datetime | None:
        row = self.db.execute(
            "SELECT at FROM runs WHERE source = ? AND mode = ?", (source, str(mode))
        ).fetchone()
        return None if row is None else datetime.fromisoformat(row[0])

    def counts(self) -> dict[str, int]:
        total, revoked, pending = self.db.execute(
            "SELECT count(*), coalesce(sum(revoked), 0), coalesce(sum(pending), 0) FROM objects"
        ).fetchone()
        return {"objects": total, "revoked": revoked, "pending": pending}
