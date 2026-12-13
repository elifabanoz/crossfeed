import json
import logging
import os
from datetime import timedelta

import pytest
from conftest import FIXED_TIME
from test_scheduler import RecentFeed, lab, write_list  # noqa: F401 - lab is a fixture

from crossfeed.cli import main
from crossfeed.contract import Kind
from crossfeed.high.allowlist import AllowList
from crossfeed.high.taxii.index import (
    IndexReader,
    TaxiiIndex,
    TaxiiIndexError,
    parse_taxii_time,
    rebuild,
    taxii_time,
)
from crossfeed.low.sources import JsonlSource
from crossfeed.stix import Indicator, IndicatorType, source_identity, to_stix
from crossfeed.stix.normalize import indicator_id

A, B, C = "a" * 64, "b" * 64, "c" * 64
T = FIXED_TIME


def indicator(value, source="feed", at=T, **extra):
    obj = to_stix(Indicator.create("sha256", value, source=source), at, source=source)
    return obj | extra


def ended(value, source="feed", at=T):
    stamp = to_stix(Indicator.create("sha256", value, source=source), at)["modified"]
    return indicator(value, source, at, valid_until=stamp)


def bundle(*objects):
    return {"type": "bundle", "id": "bundle--x", "objects": list(objects)}


class Index:
    """A writer and a reader on one file, with a controllable clock."""

    def __init__(self, path, allow_list=None):
        self.now = T
        self.writer = TaxiiIndex(path, keep_ended_days=30, clock=lambda: self.now)
        self.reader = IndexReader(path, allow_list)
        self.positions = {}

    def send(self, stream, kind, *objects):
        epoch, sequence = self.positions.get(stream, (1, 0))
        self.positions[stream] = (epoch, sequence + 1)
        self.writer.apply_bundle(stream, epoch, sequence + 1, Kind(kind), bundle(*objects))

    def ids(self, **filters):
        return [entry.id for entry in self.reader.page(limit=1000, **filters).entries]

    def served(self, **filters):
        return {
            entry.id: json.loads(entry.body)
            for entry in self.reader.page(limit=1000, **filters).entries
        }


@pytest.fixture
def index(tmp_path):
    opened = Index(tmp_path / "taxii.sqlite3")
    yield opened
    opened.reader.close()
    opened.writer.close()


def test_view_is_the_union_of_the_streams(index):
    index.send("feed.00", "snapshot", source_identity("feed"), indicator(A))
    index.send("feed.01", "snapshot", source_identity("feed"), indicator(B))
    assert set(index.ids()) == {
        source_identity("feed")["id"],
        indicator(A)["id"],
        indicator(B)["id"],
    }

    # A snapshot replaces only its own stream's part.
    index.send("feed.00", "snapshot", source_identity("feed"), indicator(C))
    assert set(index.ids(types=["indicator"])) == {indicator(B)["id"], indicator(C)["id"]}
    # An empty snapshot closes a stream.
    index.send("feed.01", "snapshot")
    assert set(index.ids(types=["indicator"])) == {indicator(C)["id"]}


def test_an_object_on_two_streams_stays_while_either_holds_it(index):
    # As while a source is resharded: the new stream opens before the old one lets go.
    index.send("feed.00", "snapshot", indicator(A))
    index.send("feed.03", "snapshot", indicator(A))
    assert index.ids() == [indicator(A)["id"]]
    index.send("feed.00", "snapshot")
    assert index.ids() == [indicator(A)["id"]]
    index.send("feed.03", "snapshot")
    assert index.ids() == []


def test_the_same_value_from_two_sources_is_two_objects(index):
    index.send("one.00", "snapshot", indicator(A, "one"))
    index.send("two.00", "snapshot", indicator(A, "two"))
    first = indicator_id("one", IndicatorType.SHA256, A)
    second = indicator_id("two", IndicatorType.SHA256, A)
    assert set(index.ids()) == {first, second}
    assert index.ids(ids=[second]) == [second]
    assert index.served(ids=[first])[first]["created_by_ref"] == source_identity("one")["id"]


def test_only_a_later_version_replaces_an_object(index):
    index.send("feed.00", "snapshot", indicator(A, labels=["new"], at=T + timedelta(hours=1)))
    [entry] = index.reader.page(limit=10).entries
    # Replayed after a crash, and an older version arriving late: neither changes anything.
    index.send("feed.00", "delta", indicator(A, labels=["new"], at=T + timedelta(hours=1)))
    index.send("feed.00", "delta", indicator(A, labels=["old"]))
    assert index.reader.page(limit=10).entries == [entry]
    index.send("feed.00", "delta", indicator(A, labels=["newer"], at=T + timedelta(hours=2)))
    [later] = index.reader.page(limit=10).entries
    assert json.loads(later.body)["labels"] == ["newer"]
    assert later.added > entry.added


def test_an_ending_is_served_until_it_is_old(index):
    index.send("feed.00", "snapshot", indicator(A), indicator(B))
    index.send("feed.00", "delta", ended(A, at=T + timedelta(hours=1)))
    # The next snapshot no longer carries it, but clients that have it must learn it ended.
    index.now = T + timedelta(hours=2)
    index.send("feed.00", "snapshot", indicator(B))
    assert index.served()[indicator(A)["id"]]["valid_until"]
    index.now = T + timedelta(days=31)
    index.send("feed.00", "delta", indicator(C))
    assert indicator(A)["id"] not in index.served()


def test_an_active_object_no_stream_holds_is_gone(index):
    index.send("feed.00", "snapshot", indicator(A), indicator(B))
    index.send("feed.00", "snapshot", indicator(B))
    assert index.ids() == [indicator(B)["id"]]


def test_date_added_increases_and_pages_follow_it(index):
    values = [f"{n:02x}" * 32 for n in range(7)]
    index.send("feed.00", "snapshot", *(indicator(v) for v in values[:4]))
    index.send("feed.01", "snapshot", *(indicator(v) for v in values[4:]))
    every = index.reader.page(limit=100).entries
    added = [entry.added for entry in every]
    assert added == sorted(set(added)) and len(added) == 7

    seen, after = [], None
    while True:
        page = index.reader.page(limit=3, after=after)
        seen += [entry.id for entry in page.entries]
        if not page.more:
            assert page.next is None
            break
        after = int(page.next)
    assert seen == [entry.id for entry in every]
    assert [e.id for e in index.reader.page(limit=100, added_after=added[2]).entries] == seen[3:]


def test_version_and_spec_version_filters(index):
    obj = indicator(A)
    index.send("feed.00", "snapshot", obj)
    version = parse_taxii_time(obj["modified"])
    assert index.ids(versions=[version]) == [obj["id"]]
    assert index.ids(versions=[version + 1]) == []
    assert index.ids(spec_versions=["2.1"]) == [obj["id"]]
    assert index.ids(spec_versions=["2.0"]) == []


def test_allow_listed_values_are_never_served(tmp_path):
    path = tmp_path / "allow.txt"
    path.write_text(A.upper() + "\n")
    os.utime(path, ns=(1_000_000_000, 1_000_000_000))
    index = Index(tmp_path / "taxii.sqlite3", AllowList(path))
    index.send("one.00", "snapshot", indicator(A, "one"), indicator(B, "one"))
    index.send("two.00", "snapshot", indicator(A, "two"))
    assert index.ids() == [indicator(B, "one")["id"]]
    path.write_text("# cleared nothing\n")
    os.utime(path, ns=(2_000_000_000, 2_000_000_000))
    assert len(index.ids()) == 3


def test_objects_that_cannot_be_indexed_are_skipped(index, caplog):
    with caplog.at_level(logging.WARNING):
        index.send(
            "feed.00",
            "snapshot",
            "not an object",
            {"type": "indicator"},
            indicator(A, modified="yesterday"),
            indicator(B, valid_until=5),
            indicator(C),
        )
    assert index.ids() == [indicator(C)["id"]]
    assert caplog.text.count("object not indexed") == 4


def test_timestamps_round_trip_and_are_strict():
    value = parse_taxii_time("2026-12-12T09:00:00.123456789Z")
    assert taxii_time(value) == "2026-12-12T09:00:00.123456Z"
    assert parse_taxii_time("2026-12-12T09:00:00Z") == value - 123456
    for bad in ("2026-12-12T09:00:00", "2026-12-12T09:00:00+01:00", "yesterday", ""):
        with pytest.raises(ValueError):
            parse_taxii_time(bad)


def test_index_from_another_schema_is_refused(tmp_path):
    path = tmp_path / "taxii.sqlite3"
    TaxiiIndex(path).close()
    with TaxiiIndex(path) as index:
        index.db.execute("PRAGMA user_version = 99")
    with pytest.raises(TaxiiIndexError, match="schema 99"):
        TaxiiIndex(path)


def test_reader_needs_an_existing_index(tmp_path):
    with pytest.raises(TaxiiIndexError, match="does not exist"):
        IndexReader(tmp_path / "missing.sqlite3")


# The real low side, through the archive -------------------------------------------------


def view(path):
    reader = IndexReader(path)
    try:
        return {e.id: (e.version, json.loads(e.body)) for e in reader.page(limit=10_000).entries}
    finally:
        reader.close()


def test_rebuild_from_the_archive_matches_the_live_index(lab, tmp_path):  # noqa: F811
    values = [f"{n:02x}" * 32 for n in range(12)]
    curated = tmp_path / "curated.jsonl"
    write_list(curated, *values[4:])
    sources = (RecentFeed(*values[:8]), JsonlSource(curated, "curated"))
    runner = lab.runner(*sources, shards={"recent-feed": 4, "curated": 2})
    live = TaxiiIndex(tmp_path / "live.sqlite3")
    sent = []
    for step in range(6):
        sent += runner.run_once()
        if step == 1:
            write_list(curated, *values[4:10])  # two values start to be missed
        lab.clock.advance()
    for transfer in sent:
        manifest = transfer.manifest
        archived = lab.archive / manifest.stream / f"{manifest.epoch:06d}"
        name = f"{manifest.sequence:012d}-{manifest.kind}.json"
        live.apply(manifest, json.loads((archived / name).read_text()))
    live.close()

    assert rebuild(tmp_path / "rebuilt.sqlite3", lab.archive) == len(sent)
    rebuilt, current = view(tmp_path / "rebuilt.sqlite3"), view(tmp_path / "live.sqlite3")
    # The live index also keeps the endings it saw; the rebuilt one starts at the snapshots.
    active = {k: v for k, v in current.items() if "valid_until" not in v[1]}
    assert {k: v for k, v in rebuilt.items() if "valid_until" not in v[1]} == active

    # One object per source and value, each created by its own source.
    indicators = [obj for _, obj in active.values() if obj["type"] == "indicator"]
    assert len(indicators) == 8 + 6
    identities = {obj["id"] for _, obj in active.values() if obj["type"] == "identity"}
    assert identities == {source_identity(n)["id"] for n in ("recent-feed", "curated")}
    assert {obj["created_by_ref"] for obj in indicators} == identities


def test_rebuild_replaces_an_index_and_skips_streams_without_a_snapshot(tmp_path, caplog):
    archive = tmp_path / "archive"
    (archive / "feed.00" / "000001").mkdir(parents=True)
    (archive / "feed.00" / "000001" / "000000000001-snapshot.json").write_text(
        json.dumps(bundle(indicator(A)))
    )
    (archive / "feed.00" / "000002").mkdir()
    (archive / "feed.00" / "000002" / "000000000001-snapshot.json").write_text(
        json.dumps(bundle(indicator(B)))
    )
    (archive / "feed.00" / "000002" / "000000000002-delta.json").write_text(
        json.dumps(bundle(indicator(C)))
    )
    (archive / "lost.00" / "000001").mkdir(parents=True)
    (archive / "lost.00" / "000001" / "000000000004-delta.json").write_text(
        json.dumps(bundle(indicator(A, "lost")))
    )
    path = tmp_path / "taxii.sqlite3"
    TaxiiIndex(path).close()
    with caplog.at_level(logging.WARNING):
        assert rebuild(path, archive) == 2
    assert "no snapshot" in caplog.text
    # Only the last epoch counts.
    assert set(view(path)) == {indicator(B)["id"], indicator(C)["id"]}
    assert not (tmp_path / "taxii.sqlite3.building").exists()


def test_rebuild_command(tmp_path, capsys):
    archive = tmp_path / "archive" / "feed.00" / "000001"
    archive.mkdir(parents=True)
    (archive / "000000000001-snapshot.json").write_text(json.dumps(bundle(indicator(A))))
    index = tmp_path / "taxii.sqlite3"
    command = ["rebuild-index", "--archive", str(tmp_path / "archive"), "--index", str(index)]
    assert main(command) == 0
    assert "rebuilt from 1 archived transfers" in capsys.readouterr().out
    assert set(view(index)) == {indicator(A)["id"]}
