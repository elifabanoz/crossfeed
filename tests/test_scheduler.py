"""run-low cycles against a real store and packager, delivered to a real high side intake."""

import dataclasses
import gzip
import itertools
import json
import logging
import sqlite3
import sys
from datetime import timedelta
from types import SimpleNamespace

import pytest
from conftest import FIXED_TIME
from test_intake import assembled

from crossfeed.contract import Kind, Verdict
from crossfeed.errors import SourceError
from crossfeed.high.intake import Intake
from crossfeed.high.sinks import ArchiveSink, HashListSink
from crossfeed.low.config import ConfigError, load_config
from crossfeed.low.scheduler import LowRunner, append_bounded
from crossfeed.low.sources import JsonlSource
from crossfeed.low.sources.base import Mode
from crossfeed.low.store import Store, StoreError
from crossfeed.low.streams import Stream, shard_of, stream_name
from crossfeed.stix import Indicator, IndicatorType, source_identity
from crossfeed.stix.normalize import indicator_id
from crossfeed.transport.chunker import transfer_id
from crossfeed.transport.reassembly import Assembled

CYCLE = timedelta(minutes=15)


class RecentFeed:
    """A feed that only offers a recent window, like the abuse.ch query APIs."""

    name = "recent-feed"
    modes = frozenset({Mode.RECENT})

    def __init__(self, *window):
        self.window = list(window)
        self.skipped = 0
        self.fail = False

    def fetch(self, mode):
        if self.fail:
            raise SourceError("feed is down")
        return "\n".join(self.window).encode()

    def parse(self, raw, mode):
        for value in raw.decode().split():
            yield Indicator.create("sha256", value, source=self.name)


class Clock:
    def __init__(self):
        self.now = FIXED_TIME

    def __call__(self):
        return self.now

    def advance(self, delta=CYCLE):
        self.now += delta


@pytest.fixture
def lab(tmp_path, signing_key, trust):
    """A low side runner wired to a high side intake; returns a helper namespace."""
    base = load_config()
    config = dataclasses.replace(
        base,
        state_dir=tmp_path / "low",
        expire_after_missing=3,
        snapshot_every_seconds=6 * 3600,
        outbox_keep=5,
    )
    hashes = HashListSink(tmp_path / "high" / "hashes.txt")
    intake = Intake(
        trust, tmp_path / "high" / "state.json", [ArchiveSink(tmp_path / "high" / "a"), hashes]
    )
    clock = Clock()
    delivered = []

    def send(transfer):
        delivered.append(transfer)
        assert intake.handle(assembled(transfer)).verdict is Verdict.APPLY

    stores = []

    def runner(*sources, shards=1, **changes):
        """``shards`` is one count for every source, or a dict by source name."""
        settings = []
        for source in sources:
            full = Mode.FULL in source.modes
            count = shards.get(source.name, 1) if isinstance(shards, dict) else shards
            settings.append(
                dataclasses.replace(
                    base.sources["urlhaus"],
                    name=source.name,
                    enabled=True,
                    recent_every_seconds=0 if full else 900,
                    full_every_seconds=900 if full else 0,
                    shards=count,
                )
            )
        store = Store(config.state_dir / "store.sqlite3", config.max_objects, durable=False)
        stores.append(store)
        return LowRunner(
            dataclasses.replace(config, **changes),
            list(zip(settings, sources, strict=True)),
            store,
            signing_key,
            send,
            clock,
        )

    yield SimpleNamespace(
        config=config,
        clock=clock,
        delivered=delivered,
        hashes=hashes,
        archive=tmp_path / "high" / "a",
        runner=runner,
        key=signing_key,
    )
    for store in stores:
        store.close()


def write_list(path, *values, false_positives=()):
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = [{"type": "sha256", "value": v, "source": "curated"} for v in values]
    rows += [{"type": "sha256", "value": v, "revoked": True} for v in false_positives]
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def archived(lab, transfer):
    manifest = transfer.manifest
    name = f"{manifest.sequence:012d}-{manifest.kind}.json"
    return json.loads((lab.archive / manifest.stream / f"{manifest.epoch:06d}" / name).read_text())


def once(runner):
    """The single transfer of a cycle on a one-stream setup, or None."""
    sent = runner.run_once()
    assert len(sent) <= 1
    return sent[0] if sent else None


def cycles(lab, runner, count):
    sent = []
    for _ in range(count):
        lab.clock.advance()
        sent.append(once(runner))
    return sent


def test_first_cycle_sends_a_snapshot_then_nothing_while_the_feed_is_unchanged(lab):
    runner = lab.runner(RecentFeed("a" * 64, "b" * 64))
    first = once(runner)
    assert first.manifest.kind is Kind.SNAPSHOT
    assert lab.hashes.current() == {"a" * 64, "b" * 64}
    assert cycles(lab, runner, 3) == [None, None, None]


def test_a_change_goes_out_as_a_delta(lab):
    feed = RecentFeed("a" * 64)
    runner = lab.runner(feed)
    runner.run_once()
    feed.window.append("c" * 64)
    lab.clock.advance()
    delta = once(runner)
    assert delta.manifest.kind is Kind.DELTA
    # The delta carries the producer identity and the one new indicator.
    assert delta.manifest.payload.object_count == 2
    assert lab.hashes.current() == {"a" * 64, "c" * 64}


def test_indicator_leaving_the_recent_window_is_not_revoked(lab):
    feed = RecentFeed("a" * 64, "b" * 64)
    runner = lab.runner(feed)
    runner.run_once()
    feed.window = ["b" * 64]
    sent = cycles(lab, runner, 40)
    assert all(t is None or t.manifest.kind is Kind.SNAPSHOT for t in sent)
    assert lab.hashes.current() == {"a" * 64, "b" * 64}
    assert sum(t is not None for t in sent) >= 1  # the 6-hour snapshot still includes "a"


def test_indicator_missing_from_k_full_reads_expires_on_the_high_side(lab, tmp_path):
    path = tmp_path / "curated.jsonl"
    write_list(path, "a" * 64, "b" * 64)
    runner = lab.runner(JsonlSource(path, "curated"))
    runner.run_once()
    assert lab.hashes.current() == {"a" * 64, "b" * 64}

    write_list(path, "b" * 64)
    assert cycles(lab, runner, 2) == [None, None]
    assert lab.hashes.current() == {"a" * 64, "b" * 64}
    [expiry] = cycles(lab, runner, 1)
    assert expiry.manifest.kind is Kind.DELTA
    [obj] = [o for o in archived(lab, expiry)["objects"] if o["type"] == "indicator"]
    assert obj["valid_until"] == obj["modified"] and "revoked" not in obj
    assert lab.hashes.current() == {"b" * 64}

    # Back in the list: the same id returns without valid_until.
    write_list(path, "a" * 64, "b" * 64)
    [back] = cycles(lab, runner, 1)
    [again] = [o for o in archived(lab, back)["objects"] if o["type"] == "indicator"]
    assert again["id"] == obj["id"] and "valid_until" not in again
    assert lab.hashes.current() == {"a" * 64, "b" * 64}


def test_false_positive_revokes_and_a_return_gets_a_new_id(lab, tmp_path):
    path = tmp_path / "curated.jsonl"
    write_list(path, "a" * 64, "b" * 64)
    runner = lab.runner(JsonlSource(path, "curated"))
    first = once(runner)
    old_id = next(
        o["id"] for o in archived(lab, first)["objects"] if "a" * 64 in o.get("pattern", "")
    )

    write_list(path, "b" * 64, false_positives=["a" * 64])
    [revocation] = cycles(lab, runner, 1)
    [revoked] = [o for o in archived(lab, revocation)["objects"] if o["type"] == "indicator"]
    assert (revoked["id"], revoked["revoked"]) == (old_id, True)
    assert lab.hashes.current() == {"b" * 64}

    write_list(path, "a" * 64, "b" * 64)
    [reissue] = cycles(lab, runner, 1)
    [fresh] = [o for o in archived(lab, reissue)["objects"] if o["type"] == "indicator"]
    assert fresh["id"] != old_id and "revoked" not in fresh
    assert lab.hashes.current() == {"a" * 64, "b" * 64}


def test_revocation_and_reissue_in_one_delta_leave_the_value_listed(lab, tmp_path):
    path = tmp_path / "curated.jsonl"
    write_list(path, "a" * 64)
    feed = JsonlSource(path, "curated")
    runner = lab.runner(feed)
    runner.run_once()
    # Revoked and seen again before the next transfer: one delta carries the passive old id
    # and the active new one.
    write_list(path, false_positives=["a" * 64])
    runner.collect(lab.clock() + CYCLE)
    write_list(path, "a" * 64)
    lab.clock.advance(2 * CYCLE)
    delta = once(runner)
    indicators = [o for o in archived(lab, delta)["objects"] if o["type"] == "indicator"]
    assert sorted(o.get("revoked", False) for o in indicators) == [False, True]
    assert lab.hashes.current() == {"a" * 64}


def test_ageing_expires_on_the_high_side(lab):
    feed = RecentFeed("a" * 64, "b" * 64)
    ages = dict(lab.config.expire_after_days, sha256=1)
    runner = lab.runner(feed, expire_after_days=ages, snapshot_every_seconds=7 * 86400)
    runner.run_once()
    feed.window = ["b" * 64]
    lab.clock.advance(timedelta(days=1, minutes=1))
    expiry = once(runner)
    assert expiry.manifest.kind is Kind.DELTA
    assert lab.hashes.current() == {"b" * 64}


def test_expired_indicators_are_pruned_after_the_next_snapshot(lab, tmp_path):
    path = tmp_path / "curated.jsonl"
    write_list(path, "a" * 64, "b" * 64)
    runner = lab.runner(JsonlSource(path, "curated"), prune_inactive_after_days=2)
    runner.run_once()
    write_list(path, "b" * 64)
    cycles(lab, runner, 3)
    assert runner.store.counts()["expired"] == 1
    lab.clock.advance(timedelta(hours=6))
    assert once(runner).manifest.kind is Kind.SNAPSHOT
    lab.clock.advance(timedelta(days=2) - CYCLE)
    runner.run_once()
    assert runner.store.counts()["expired"] == 1
    cycles(lab, runner, 1)
    assert runner.store.counts() == {"active": 1, "expired": 0, "revoked": 0, "pending": 0}


def test_periodic_snapshot(lab):
    runner = lab.runner(RecentFeed("a" * 64))
    runner.run_once()
    lab.clock.advance(timedelta(hours=6))
    assert once(runner).manifest.kind is Kind.SNAPSHOT


def test_failing_source_does_not_stop_the_others(lab, caplog):
    broken, healthy = RecentFeed("a" * 64), RecentFeed("b" * 64)
    broken.name, broken.fail = "broken", True
    runner = lab.runner(broken, healthy)
    with caplog.at_level(logging.ERROR):
        runner.run_once()
    assert "collect broken recent failed: feed is down" in caplog.text
    assert lab.hashes.current() == {"b" * 64}
    broken.fail = False
    lab.clock.advance()
    runner.run_once()
    assert lab.hashes.current() == {"a" * 64, "b" * 64}


def test_full_schedule_on_a_recent_only_source_is_rejected(lab):
    feed = RecentFeed("a" * 64)
    settings = dataclasses.replace(
        load_config().sources["urlhaus"], name=feed.name, full_every_seconds=900
    )
    with pytest.raises(ConfigError, match="full mode"):
        LowRunner(lab.config, [(settings, feed)], None, None, None)


def test_outbox_keeps_only_the_newest_transfers(lab):
    feed = RecentFeed()
    runner = lab.runner(feed)
    for n in range(8):
        feed.window.append(f"{n:x}" * 64)
        lab.clock.advance()
        runner.run_once()
    outbox = lab.config.state_dir / "outbox"
    names = sorted(p.name for p in outbox.iterdir())
    assert len(names) == 10
    assert names[-1].startswith("recent-feed.00-000001-000000000008")


def test_oversized_transfer_burns_no_sequence(lab, caplog):
    feed = RecentFeed("a" * 64)
    runner = lab.runner(feed, max_payload_bytes=100)
    with caplog.at_level(logging.ERROR):
        assert runner.run_once() == []
    assert "packaging recent-feed.00 failed" in caplog.text
    assert "limit is 100" in caplog.text
    assert lab.delivered == []
    runner.config = dataclasses.replace(runner.config, max_payload_bytes=1 << 20)
    assert once(runner).manifest.sequence == 1


def test_lost_producer_state_is_refused(lab):
    runner = lab.runner(RecentFeed("a" * 64))
    runner.run_once()
    (lab.config.state_dir / "streams" / "recent-feed.00.json").unlink()
    with pytest.raises(StoreError, match="raise the epoch"):
        runner.package(Stream("recent-feed", 0, 1), lab.clock())


def test_restart_keeps_schedule_and_numbering(lab):
    feed = RecentFeed("a" * 64)
    lab.runner(feed).run_once()
    # A new runner on the same state directory, a moment later: not due, nothing to send.
    lab.clock.advance(timedelta(minutes=1))
    assert lab.runner(feed).run_once() == []
    feed.window.append("b" * 64)
    lab.clock.advance()
    assert once(lab.runner(feed)).manifest.sequence == 2


class FullFeed(RecentFeed):
    """A full-mode feed with a download allowance, like the abuse.ch exports."""

    name = "full-feed"
    modes = frozenset({Mode.FULL})
    min_full_interval_seconds = 6 * 3600
    max_full_reads_per_day = 4

    def __init__(self, *window):
        super().__init__(*window)
        self.fetches = []

    def fetch(self, mode):
        self.fetches.append(mode)
        return super().fetch(mode)


def full_runner(lab, feed, every):
    settings = dataclasses.replace(
        load_config().sources["urlhaus"],
        name=feed.name,
        enabled=True,
        recent_every_seconds=0,
        full_every_seconds=every,
        shards=1,
    )
    runner = lab.runner(RecentFeed())
    return LowRunner(
        runner.config, [(settings, feed)], runner.store, lab.key, runner.send, lab.clock
    )


def test_full_reads_respect_the_interval(lab):
    feed = FullFeed("a" * 64)
    runner = full_runner(lab, feed, every=6 * 3600)
    runner.run_once()
    cycles(lab, runner, 4 * 24 - 1)  # one day of 15-minute cycles
    assert len(feed.fetches) == 4


def test_failed_full_reads_count_against_the_daily_allowance(lab, caplog):
    feed = FullFeed("a" * 64)
    feed.fail = True
    runner = full_runner(lab, feed, every=6 * 3600)
    with caplog.at_level(logging.ERROR):
        runner.run_once()
        cycles(lab, runner, 4 * 24 - 1)
    assert len(feed.fetches) == 4
    assert caplog.text.count("collect full-feed full failed") == 4


def test_full_read_schedule_holds_across_restarts(lab):
    feed = FullFeed("a" * 64)
    for _ in range(10):
        runner = full_runner(lab, feed, every=6 * 3600)
        runner.run_once()
        lab.clock.advance(timedelta(hours=1))
    assert len(feed.fetches) == 2


def test_full_interval_below_the_source_minimum_is_rejected(lab):
    feed = FullFeed("a" * 64)
    with pytest.raises(ConfigError, match="at most every 21600"):
        full_runner(lab, feed, every=3600)


def test_transfer_that_would_decode_past_the_receiver_limit_is_not_built(lab, caplog):
    runner = lab.runner(RecentFeed("a" * 64), max_decoded_bytes=500)
    with caplog.at_level(logging.ERROR):
        assert runner.run_once() == []
    assert "decodes to" in caplog.text
    assert lab.delivered == []
    # Flagged too, and still owed a first snapshot.
    stream = metrics(lab)["streams"]["recent-feed.00"]
    assert (stream["near_limit"], stream["open"]) == (True, False)
    runner.config = dataclasses.replace(runner.config, max_decoded_bytes=1 << 20)
    lab.clock.advance()
    assert once(runner).manifest.kind is Kind.SNAPSHOT


# Streams and shards ---------------------------------------------------------------------

VALUES = [f"{n:02x}" * 32 for n in range(24)]


def split(source, values, shards):
    """Where each value belongs: stream name -> values."""
    streams = {}
    for value in values:
        object_id = indicator_id(source, IndicatorType.SHA256, value)
        streams.setdefault(stream_name(source, shard_of(object_id, shards)), set()).add(value)
    return streams


def high_side_streams(lab):
    return {path.stem: lab.hashes.current(path.stem) for path in lab.hashes.streams.glob("*.txt")}


def metrics(lab):
    return json.loads((lab.config.state_dir / "metrics.json").read_text())


def test_a_source_is_spread_over_its_shards(lab):
    feed = RecentFeed(*VALUES)
    runner = lab.runner(feed, shards=4)
    sent = runner.run_once()
    assert [t.manifest.stream for t in sent] == [f"recent-feed.{n:02d}" for n in range(4)]
    assert all(t.manifest.kind is Kind.SNAPSHOT for t in sent)
    assert high_side_streams(lab) == split("recent-feed", VALUES, 4)
    assert lab.hashes.current() == set(VALUES)

    new = "ff" * 32
    feed.window.append(new)
    lab.clock.advance()
    [delta] = runner.run_once()
    [(stream, _)] = split("recent-feed", [new], 4).items()
    assert (delta.manifest.stream, delta.manifest.kind) == (stream, Kind.DELTA)
    assert lab.hashes.current() == {*VALUES, new}


def test_raising_shards_loses_no_value_and_leaves_no_ghost(lab, tmp_path):
    path = tmp_path / "curated.jsonl"
    write_list(path, *VALUES)
    feed = JsonlSource(path, "curated")
    lab.runner(feed, shards=4).run_once()
    assert high_side_streams(lab) == split("curated", VALUES, 4)

    lab.clock.advance()
    runner = lab.runner(feed, shards=8)
    sent = runner.run_once()
    # New streams first, so a value reaches its new stream before it leaves the old one.
    order = [4, 5, 6, 7, 0, 1, 2, 3]
    assert [t.manifest.stream for t in sent] == [f"curated.{n:02d}" for n in order]
    assert all(t.manifest.kind is Kind.SNAPSHOT for t in sent)
    assert high_side_streams(lab) == split("curated", VALUES, 8)
    assert lab.hashes.current() == set(VALUES)

    # A value that moved to a new stream and then leaves the list is gone everywhere: the
    # old stream's snapshot no longer carried it.
    moved = next(
        v for v in VALUES if split("curated", [v], 8).keys() != split("curated", [v], 4).keys()
    )
    write_list(path, *(v for v in VALUES if v != moved))
    for _ in range(lab.config.expire_after_missing):
        lab.clock.advance()
        runner.run_once()
    assert lab.hashes.current() == set(VALUES) - {moved}
    assert all(moved not in values for values in high_side_streams(lab).values())


def test_lowering_shards_closes_the_extra_streams(lab, tmp_path):
    path = tmp_path / "curated.jsonl"
    write_list(path, *VALUES)
    feed = JsonlSource(path, "curated")
    lab.runner(feed, shards=8).run_once()

    lab.clock.advance()
    runner = lab.runner(feed, shards=4)
    sent = runner.run_once()
    assert [t.manifest.stream for t in sent] == [f"curated.{n:02d}" for n in range(8)]
    closing = sent[4:]
    assert all(t.manifest.kind is Kind.SNAPSHOT for t in closing)
    assert [t.manifest.payload.object_count for t in closing] == [0, 0, 0, 0]
    assert high_side_streams(lab) == split("curated", VALUES, 4)
    assert lab.hashes.current() == set(VALUES)

    # Closed streams stay quiet, and their old numbering is not reused by mistake.
    lab.clock.advance(timedelta(hours=7))
    assert {t.manifest.stream for t in runner.run_once()} <= {f"curated.0{n}" for n in range(4)}
    assert metrics(lab)["streams"]["curated.05"]["open"] is False


def test_a_source_turned_off_is_closed(lab):
    one, two = RecentFeed("a" * 64, "b" * 64), RecentFeed("b" * 64, "c" * 64)
    one.name, two.name = "one", "two"
    lab.runner(one, two).run_once()
    assert lab.hashes.current() == {"a" * 64, "b" * 64, "c" * 64}
    lab.clock.advance()
    [closing] = lab.runner(two).run_once()
    assert (closing.manifest.stream, closing.manifest.payload.object_count) == ("one.00", 0)
    # "b" stays: the other source still reports it.
    assert lab.hashes.current() == {"b" * 64, "c" * 64}


def test_expiry_is_per_source_and_the_high_side_joins_them(lab, tmp_path):
    path = tmp_path / "curated.jsonl"
    write_list(path, "a" * 64, "b" * 64)
    runner = lab.runner(JsonlSource(path, "curated"), RecentFeed("a" * 64))
    runner.run_once()
    write_list(path, "b" * 64)
    for _ in range(lab.config.expire_after_missing):
        lab.clock.advance()
        runner.run_once()
    assert lab.hashes.current("curated.00") == {"b" * 64}
    assert lab.hashes.current("recent-feed.00") == {"a" * 64}
    assert lab.hashes.current() == {"a" * 64, "b" * 64}


def test_snapshots_of_different_streams_are_spread_over_the_interval(lab):
    runner = lab.runner(RecentFeed(*VALUES), shards=4)
    first = runner.run_once()
    times = {t.manifest.stream: [lab.clock.now] for t in first}
    for _ in range(4 * 24):  # a day of 15-minute cycles
        lab.clock.advance()
        for transfer in runner.run_once():
            assert transfer.manifest.kind is Kind.SNAPSHOT
            times[transfer.manifest.stream].append(lab.clock.now)
    every = timedelta(seconds=lab.config.snapshot_every_seconds)
    for stamps in times.values():
        gaps = [later - earlier for earlier, later in itertools.pairwise(stamps)]
        # The first one after the start waits for the stream's phase; then one per interval.
        assert every / 2 <= gaps[0] <= every * 3 / 2
        assert set(gaps[1:]) == {every}
    later = [stamp for stamps in times.values() for stamp in stamps[1:]]
    assert len(later) == len(set(later))  # no two streams in the same cycle


def test_snapshot_near_the_decoded_limit_is_flagged(lab, caplog):
    runner = lab.runner(RecentFeed("a" * 64))
    runner.run_once()
    size = metrics(lab)["streams"]["recent-feed.00"]["snapshot_bytes"]
    assert metrics(lab)["near_limit"] == []

    runner.config = dataclasses.replace(runner.config, max_decoded_bytes=int(size / 0.8))
    lab.clock.advance(timedelta(hours=6))
    with caplog.at_level(logging.WARNING):
        [snapshot] = runner.run_once()
    assert snapshot.manifest.kind is Kind.SNAPSHOT
    assert "over 75 % of the" in caplog.text
    assert "raise shards for recent-feed" in caplog.text
    assert metrics(lab)["near_limit"] == ["recent-feed.00"]
    assert metrics(lab)["streams"]["recent-feed.00"]["near_limit"] is True


def test_metrics_report_peak_memory(lab):
    lab.runner(RecentFeed("a" * 64)).run_once()
    peak = metrics(lab)["peak_rss_bytes"]
    if sys.platform == "win32":
        assert peak is None
    else:
        assert peak > 10 * 1024 * 1024  # an interpreter with crossfeed loaded, in bytes


def test_each_stream_carries_its_source_identity(lab, tmp_path):
    path = tmp_path / "curated.jsonl"
    write_list(path, *VALUES)
    sent = lab.runner(RecentFeed(*VALUES[:4]), JsonlSource(path, "curated"), shards=2).run_once()
    assert len(sent) == 4
    for transfer in sent:
        source = transfer.manifest.stream.split(".")[0]
        [identity, *indicators] = archived(lab, transfer)["objects"]
        assert identity == source_identity(source)
        assert indicators
        assert {obj["created_by_ref"] for obj in indicators} == {identity["id"]}


def delta_log(lab):
    path = lab.config.state_dir / "delta-log.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_each_full_read_logs_its_delta_next_to_the_snapshot(lab):
    feed = FullFeed("a" * 64, "b" * 64)
    runner = full_runner(lab, feed, every=6 * 3600)
    [snapshot] = runner.run_once()
    [first] = delta_log(lab)
    assert first["source"] == "full-feed"
    assert first["previous_full_read"] is None and first["interval_seconds"] is None
    assert (first["added"], first["changed"], first["ended"]) == (2, 0, 0)
    # The measurement is the transfer that went out, but for the bundle id.
    assert first["snapshot"]["decoded_bytes"] == len(gzip.decompress(snapshot.payload))
    assert abs(first["snapshot"]["bytes"] - snapshot.manifest.payload.size) <= 8
    assert first["snapshot"]["objects"] == 2 and first["snapshot"]["transfers"] == 1

    feed.window = ["b" * 64, "c" * 64]
    lab.clock.advance(timedelta(hours=6))
    runner.run_once()
    second = delta_log(lab)[1]
    assert second["interval_seconds"] == 6 * 3600
    assert second["previous_full_read"] == first["at"]
    # "a" is left out once; it ends only after expire_after_missing full reads.
    assert (second["added"], second["changed"], second["ended"]) == (1, 0, 0)
    assert second["missing"] == 1 and second["expire_after_missing"] == 3
    assert second["delta"]["objects"] == 1 and second["delta"]["transfers"] == 1
    assert second["delta"]["bytes"] < second["snapshot"]["bytes"]
    assert second["active"] == 3


def test_recent_reads_write_no_delta_log(lab):
    lab.runner(RecentFeed("a" * 64)).run_once()
    assert delta_log(lab) == []


def test_a_failed_delta_log_does_not_stop_the_cycle(lab, caplog, monkeypatch):
    runner = full_runner(lab, FullFeed("a" * 64), every=6 * 3600)

    def broken(*args):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(runner.store, "changes_since", broken)
    with caplog.at_level(logging.WARNING):
        [snapshot] = runner.run_once()
    assert snapshot.manifest.kind is Kind.SNAPSHOT
    assert "delta log for full-feed not written" in caplog.text
    assert delta_log(lab) == []


def test_delta_log_keeps_the_newest_lines_within_its_limit(tmp_path):
    path = tmp_path / "log.jsonl"
    lines = [f"{n:09d}\n".encode() for n in range(40)]
    for line in lines:
        append_bounded(path, line, limit=100)
        assert path.stat().st_size <= 100
    kept = path.read_bytes()
    assert kept.endswith(lines[-1])
    assert kept in b"".join(lines)  # whole lines, newest last, nothing reordered


@pytest.fixture
def lossy(lab, tmp_path, trust):
    """A runner whose link drops chosen transfers; the carousel repeats into the same intake."""
    hashes = HashListSink(tmp_path / "lossy" / "hashes.txt")
    intake = Intake(trust, tmp_path / "lossy" / "state.json", [hashes])
    drop = set()
    verdicts = []
    repeated = []

    def deliver(envelope, payload):
        outcome = intake.handle(Assembled(transfer_id(envelope), envelope, payload, 0))
        verdicts.append(outcome.verdict)

    def send(transfer):
        if transfer.manifest.sequence not in drop:
            deliver(transfer.envelope, transfer.payload)
        return 1000

    def repeat(envelope, payload):
        repeated.append(envelope)
        deliver(envelope, payload)
        return 100

    feed = RecentFeed("a" * 64)
    config = dataclasses.replace(lab.config, send=dataclasses.replace(lab.config.send, carousel=2))
    settings = dataclasses.replace(
        load_config().sources["urlhaus"],
        name=feed.name,
        enabled=True,
        recent_every_seconds=900,
        full_every_seconds=0,
        shards=1,
    )
    store = Store(config.state_dir / "store.sqlite3", config.max_objects, durable=False)
    runner = LowRunner(config, [(settings, feed)], store, lab.key, send, lab.clock, repeat)
    yield SimpleNamespace(
        runner=runner,
        feed=feed,
        drop=drop,
        hashes=hashes,
        verdicts=verdicts,
        repeated=repeated,
        clock=lab.clock,
    )
    store.close()


def test_the_carousel_repairs_a_lost_delta_without_waiting_for_a_snapshot(lossy):
    lossy.runner.run_once()  # snapshot, sequence 1
    lossy.drop.add(2)
    lossy.feed.window.append("b" * 64)
    lossy.clock.advance()
    [lost] = lossy.runner.run_once()
    assert lost.manifest.sequence == 2 and lossy.hashes.current() == {"a" * 64}
    assert lossy.repeated == []  # a delta is repeated from the next cycle on

    lossy.feed.window.append("c" * 64)
    lossy.clock.advance()
    [newer] = lossy.runner.run_once()
    # Delta 3 arrives first and waits; the repeat of 2 then lets both through.
    assert newer.manifest.kind is Kind.DELTA and len(lossy.repeated) == 1
    assert lossy.verdicts[-2:] == [Verdict.GAP, Verdict.APPLY]
    assert lossy.hashes.current() == {"a" * 64, "b" * 64, "c" * 64}


def test_the_carousel_repeats_only_the_last_deltas_since_the_snapshot(lossy):
    lossy.runner.run_once()
    for value in "bcd":
        lossy.feed.window.append(value * 64)
        lossy.clock.advance()
        lossy.runner.run_once()
    lossy.repeated.clear()
    lossy.clock.advance()
    assert lossy.runner.run_once() == []  # nothing new, the carousel still turns
    # carousel = 2: deltas 3 and 4, oldest first; the receiver already has both.
    sequences = [json.loads(e)["manifest"]["sequence"] for e in lossy.repeated]
    assert sequences == [3, 4]
    # A real receiver drops both before verifying them again (already completed).
    assert lossy.verdicts[-2:] == [Verdict.STALE, Verdict.DUPLICATE]
    link = json.loads((lossy.runner.config.state_dir / "metrics.json").read_text())["link"]
    assert link["last_cycle"] == {
        "transfers": 0,
        "transfer_bytes": 0,
        "carousel_transfers": 2,
        "carousel_bytes": 200,
    }
    assert link["total"]["transfers"] == 4 and link["total"]["transfer_bytes"] == 4000


def test_a_snapshot_empties_the_carousel_and_is_never_repeated(lossy):
    lossy.runner.run_once()
    lossy.feed.window.append("b" * 64)
    lossy.clock.advance()
    lossy.runner.run_once()
    lossy.repeated.clear()
    lossy.clock.advance(timedelta(hours=7))  # past the snapshot interval
    [snapshot] = lossy.runner.run_once()
    assert snapshot.manifest.kind is Kind.SNAPSHOT
    assert lossy.repeated == []  # the delta before it is covered by it
    lossy.clock.advance()
    lossy.runner.run_once()
    assert lossy.repeated == []


def test_a_transfer_missing_from_the_outbox_is_skipped(lossy, caplog):
    lossy.runner.run_once()
    lossy.feed.window.append("b" * 64)
    lossy.clock.advance()
    [delta] = lossy.runner.run_once()
    for path in (lossy.runner.outbox).glob("*-000000000002.*"):
        path.unlink()
    lossy.clock.advance()
    with caplog.at_level(logging.WARNING):
        lossy.runner.run_once()
    assert "cannot repeat" in caplog.text and lossy.repeated == []
