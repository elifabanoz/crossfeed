"""run-low cycles against a real store and packager, delivered to a real high side intake."""

import dataclasses
import json
import logging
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
from crossfeed.low.packager import Packager
from crossfeed.low.scheduler import LowRunner
from crossfeed.low.sources import JsonlSource
from crossfeed.low.sources.base import Mode
from crossfeed.low.store import Store, StoreError
from crossfeed.stix import Indicator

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

    def runner(*sources, **changes):
        settings = []
        for source in sources:
            full = Mode.FULL in source.modes
            settings.append(
                dataclasses.replace(
                    base.sources["urlhaus"],
                    name=source.name,
                    enabled=True,
                    recent_every_seconds=0 if full else 900,
                    full_every_seconds=900 if full else 0,
                )
            )
        store = Store(config.state_dir / "store.sqlite3", config.max_objects, durable=False)
        stores.append(store)
        packager = Packager(
            config.stream,
            config.producer,
            signing_key,
            config.state_dir / "state.json",
            clock=clock,
        )
        return LowRunner(
            dataclasses.replace(config, **changes),
            list(zip(settings, sources, strict=True)),
            store,
            packager,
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


def cycles(lab, runner, count):
    sent = []
    for _ in range(count):
        lab.clock.advance()
        sent.append(runner.run_once())
    return sent


def test_first_cycle_sends_a_snapshot_then_nothing_while_the_feed_is_unchanged(lab):
    runner = lab.runner(RecentFeed("a" * 64, "b" * 64))
    first = runner.run_once()
    assert first.manifest.kind is Kind.SNAPSHOT
    assert lab.hashes.current() == {"a" * 64, "b" * 64}
    assert cycles(lab, runner, 3) == [None, None, None]


def test_a_change_goes_out_as_a_delta(lab):
    feed = RecentFeed("a" * 64)
    runner = lab.runner(feed)
    runner.run_once()
    feed.window.append("c" * 64)
    lab.clock.advance()
    delta = runner.run_once()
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
    first = runner.run_once()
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
    delta = runner.run_once()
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
    expiry = runner.run_once()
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
    assert runner.run_once().manifest.kind is Kind.SNAPSHOT
    lab.clock.advance(timedelta(days=2) - CYCLE)
    runner.run_once()
    assert runner.store.counts()["expired"] == 1
    cycles(lab, runner, 1)
    assert runner.store.counts() == {"active": 1, "expired": 0, "revoked": 0, "pending": 0}


def test_periodic_snapshot(lab):
    runner = lab.runner(RecentFeed("a" * 64))
    runner.run_once()
    lab.clock.advance(timedelta(hours=6))
    assert runner.run_once().manifest.kind is Kind.SNAPSHOT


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
    assert names[-1].startswith("ti-000001-000000000008")


def test_oversized_transfer_burns_no_sequence(lab, caplog):
    feed = RecentFeed("a" * 64)
    runner = lab.runner(feed, max_payload_bytes=100)
    with caplog.at_level(logging.ERROR):
        assert runner.run_once() is None
    assert "limit is 100" in caplog.text
    assert lab.delivered == []
    runner.config = dataclasses.replace(runner.config, max_payload_bytes=1 << 20)
    assert runner.run_once().manifest.sequence == 1


def test_lost_producer_state_is_refused(lab):
    runner = lab.runner(RecentFeed("a" * 64))
    runner.run_once()
    (lab.config.state_dir / "state.json").unlink()
    with pytest.raises(StoreError, match="raise the epoch"):
        runner.package(lab.clock())


def test_restart_keeps_schedule_and_numbering(lab):
    feed = RecentFeed("a" * 64)
    lab.runner(feed).run_once()
    # A new runner on the same state directory, a moment later: not due, nothing to send.
    lab.clock.advance(timedelta(minutes=1))
    assert lab.runner(feed).run_once() is None
    feed.window.append("b" * 64)
    lab.clock.advance()
    assert lab.runner(feed).run_once().manifest.sequence == 2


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
    )
    runner = lab.runner(RecentFeed())
    return LowRunner(
        runner.config, [(settings, feed)], runner.store, runner.packager, runner.send, lab.clock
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
        assert runner.run_once() is None
    assert "decodes to" in caplog.text
    assert lab.delivered == []
