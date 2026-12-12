"""run-low cycles against a real store and packager, delivered to a real high side intake."""

import dataclasses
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
        revoke_after_missing=3,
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
        store = Store(config.state_dir / "store.sqlite3", config.max_objects)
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
        config=config, clock=clock, delivered=delivered, hashes=hashes, runner=runner
    )
    for store in stores:
        store.close()


def write_list(path, *values):
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = [f'{{"type": "sha256", "value": "{v}", "source": "curated"}}' for v in values]
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")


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


def test_indicator_missing_from_k_full_reads_is_revoked_on_the_high_side(lab, tmp_path):
    path = tmp_path / "curated.jsonl"
    write_list(path, "a" * 64, "b" * 64)
    runner = lab.runner(JsonlSource(path, "curated"))
    runner.run_once()
    assert lab.hashes.current() == {"a" * 64, "b" * 64}

    write_list(path, "b" * 64)
    assert cycles(lab, runner, 2) == [None, None]
    assert lab.hashes.current() == {"a" * 64, "b" * 64}
    [revocation] = cycles(lab, runner, 1)
    assert revocation.manifest.kind is Kind.DELTA
    assert lab.hashes.current() == {"b" * 64}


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
