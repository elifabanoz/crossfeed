import json
import logging
from datetime import timedelta

import pytest
from conftest import FIXED_TIME, sha256_objects
from test_intake import assembled

from crossfeed.contract import Kind
from crossfeed.high.intake import Intake
from crossfeed.high.monitor import Monitor
from crossfeed.transport import Assembled, Reassembler
from crossfeed.transport.udp import SocketStats

HOUR = timedelta(hours=1)


class Clock:
    def __init__(self):
        self.now = FIXED_TIME

    def __call__(self):
        return self.now


@pytest.fixture
def receiver(tmp_path, trust):
    clock = Clock()

    def build():
        intake = Intake(trust, tmp_path / "high" / "state.json", [], clock=clock)
        monitor = Monitor(tmp_path / "high" / "metrics.json", intake, Reassembler(), clock=clock)
        return intake, monitor

    return clock, build, tmp_path / "high" / "metrics.json"


def report(path):
    return json.loads(path.read_text())


def test_status_file_counts_what_happened(receiver, make_packager):
    clock, build, path = receiver
    intake, monitor = build()
    packager = make_packager()
    intake.handle(assembled(packager.build(sha256_objects("a" * 64), Kind.SNAPSHOT)))
    second = packager.build(sha256_objects("b" * 64), Kind.DELTA)
    intake.handle(assembled(packager.build(sha256_objects("c" * 64), Kind.DELTA)))  # gap
    intake.handle(assembled(second))
    intake.handle(assembled(second))  # stale: the spool already moved past it
    broken = Assembled(b"\0" * 16, b"{}", b"", 0)
    intake.handle(broken)
    monitor.reassembler.feed(b"not a frame")
    monitor.tick(force=True)

    status = report(path)
    assert status["transfers"] == {
        "applied": 3,
        "apply": 2,
        "stale": 1,
        "gap": 1,
        "rejected": 1,
    }
    assert status["frames"]["malformed"] == 1
    assert status["pending"] == {"transfers": 0, "bytes": 0}
    assert status["streams"]["ti"] == {
        "epoch": 1,
        "sequence": 3,
        "applied_at": "2026-12-12T09:00:00.000Z",
        "open": True,
        "pending": 0,
        "starving": False,
    }
    assert status["last_applied_at"] == "2026-12-12T09:00:00.000Z"
    assert status["starving"] == []


def test_a_silent_stream_raises_the_alarm_once(receiver, make_packager, caplog):
    clock, build, path = receiver
    intake, monitor = build()
    packager = make_packager()
    intake.handle(assembled(packager.build(sha256_objects("a" * 64), Kind.SNAPSHOT)))
    clock.now += 12 * HOUR
    monitor.tick()
    assert report(path)["starving"] == []

    clock.now += timedelta(seconds=1)
    with caplog.at_level(logging.INFO):
        monitor.tick(force=True)
        monitor.tick(force=True)
    assert report(path)["starving"] == ["ti"]
    assert report(path)["streams"]["ti"]["starving"] is True
    assert caplog.text.count("stream ti has applied nothing since") == 1

    caplog.clear()
    intake.handle(assembled(packager.build(sha256_objects("b" * 64), Kind.DELTA)))
    with caplog.at_level(logging.INFO):
        monitor.tick(force=True)
    assert report(path)["starving"] == []
    assert "stream ti is receiving again" in caplog.text


def test_a_closed_stream_is_not_expected_to_send(receiver, make_packager):
    clock, build, path = receiver
    intake, monitor = build()
    intake.handle(assembled(make_packager().build([], Kind.SNAPSHOT)))
    clock.now += 48 * HOUR
    monitor.tick(force=True)
    assert report(path)["streams"]["ti"]["open"] is False
    assert report(path)["starving"] == []


def test_nothing_at_all_since_the_start(receiver, caplog):
    clock, build, path = receiver
    _, monitor = build()
    clock.now += 13 * HOUR
    with caplog.at_level(logging.WARNING):
        monitor.tick(force=True)
    assert report(path)["starving"] == ["*"]
    assert "nothing applied since the start" in caplog.text


def test_last_applied_time_survives_a_restart(receiver, make_packager):
    clock, build, path = receiver
    intake, _ = build()
    intake.handle(assembled(make_packager().build(sha256_objects("a" * 64), Kind.SNAPSHOT)))
    # The receiver was down for a day: the stream is starving as soon as it is back.
    clock.now += 24 * HOUR
    _, monitor = build()
    monitor.tick(force=True)
    assert report(path)["starving"] == ["ti"]


def test_the_file_is_written_at_most_every_few_seconds(receiver):
    clock, build, path = receiver
    _, monitor = build()
    monitor.tick()
    first = report(path)["updated"]
    clock.now += timedelta(seconds=5)
    monitor.tick()
    assert report(path)["updated"] == first
    clock.now += timedelta(seconds=5)
    monitor.tick()
    assert report(path)["updated"] != first


def test_socket_counters_are_reported(receiver, tmp_path, trust):
    clock, _, path = receiver
    intake = Intake(trust, tmp_path / "high" / "state.json", [], clock=clock)
    stats = SocketStats(datagrams=10, queue_full=3, queue_peak=7)
    Monitor(path, intake, Reassembler(), clock=clock, socket_stats=stats).tick()
    assert report(path)["socket"] == {
        "datagrams": 10,
        "oversize": 0,
        "queue_full": 3,
        "queue_peak": 7,
    }
