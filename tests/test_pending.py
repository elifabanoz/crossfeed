import logging

import pytest
from conftest import sha256_objects
from test_intake import assembled

from crossfeed.contract import Kind, Position, Verdict
from crossfeed.high.intake import Intake
from crossfeed.high.pending import PendingSpool
from crossfeed.high.sinks import HashListSink


@pytest.fixture
def setup(tmp_path, trust, make_packager):
    hashes = HashListSink(tmp_path / "high" / "hashes.txt")

    def intake(**limits):
        return Intake(trust, tmp_path / "high" / "state.json", [hashes], **limits)

    packager = make_packager()
    snapshot = packager.build(sha256_objects("a" * 64), Kind.SNAPSHOT)
    deltas = [packager.build(sha256_objects(c * 64), Kind.DELTA) for c in "bcdef"]
    return intake, hashes, snapshot, deltas, tmp_path / "high" / "pending"


def test_early_deltas_wait_on_disk_and_survive_a_restart(setup):
    intake, hashes, snapshot, deltas, spool = setup
    first = intake()
    first.handle(assembled(snapshot))
    assert first.handle(assembled(deltas[2])).verdict is Verdict.GAP
    assert first.handle(assembled(deltas[1])).verdict is Verdict.GAP
    assert sorted(p.name for p in (spool / "ti").iterdir()) == [
        "000001-000000000003.envelope",
        "000001-000000000003.payload",
        "000001-000000000004.envelope",
        "000001-000000000004.payload",
    ]

    restarted = intake()
    assert restarted.pending.count == 2
    outcome = restarted.handle(assembled(deltas[0]))
    assert [m.sequence for m in outcome.applied] == [2, 3, 4]
    assert hashes.current() == {c * 64 for c in "abcd"}
    assert restarted.pending.count == 0
    assert list((spool / "ti").iterdir()) == []


def test_resume_applies_what_became_next_while_stopped(setup, tmp_path):
    intake, hashes, snapshot, deltas, _ = setup
    first = intake()
    first.handle(assembled(snapshot))
    first.handle(assembled(deltas[1]))  # sequence 3 waits for 2
    # Sequence 2 is applied by a receiver that does not see this spool, as after a crash
    # between applying it and draining.
    other = intake(pending_dir=tmp_path / "elsewhere")
    other.handle(assembled(deltas[0]))
    restarted = intake()
    assert [m.sequence for m in restarted.resume()] == [3]
    assert hashes.current() == {c * 64 for c in "abc"}


def test_a_spooled_transfer_is_verified_again(setup, caplog):
    intake, hashes, snapshot, deltas, spool = setup
    first = intake()
    first.handle(assembled(snapshot))
    first.handle(assembled(deltas[1]))
    payload = spool / "ti" / "000001-000000000003.payload"
    data = bytearray(payload.read_bytes())
    data[len(data) // 2] ^= 0xFF
    payload.write_bytes(bytes(data))
    with caplog.at_level(logging.WARNING):
        outcome = first.handle(assembled(deltas[0]))
    assert [m.sequence for m in outcome.applied] == [2]
    assert "pending ti Position(epoch=1, sequence=3) dropped" in caplog.text
    assert "d" * 64 not in hashes.current() and "c" * 64 not in hashes.current()


def test_a_renamed_entry_is_not_applied_in_the_wrong_place(setup, caplog):
    intake, _, snapshot, deltas, spool = setup
    first = intake()
    first.handle(assembled(snapshot))
    first.handle(assembled(deltas[2]))  # sequence 4
    for suffix in (".envelope", ".payload"):
        (spool / "ti" / f"000001-000000000004{suffix}").rename(
            spool / "ti" / f"000001-000000000003{suffix}"
        )
    restarted = intake()
    restarted.handle(assembled(deltas[0]))
    with caplog.at_level(logging.WARNING):
        assert [m.sequence for m in restarted.resume()] == []
    assert "not the one its name says" in caplog.text
    assert restarted.positions["ti"] == Position(1, 2)


def test_a_later_snapshot_makes_waiting_deltas_stale(setup, make_packager):
    intake, hashes, snapshot, deltas, spool = setup
    first = intake()
    first.handle(assembled(snapshot))
    first.handle(assembled(deltas[3]))  # sequence 5 waits for 2
    # The same producer's next transfer, a snapshot at sequence 7, applies at once.
    later = make_packager().build(sha256_objects("f" * 64), Kind.SNAPSHOT)
    assert first.handle(assembled(later)).verdict is Verdict.APPLY
    assert first.positions["ti"] == Position(1, 7)
    assert first.pending.count == 0
    assert list((spool / "ti").iterdir()) == []


def test_count_per_stream_keeps_the_oldest(setup):
    intake, _, snapshot, deltas, _ = setup
    first = intake(max_pending_per_stream=2)
    first.handle(assembled(snapshot))
    for delta in deltas[1:]:
        first.handle(assembled(delta))
    assert first.pending.positions("ti") == [Position(1, 3), Position(1, 4)]


def test_bytes_are_bounded_across_streams(tmp_path, make_packager):
    small = make_packager("small", "small.json")
    large = make_packager("large", "large.json")
    small.build(sha256_objects("a" * 64), Kind.SNAPSHOT)
    large.build(sha256_objects("a" * 64), Kind.SNAPSHOT)
    entries = [
        packager.build(sha256_objects("b" * 64), Kind.DELTA)
        for packager in (large, large, large, small)
    ]
    size = max(len(t.envelope) + len(t.payload) for t in entries)
    spool = PendingSpool(tmp_path / "pending", max_per_stream=10, max_bytes=3 * size)
    kept = [spool.put(t.manifest, t.envelope, t.payload) for t in entries]
    assert kept == [True, True, True, True]
    assert spool.total <= 3 * size
    # The stream holding the most gave up its newest entry.
    assert spool.positions("large") == [Position(1, 2), Position(1, 3)]
    assert spool.positions("small") == [Position(1, 2)]

    tiny = PendingSpool(tmp_path / "tiny", max_bytes=100)
    assert tiny.put(entries[0].manifest, entries[0].envelope, entries[0].payload) is False
    assert tiny.count == 0


def test_interrupted_writes_are_removed_on_start(tmp_path):
    stream = tmp_path / "pending" / "ti"
    stream.mkdir(parents=True)
    (stream / "000001-000000000002.payload").write_bytes(b"no envelope")
    (stream / "000001-000000000003.envelope").write_bytes(b"no payload")
    (stream / ".000001-000000000004.payload.tmp1").write_bytes(b"temporary")
    spool = PendingSpool(tmp_path / "pending")
    assert spool.count == 0
    assert list(stream.iterdir()) == []
