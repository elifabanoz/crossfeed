import pytest
from conftest import sha256_objects

from crossfeed.contract import Kind, Verdict
from crossfeed.high.intake import Intake
from crossfeed.high.sinks import ArchiveSink, HashListSink
from crossfeed.transport import Assembled
from crossfeed.transport.chunker import transfer_id


def assembled(transfer):
    return Assembled(transfer_id(transfer.envelope), transfer.envelope, transfer.payload, 0)


@pytest.fixture
def high(tmp_path, trust):
    hashes = HashListSink(tmp_path / "high" / "hashes.txt")
    intake = Intake(
        trust,
        tmp_path / "high" / "state.json",
        [ArchiveSink(tmp_path / "high" / "archive"), hashes],
    )
    return intake, hashes


def test_snapshot_then_deltas(make_packager, high):
    intake, hashes = high
    packager = make_packager()
    snapshot = packager.build(sha256_objects("a" * 64, "b" * 64), Kind.SNAPSHOT)
    delta = packager.build(sha256_objects("c" * 64, revoked=["a" * 64]), Kind.DELTA)

    assert intake.handle(assembled(snapshot)).verdict is Verdict.APPLY
    assert intake.handle(assembled(delta)).verdict is Verdict.APPLY
    assert hashes.current() == {"b" * 64, "c" * 64}


def test_out_of_order_deltas_are_buffered_then_applied(make_packager, high):
    intake, hashes = high
    packager = make_packager()
    snapshot = packager.build(sha256_objects("a" * 64), Kind.SNAPSHOT)
    deltas = [packager.build(sha256_objects(c * 64), Kind.DELTA) for c in "bcd"]

    intake.handle(assembled(snapshot))
    assert intake.handle(assembled(deltas[2])).verdict is Verdict.GAP
    assert intake.handle(assembled(deltas[1])).verdict is Verdict.GAP
    outcome = intake.handle(assembled(deltas[0]))
    assert [m.sequence for m in outcome.applied] == [2, 3, 4]
    assert hashes.current() == {c * 64 for c in "abcd"}


def test_replayed_transfer_changes_nothing(make_packager, high):
    intake, hashes = high
    packager = make_packager()
    snapshot = packager.build(sha256_objects("a" * 64), Kind.SNAPSHOT)
    delta = packager.build(sha256_objects("b" * 64), Kind.DELTA)
    for transfer in (snapshot, delta):
        intake.handle(assembled(transfer))
    assert intake.handle(assembled(delta)).verdict is Verdict.DUPLICATE
    assert intake.handle(assembled(snapshot)).verdict is Verdict.STALE
    assert hashes.current() == {"a" * 64, "b" * 64}


def test_position_survives_restart(make_packager, tmp_path, trust, high):
    intake, _ = high
    packager = make_packager()
    snapshot = packager.build(sha256_objects("a" * 64), Kind.SNAPSHOT)
    intake.handle(assembled(snapshot))
    restarted = Intake(trust, tmp_path / "high" / "state.json", [])
    assert restarted.handle(assembled(snapshot)).verdict is Verdict.DUPLICATE


def test_tampered_payload_is_rejected_not_applied(make_packager, high):
    intake, hashes = high
    snapshot = make_packager().build(sha256_objects("a" * 64), Kind.SNAPSHOT)
    broken = Assembled(
        transfer_id(snapshot.envelope), snapshot.envelope, b"x" + snapshot.payload[1:], 0
    )
    outcome = intake.handle(broken)
    assert outcome.rejected and outcome.verdict is None
    assert hashes.current() == set()


def test_first_transfer_of_epoch_must_be_snapshot(make_packager):
    with pytest.raises(ValueError, match="snapshot"):
        make_packager().build(sha256_objects("a" * 64), Kind.DELTA)
