import pytest

from crossfeed.contract import Encoding, Kind, Manifest, Payload
from crossfeed.high.sinks import HashListSink
from crossfeed.stix import is_passive

A, B, C = "a" * 64, "b" * 64, "c" * 64


def manifest(kind, stream="urlhaus.00"):
    payload = Payload(encoding=Encoding.GZIP, size=1, sha256="0" * 64, object_count=1)
    return Manifest(
        stream=stream,
        epoch=1,
        sequence=1,
        kind=kind,
        created="2026-12-12T09:00:00Z",
        producer_id="p",
        producer_version="0",
        payload=payload,
    )


def indicator(digest, **extra):
    return {
        "type": "indicator",
        "id": f"indicator--{digest[:8]}",
        "pattern": f"[file:hashes.'SHA-256' = '{digest}']",
        "valid_from": "2026-12-01T00:00:00.000Z",
        "modified": "2026-12-12T09:00:00.000Z",
        **extra,
    }


def apply(sink, kind, *objects, stream="urlhaus.00"):
    sink.apply(manifest(kind, stream), {"type": "bundle", "objects": list(objects)})
    return sink.current()


@pytest.mark.parametrize(
    ("extra", "passive"),
    [
        ({}, False),
        ({"revoked": True}, True),
        ({"revoked": False}, False),
        ({"valid_until": "2026-12-12T09:00:00.000Z"}, True),
        ({"valid_until": "2026-12-12T08:59:59.999Z"}, True),
        ({"valid_until": "2026-12-12T09:00:00.001Z"}, False),
        # Far in the past or future: only the object's own modified counts, not a clock.
        ({"valid_until": "2099-01-01T00:00:00Z"}, False),
        ({"valid_until": "2000-01-01T00:00:00Z"}, True),
    ],
)
def test_passive_rule_uses_only_the_object(extra, passive):
    assert is_passive(indicator(A, **extra)) is passive


@pytest.mark.parametrize("valid_until", ["tomorrow", 5, "2026-12-12T09:00:00"])
def test_unreadable_valid_until_is_an_error(valid_until):
    with pytest.raises(ValueError):
        is_passive(indicator(A, valid_until=valid_until))


def test_expired_and_revoked_values_leave_the_list(tmp_path):
    sink = HashListSink(tmp_path / "hashes.txt")
    assert apply(sink, Kind.SNAPSHOT, indicator(A), indicator(B)) == {A, B}
    expired = indicator(A, valid_until="2026-12-12T09:00:00.000Z")
    assert apply(sink, Kind.DELTA, expired) == {B}
    assert apply(sink, Kind.DELTA, indicator(B, revoked=True)) == set()


def test_active_wins_when_one_bundle_carries_both(tmp_path):
    sink = HashListSink(tmp_path / "hashes.txt")
    apply(sink, Kind.SNAPSHOT, indicator(A))
    old = indicator(A, revoked=True)
    new = dict(indicator(A), id="indicator--next-generation")
    for objects in ([old, new], [new, old]):
        assert apply(sink, Kind.DELTA, *objects) == {A}
    expired = indicator(A, valid_until="2026-12-12T09:00:00.000Z")
    assert apply(sink, Kind.SNAPSHOT, expired, new) == {A}


def test_object_with_broken_timestamps_is_skipped(tmp_path, caplog):
    sink = HashListSink(tmp_path / "hashes.txt")
    assert apply(sink, Kind.SNAPSHOT, indicator(A, valid_until="soon"), indicator(B)) == {B}
    assert "ignored" in caplog.text


def test_each_stream_keeps_its_own_set(tmp_path):
    sink = HashListSink(tmp_path / "hashes.txt")
    apply(sink, Kind.SNAPSHOT, indicator(A), indicator(B), stream="threatfox.00")
    assert apply(sink, Kind.SNAPSHOT, indicator(B), indicator(C), stream="urlhaus.03") == {A, B, C}
    assert sink.current("threatfox.00") == {A, B}
    assert (tmp_path / "hashes.d" / "urlhaus.03.txt").read_text() == f"{B}\n{C}\n"
    # A snapshot replaces only its own stream's set.
    assert apply(sink, Kind.SNAPSHOT, indicator(C), stream="threatfox.00") == {B, C}
    # A value two streams report stays while either still reports it.
    expired = indicator(B, valid_until="2026-12-12T09:00:00.000Z")
    assert apply(sink, Kind.DELTA, expired, stream="urlhaus.03") == {C}
    assert sink.current("urlhaus.03") == {C}


def test_union_keeps_a_value_another_stream_still_reports(tmp_path):
    sink = HashListSink(tmp_path / "hashes.txt")
    apply(sink, Kind.SNAPSHOT, indicator(A), stream="threatfox.01")
    apply(sink, Kind.SNAPSHOT, indicator(A), stream="malwarebazaar.00")
    assert apply(sink, Kind.DELTA, indicator(A, revoked=True), stream="threatfox.01") == {A}
    assert apply(sink, Kind.SNAPSHOT, stream="malwarebazaar.00") == set()


def test_empty_snapshot_closes_a_stream(tmp_path):
    sink = HashListSink(tmp_path / "hashes.txt")
    apply(sink, Kind.SNAPSHOT, indicator(A), stream="urlhaus.04")
    apply(sink, Kind.SNAPSHOT, indicator(B), stream="urlhaus.00")
    assert apply(sink, Kind.SNAPSHOT, stream="urlhaus.04") == {B}
    assert sorted(p.name for p in (tmp_path / "hashes.d").iterdir()) == ["urlhaus.00.txt"]


def test_applying_the_same_transfer_twice_changes_nothing(tmp_path):
    sink = HashListSink(tmp_path / "hashes.txt")
    apply(sink, Kind.SNAPSHOT, indicator(A), indicator(B), stream="urlhaus.00")
    expired = indicator(B, valid_until="2026-12-12T09:00:00.000Z")
    once = apply(sink, Kind.DELTA, expired, indicator(C), stream="urlhaus.00")
    assert apply(sink, Kind.DELTA, expired, indicator(C), stream="urlhaus.00") == once == {A, C}
