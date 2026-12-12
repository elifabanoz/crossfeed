from datetime import UTC, datetime, timedelta

import pytest

from crossfeed.low.sources.base import Mode
from crossfeed.low.store import Store
from crossfeed.stix import Indicator

T0 = datetime(2026, 12, 12, 9, 0, 0, tzinfo=UTC)
K = 3


def sha(c):
    return Indicator.create("sha256", c * 64, source="feed")


@pytest.fixture
def store(tmp_path):
    with Store(tmp_path / "store.sqlite3", max_objects=100) as opened:
        yield opened


def apply(store, indicators, mode=Mode.RECENT, source="feed", at=T0):
    return store.apply(source, mode, indicators, at, "test-producer", K)


def active_values(store):
    return sorted(obj["pattern"][-66:-2] for obj in store.active_objects())


def test_new_indicators_are_added_and_pending(store):
    result = apply(store, [sha("a"), sha("b")])
    assert (result.added, result.updated, result.unchanged) == (2, 0, 0)
    assert len(store.pending_objects()) == 2


def test_same_read_twice_changes_nothing(store):
    apply(store, [sha("a")])
    store.mark_sent("ti", 1, 1, "snapshot", "2026-12-12T09:00:00Z", [])
    result = apply(store, [sha("a")], at=T0 + timedelta(hours=1))
    assert (result.added, result.updated, result.unchanged) == (0, 0, 1)
    assert store.pending_objects() == []


def test_changed_content_creates_a_later_version(store):
    apply(store, [sha("a")])
    [before] = store.active_objects()
    changed = Indicator.create("sha256", "a" * 64, source="feed", labels=["new"])
    # Same instant on purpose: the new version must still be strictly later.
    result = apply(store, [changed])
    [after] = store.pending_objects()
    assert result.updated == 1
    assert after["labels"] == ["new"]
    assert after["modified"] > before["modified"]
    assert after["created"] == before["created"]


def test_recent_reads_never_revoke(store):
    apply(store, [sha("a"), sha("b")])
    for day in range(1, 30):
        result = apply(store, [sha("b")], at=T0 + timedelta(days=day))
        assert result.revoked == 0
    assert active_values(store) == ["a" * 64, "b" * 64]


def test_full_reads_revoke_after_k_consecutive_misses(store):
    apply(store, [sha("a"), sha("b")], Mode.FULL)
    store.mark_sent("ti", 1, 1, "snapshot", "2026-12-12T09:00:00Z", [])
    for miss in range(1, K):
        assert apply(store, [sha("b")], Mode.FULL, at=T0 + timedelta(days=miss)).revoked == 0
    result = apply(store, [sha("b")], Mode.FULL, at=T0 + timedelta(days=K))
    assert result.revoked == 1
    [revoked] = store.pending_objects()
    assert revoked["revoked"] is True
    assert active_values(store) == ["b" * 64]


def test_a_reappearance_resets_the_miss_count(store):
    apply(store, [sha("a")], Mode.FULL)
    for day in range(1, 10):
        present = [sha("a")] if day % K == 0 else []
        assert apply(store, present, Mode.FULL, at=T0 + timedelta(days=day)).revoked == 0
    assert active_values(store) == ["a" * 64]


def test_recent_sighting_of_the_same_source_resets_misses(store):
    apply(store, [sha("a")], Mode.FULL)
    for day in range(1, 10):
        apply(store, [], Mode.FULL, at=T0 + timedelta(days=day, hours=1))
        apply(store, [sha("a")], Mode.RECENT, at=T0 + timedelta(days=day, hours=2))
    assert active_values(store) == ["a" * 64]


def test_an_indicator_another_source_still_reports_is_not_revoked(store):
    apply(store, [sha("a")], Mode.FULL, source="full-feed")
    apply(store, [sha("a")], Mode.RECENT, source="recent-feed")
    for day in range(1, K + 2):
        assert apply(store, [], Mode.FULL, "full-feed", T0 + timedelta(days=day)).revoked == 0
    assert active_values(store) == ["a" * 64]


def test_full_reads_of_one_source_do_not_touch_another(store):
    apply(store, [sha("a")], Mode.FULL, source="one")
    apply(store, [sha("b")], Mode.FULL, source="two")
    for day in range(1, K + 1):
        apply(store, [sha("a")], Mode.FULL, "one", T0 + timedelta(days=day))
    assert active_values(store) == ["a" * 64, "b" * 64]


def test_revocation_is_permanent(store):
    apply(store, [sha("a")], Mode.FULL)
    for day in range(1, K + 1):
        apply(store, [], Mode.FULL, at=T0 + timedelta(days=day))
    store.mark_sent("ti", 1, 2, "snapshot", "2026-12-12T09:00:00Z", [])
    result = apply(store, [sha("a")], Mode.FULL, at=T0 + timedelta(days=10))
    assert result.seen_after_revocation == 1
    assert active_values(store) == []
    assert store.pending_objects() == []


def test_body_follows_the_first_source_while_it_still_reports(store):
    apply(store, [Indicator.create("sha256", "a" * 64, source="one", confidence=90)], source="one")
    other = Indicator.create("sha256", "a" * 64, source="two", confidence=10)
    for hour in range(1, 4):
        assert apply(store, [other], source="two", at=T0 + timedelta(hours=hour)).updated == 0
    [obj] = store.active_objects()
    assert obj["confidence"] == 90


def test_object_limit_refuses_new_objects(tmp_path):
    with Store(tmp_path / "small.sqlite3", max_objects=2) as small:
        result = small.apply(
            "feed", Mode.RECENT, [sha("a"), sha("b"), sha("c")], T0, "test-producer", K
        )
        assert (result.added, result.refused) == (2, 1)
        assert small.counts()["objects"] == 2
        # Existing objects still update at the limit.
        changed = Indicator.create("sha256", "a" * 64, source="feed", labels=["x"])
        assert small.apply("feed", Mode.RECENT, [changed], T0, "test-producer", K).updated == 1


def test_delta_clears_only_what_it_carried(store):
    apply(store, [sha("a"), sha("b")])
    first = store.pending_objects()[0]["id"]
    store.mark_sent("ti", 1, 1, "delta", "2026-12-12T09:00:00Z", [first])
    assert [obj["id"] for obj in store.pending_objects()] != [first]
    assert len(store.pending_objects()) == 1


def test_failed_apply_rolls_back(store):
    def broken():
        yield sha("a")
        raise RuntimeError("feed parser crashed")

    with pytest.raises(RuntimeError):
        apply(store, broken())
    assert store.counts() == {"objects": 0, "revoked": 0, "pending": 0}
    assert store.last_run("feed", Mode.RECENT) is None


def test_state_survives_reopening(tmp_path):
    path = tmp_path / "store.sqlite3"
    with Store(path, max_objects=10) as first:
        first.apply("feed", Mode.FULL, [sha("a")], T0, "test-producer", K)
        first.mark_sent("ti", 1, 1, "snapshot", "2026-12-12T09:00:00Z", [])
    with Store(path, max_objects=10) as second:
        assert second.last_run("feed", Mode.FULL) == T0
        assert second.last_snapshot("ti", 1) == T0
        assert second.latest_sent("ti") == (1, 1)
        assert len(second.active_objects()) == 1


def test_duplicate_rows_merge_the_same_way_in_any_order(store):
    early = datetime(2026, 12, 1, tzinfo=UTC)
    rows = [
        Indicator.create("sha256", "a" * 64, "feed", confidence=50, labels=["x"], first_seen=T0),
        Indicator.create(
            "sha256", "a" * 64, "feed", confidence=90, labels=["y"], malware_family="Zeta"
        ),
        Indicator.create("sha256", "a" * 64, "feed", first_seen=early, malware_family="Alpha"),
    ]
    assert apply(store, rows).added == 1
    [obj] = store.active_objects()
    assert (obj["confidence"], obj["labels"], obj["name"]) == (90, ["x", "y"], "Alpha")
    assert obj["created"].startswith("2026-12-01")
    for hour, order in enumerate([rows[::-1], rows[1:] + rows[:1]], start=1):
        result = apply(store, order, at=T0 + timedelta(hours=hour))
        assert (result.updated, result.unchanged) == (0, 1)
