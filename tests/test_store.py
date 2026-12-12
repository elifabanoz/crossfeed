import itertools
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from crossfeed.low.sources.base import Mode
from crossfeed.low.store import Store, StoreError
from crossfeed.stix import Indicator, IndicatorType, is_passive
from crossfeed.stix.normalize import indicator_id, parse_stix_time

T0 = datetime(2026, 12, 12, 9, 0, 0, tzinfo=UTC)
K = 3
SEQUENCE = itertools.count(1)
AGES = {"ipv4": 30, "url": 90, "domain": 180, "md5": 0, "sha1": 0, "sha256": 0}


def sha(c, **extra):
    return Indicator.create("sha256", c * 64, source="feed", **extra)


@pytest.fixture
def store(tmp_path):
    with Store(tmp_path / "store.sqlite3", max_objects=100, durable=False) as opened:
        yield opened


def apply(store, indicators, mode=Mode.RECENT, source="feed", at=T0):
    return store.apply(source, mode, indicators, at, "test-producer", K)


def active_values(store):
    return sorted(obj["pattern"][-66:-2] for obj in store.active_objects())


def snapshot(store, at):
    store.mark_sent("ti", 1, next(SEQUENCE), "snapshot", at.strftime("%Y-%m-%dT%H:%M:%SZ"), [])


def only_pending(store):
    [obj] = store.pending_objects()
    return obj


def test_new_indicators_are_added_and_pending(store):
    result = apply(store, [sha("a"), sha("b")])
    assert (result.added, result.updated, result.unchanged) == (2, 0, 0)
    assert len(store.pending_objects()) == 2


def test_same_read_twice_changes_nothing(store):
    apply(store, [sha("a")])
    snapshot(store, T0)
    result = apply(store, [sha("a")], at=T0 + timedelta(hours=1))
    assert (result.added, result.updated, result.unchanged) == (0, 0, 1)
    assert store.pending_objects() == []


def test_changed_content_creates_a_later_version(store):
    apply(store, [sha("a")])
    [before] = store.active_objects()
    # Same instant on purpose: the new version must still be strictly later.
    assert apply(store, [sha("a", labels=["new"])]).updated == 1
    after = only_pending(store)
    assert after["labels"] == ["new"]
    assert after["modified"] > before["modified"]
    assert after["created"] == before["created"]


def test_duplicate_rows_merge_the_same_way_in_any_order(store):
    early = datetime(2026, 12, 1, tzinfo=UTC)
    rows = [
        sha("a", confidence=50, labels=["x"], first_seen=T0),
        sha("a", confidence=90, labels=["y"], malware_family="Zeta"),
        sha("a", first_seen=early, malware_family="Alpha"),
    ]
    assert apply(store, rows).added == 1
    [obj] = store.active_objects()
    assert (obj["confidence"], obj["labels"], obj["name"]) == (90, ["x", "y"], "Alpha")
    assert obj["created"].startswith("2026-12-01")
    for hour, order in enumerate([rows[::-1], rows[1:] + rows[:1]], start=1):
        result = apply(store, order, at=T0 + timedelta(hours=hour))
        assert (result.updated, result.unchanged) == (0, 1)


# Expiry ---------------------------------------------------------------------------------


def test_recent_reads_never_end_an_indicator(store):
    apply(store, [sha("a"), sha("b")])
    for day in range(1, 60):
        result = apply(store, [sha("b")], at=T0 + timedelta(days=day))
        assert (result.expired, result.revoked) == (0, 0)
        assert store.expire_aged(T0 + timedelta(days=day), AGES) == 0
    assert active_values(store) == ["a" * 64, "b" * 64]


def test_full_read_misses_expire_instead_of_revoking(store):
    apply(store, [sha("a"), sha("b")], Mode.FULL)
    snapshot(store, T0)
    for miss in range(1, K):
        assert apply(store, [sha("b")], Mode.FULL, at=T0 + timedelta(days=miss)).expired == 0
    at = T0 + timedelta(days=K)
    assert apply(store, [sha("b")], Mode.FULL, at=at).expired == 1
    expired = only_pending(store)
    assert "revoked" not in expired
    assert expired["valid_until"] == expired["modified"]
    assert parse_stix_time(expired["valid_until"]) > parse_stix_time(expired["valid_from"])
    assert is_passive(expired)
    assert active_values(store) == ["b" * 64]
    assert store.counts()["expired"] == 1


def test_reappearance_lifts_the_expiry_under_the_same_id(store):
    apply(store, [sha("a")], Mode.FULL)
    for day in range(1, K + 1):
        apply(store, [], Mode.FULL, at=T0 + timedelta(days=day))
    snapshot(store, T0 + timedelta(days=K))
    result = apply(store, [sha("a")], Mode.RECENT, at=T0 + timedelta(days=10))
    assert result.reactivated == 1
    back = only_pending(store)
    assert back["id"] == indicator_id(IndicatorType.SHA256, "a" * 64)
    assert "valid_until" not in back
    assert not is_passive(back)


def test_a_reappearance_resets_the_miss_count(store):
    apply(store, [sha("a")], Mode.FULL)
    for day in range(1, 10):
        present = [sha("a")] if day % K == 0 else []
        assert apply(store, present, Mode.FULL, at=T0 + timedelta(days=day)).expired == 0
    assert active_values(store) == ["a" * 64]


def test_an_indicator_another_source_still_reports_does_not_expire(store):
    apply(store, [sha("a")], Mode.FULL, source="full-feed")
    apply(store, [sha("a")], Mode.RECENT, source="recent-feed")
    for day in range(1, K + 2):
        assert apply(store, [], Mode.FULL, "full-feed", T0 + timedelta(days=day)).expired == 0
    assert active_values(store) == ["a" * 64]


def test_full_reads_of_one_source_do_not_touch_another(store):
    apply(store, [sha("a")], Mode.FULL, source="one")
    apply(store, [sha("b")], Mode.FULL, source="two")
    for day in range(1, K + 1):
        apply(store, [sha("a")], Mode.FULL, "one", T0 + timedelta(days=day))
    assert active_values(store) == ["a" * 64, "b" * 64]


@pytest.mark.parametrize(
    ("kind", "value", "days"),
    [
        ("ipv4", "192.0.2.1", 30),
        ("url", "http://bad.example.test/x", 90),
        ("domain", "bad.example.test", 180),
    ],
)
def test_ageing_follows_the_type(store, kind, value, days):
    apply(store, [Indicator.create(kind, value, source="feed")])
    assert store.expire_aged(T0 + timedelta(days=days - 1), AGES) == 0
    assert store.expire_aged(T0 + timedelta(days=days, seconds=1), AGES) == 1
    assert store.active_objects() == []
    # Seen again: active again, and the age counts from the new sighting.
    later = T0 + timedelta(days=days + 5)
    assert apply(store, [Indicator.create(kind, value, source="feed")], at=later).reactivated == 1
    assert store.expire_aged(later + timedelta(days=days - 1), AGES) == 0


def test_hashes_do_not_age(store):
    apply(store, [sha("a"), Indicator.create("md5", "b" * 32, source="feed")])
    assert store.expire_aged(T0 + timedelta(days=3650), AGES) == 0
    assert len(store.active_objects()) == 2


# False positives ------------------------------------------------------------------------


def test_false_positive_revokes_and_moves_the_generation_on(store):
    apply(store, [sha("a")])
    snapshot(store, T0)
    result = apply(store, [sha("a", revoked=True)], at=T0 + timedelta(hours=1))
    assert result.revoked == 1
    revoked = only_pending(store)
    assert revoked["revoked"] is True
    assert revoked["id"] == indicator_id(IndicatorType.SHA256, "a" * 64)
    assert store.generation(f"sha256:{'a' * 64}") == 1
    assert active_values(store) == []


def test_value_seen_again_after_a_false_positive_gets_a_new_id(store):
    apply(store, [sha("a")])
    apply(store, [sha("a", revoked=True)], at=T0 + timedelta(hours=1))
    snapshot(store, T0 + timedelta(hours=1))
    result = apply(store, [sha("a")], at=T0 + timedelta(hours=2))
    assert result.added == 1
    reissued = only_pending(store)
    assert reissued["id"] == indicator_id(IndicatorType.SHA256, "a" * 64, generation=1)
    assert reissued["id"] != indicator_id(IndicatorType.SHA256, "a" * 64)
    assert "revoked" not in reissued
    assert active_values(store) == ["a" * 64]
    # A second false positive moves it on again.
    apply(store, [sha("a", revoked=True)], at=T0 + timedelta(hours=3))
    assert store.generation(f"sha256:{'a' * 64}") == 2


def test_repeated_false_positive_flags_change_nothing(store):
    apply(store, [sha("a")])
    apply(store, [sha("a", revoked=True)], at=T0 + timedelta(hours=1))
    snapshot(store, T0 + timedelta(hours=1))
    for hour in range(2, 5):
        assert apply(store, [sha("a", revoked=True)], at=T0 + timedelta(hours=hour)).revoked == 0
    assert store.pending_objects() == []


def test_body_follows_the_first_source_while_it_still_reports(store):
    apply(store, [Indicator.create("sha256", "a" * 64, source="one", confidence=90)], source="one")
    other = Indicator.create("sha256", "a" * 64, source="two", confidence=10)
    for hour in range(1, 4):
        assert apply(store, [other], source="two", at=T0 + timedelta(hours=hour)).updated == 0
    [obj] = store.active_objects()
    assert obj["confidence"] == 90


# Pruning --------------------------------------------------------------------------------

PRUNE_DAYS = 7


def expire_a(store):
    apply(store, [sha("a"), sha("b")], Mode.FULL)
    for day in range(1, K + 1):
        apply(store, [sha("b")], Mode.FULL, at=T0 + timedelta(days=day))
    return T0 + timedelta(days=K)


def test_inactive_objects_are_pruned_n_days_after_the_first_snapshot_without_them(store):
    expired_at = expire_a(store)
    # Not before a snapshot has left it out.
    assert store.prune(expired_at + timedelta(days=30), PRUNE_DAYS) == 0
    first = expired_at + timedelta(hours=6)
    snapshot(store, first)
    assert store.prune(first + timedelta(days=PRUNE_DAYS) - timedelta(seconds=1), PRUNE_DAYS) == 0
    assert store.prune(first + timedelta(days=PRUNE_DAYS), PRUNE_DAYS) == 1
    assert store.counts() == {"active": 1, "expired": 0, "revoked": 0, "pending": 0}


def test_snapshots_before_the_expiry_do_not_count(store):
    snapshot(store, T0 + timedelta(hours=1))
    expired_at = expire_a(store)
    store.mark_sent("ti", 1, 99, "delta", "2026-12-20T00:00:00Z", [])
    assert store.prune(expired_at + timedelta(days=60), PRUNE_DAYS) == 0


def test_unsent_inactive_versions_are_kept(store):
    expired_at = expire_a(store)
    snapshot(store, expired_at + timedelta(hours=6))
    # A new expiry after that snapshot is still pending and must reach the receiver first.
    apply(store, [], Mode.FULL, at=expired_at + timedelta(days=1))
    apply(store, [], Mode.FULL, at=expired_at + timedelta(days=2))
    apply(store, [], Mode.FULL, at=expired_at + timedelta(days=3))
    assert store.prune(expired_at + timedelta(days=60), PRUNE_DAYS) == 1
    assert store.counts()["expired"] == 1


def test_pruned_revocation_keeps_the_generation(store):
    apply(store, [sha("a")])
    apply(store, [sha("a", revoked=True)], at=T0 + timedelta(hours=1))
    snapshot(store, T0 + timedelta(hours=2))
    assert store.prune(T0 + timedelta(days=PRUNE_DAYS, hours=2), PRUNE_DAYS) == 1
    apply(store, [sha("a")], at=T0 + timedelta(days=20))
    [obj] = store.active_objects()
    assert obj["id"] == indicator_id(IndicatorType.SHA256, "a" * 64, generation=1)


def test_pruned_expiry_starts_over_cleanly(store):
    expired_at = expire_a(store)
    first = expired_at + timedelta(hours=6)
    snapshot(store, first)
    store.prune(first + timedelta(days=PRUNE_DAYS), PRUNE_DAYS)
    result = apply(store, [sha("a")], Mode.FULL, at=first + timedelta(days=PRUNE_DAYS + 1))
    assert result.added == 1
    assert active_values(store) == ["a" * 64, "b" * 64]


# Limits and durability ------------------------------------------------------------------


def test_object_limit_refuses_new_objects(tmp_path):
    with Store(tmp_path / "small.sqlite3", max_objects=2) as small:
        result = small.apply(
            "feed", Mode.RECENT, [sha("a"), sha("b"), sha("c")], T0, "test-producer", K
        )
        assert (result.added, result.refused) == (2, 1)
        assert small.counts()["active"] == 2
        # Existing objects still update at the limit.
        changed = sha("a", labels=["x"])
        assert small.apply("feed", Mode.RECENT, [changed], T0, "test-producer", K).updated == 1


def test_delta_clears_only_what_it_carried(store):
    apply(store, [sha("a"), sha("b")])
    first = store.pending_objects()[0]["id"]
    store.mark_sent("ti", 1, 1, "delta", "2026-12-12T09:00:00Z", [first])
    assert len(store.pending_objects()) == 1
    assert store.pending_objects()[0]["id"] != first


def test_failed_apply_rolls_back(store):
    def broken():
        yield sha("a")
        raise RuntimeError("feed parser crashed")

    with pytest.raises(RuntimeError):
        apply(store, broken())
    assert store.counts() == {"active": 0, "expired": 0, "revoked": 0, "pending": 0}
    assert store.last_run("feed", Mode.RECENT) is None


def test_full_read_attempts_are_kept_for_two_days(store):
    for hour in range(0, 72, 6):
        store.record_attempt("feed", Mode.FULL, T0 + timedelta(hours=hour))
    now = T0 + timedelta(hours=66)
    assert len(store.attempts("feed", Mode.FULL, T0)) == 9
    assert store.attempts("feed", Mode.FULL, now)[0] == now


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


def test_store_from_another_schema_is_refused(tmp_path):
    path = tmp_path / "old.sqlite3"
    with sqlite3.connect(path) as old:
        old.execute("CREATE TABLE objects (id TEXT)")
    with pytest.raises(StoreError, match="schema"):
        Store(path, max_objects=10)
