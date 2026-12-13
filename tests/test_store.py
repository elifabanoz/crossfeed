import hashlib
import itertools
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from crossfeed.low.sources.base import Mode
from crossfeed.low.store import Store, StoreError
from crossfeed.low.streams import Stream, shard_of
from crossfeed.stix import Indicator, IndicatorType, is_passive
from crossfeed.stix.normalize import indicator_id, parse_stix_time

T0 = datetime(2026, 12, 12, 9, 0, 0, tzinfo=UTC)
K = 3
SEQUENCE = itertools.count(1)
AGES = {"ipv4": 30, "url": 90, "domain": 180, "md5": 0, "sha1": 0, "sha256": 0}
FEED = Stream("feed", 0, 1)


def sha_id(c, source="feed", generation=0):
    return indicator_id(source, IndicatorType.SHA256, c * 64, generation)


def sha(c, **extra):
    return Indicator.create("sha256", c * 64, source="feed", **extra)


@pytest.fixture
def store(tmp_path):
    with Store(tmp_path / "store.sqlite3", max_objects=100, durable=False) as opened:
        yield opened


def apply(store, indicators, mode=Mode.RECENT, source="feed", at=T0):
    return store.apply(source, mode, indicators, at, K)


def active(store, stream=FEED):
    """What a snapshot of the stream would assert; it also carries endings not sent yet."""
    return [obj for obj in store.snapshot_objects(stream) if not is_passive(obj)]


def active_values(store, source="feed"):
    return sorted(obj["pattern"][-66:-2] for obj in active(store, Stream(source, 0, 1)))


def snapshot(store, at, stream=FEED):
    created = at.strftime("%Y-%m-%dT%H:%M:%SZ")
    store.mark_sent(stream, 1, next(SEQUENCE), "snapshot", created, [])


def only_pending(store, stream=FEED):
    [obj] = store.pending_objects(stream)
    return obj


def test_new_indicators_are_added_and_pending(store):
    result = apply(store, [sha("a"), sha("b")])
    assert (result.added, result.updated, result.unchanged) == (2, 0, 0)
    assert len(store.pending_objects(FEED)) == 2


def test_same_read_twice_changes_nothing(store):
    apply(store, [sha("a")])
    snapshot(store, T0)
    result = apply(store, [sha("a")], at=T0 + timedelta(hours=1))
    assert (result.added, result.updated, result.unchanged) == (0, 0, 1)
    assert store.pending_objects(FEED) == []


def test_changed_content_creates_a_later_version(store):
    apply(store, [sha("a")])
    [before] = store.snapshot_objects(FEED)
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
    [obj] = store.snapshot_objects(FEED)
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
    assert back["id"] == sha_id("a")
    assert "valid_until" not in back
    assert not is_passive(back)


def test_a_reappearance_resets_the_miss_count(store):
    apply(store, [sha("a")], Mode.FULL)
    for day in range(1, 10):
        present = [sha("a")] if day % K == 0 else []
        assert apply(store, present, Mode.FULL, at=T0 + timedelta(days=day)).expired == 0
    assert active_values(store) == ["a" * 64]


def test_expiry_is_per_source(store):
    apply(store, [sha("a")], Mode.FULL, source="full-feed")
    apply(store, [sha("a")], Mode.RECENT, source="recent-feed")
    for day in range(1, K + 1):
        apply(store, [], Mode.FULL, "full-feed", T0 + timedelta(days=day))
    # The full-mode source ended its own indicator; the other source's one is untouched,
    # and the receiver still lists the value through it.
    assert active_values(store, "full-feed") == []
    assert active_values(store, "recent-feed") == ["a" * 64]
    [expired] = store.pending_objects(Stream("full-feed", 0, 1))
    assert expired["id"] == sha_id("a", "full-feed") != sha_id("a", "recent-feed")
    assert is_passive(expired)


def test_full_reads_of_one_source_do_not_touch_another(store):
    apply(store, [sha("a")], Mode.FULL, source="one")
    apply(store, [sha("b")], Mode.FULL, source="two")
    for day in range(1, K + 1):
        apply(store, [sha("a")], Mode.FULL, "one", T0 + timedelta(days=day))
    assert active_values(store, "one") == ["a" * 64]
    assert active_values(store, "two") == ["b" * 64]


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
    assert active(store) == []
    # Seen again: active again, and the age counts from the new sighting.
    later = T0 + timedelta(days=days + 5)
    assert apply(store, [Indicator.create(kind, value, source="feed")], at=later).reactivated == 1
    assert store.expire_aged(later + timedelta(days=days - 1), AGES) == 0


def test_hashes_do_not_age(store):
    apply(store, [sha("a"), Indicator.create("md5", "b" * 32, source="feed")])
    assert store.expire_aged(T0 + timedelta(days=3650), AGES) == 0
    assert len(store.snapshot_objects(FEED)) == 2


# False positives ------------------------------------------------------------------------


def test_false_positive_revokes_and_moves_the_generation_on(store):
    apply(store, [sha("a")])
    snapshot(store, T0)
    result = apply(store, [sha("a", revoked=True)], at=T0 + timedelta(hours=1))
    assert result.revoked == 1
    revoked = only_pending(store)
    assert revoked["revoked"] is True
    assert revoked["id"] == sha_id("a")
    assert store.generation("feed", f"sha256:{'a' * 64}") == 1
    assert active_values(store) == []


def test_value_seen_again_after_a_false_positive_gets_a_new_id(store):
    apply(store, [sha("a")])
    apply(store, [sha("a", revoked=True)], at=T0 + timedelta(hours=1))
    snapshot(store, T0 + timedelta(hours=1))
    result = apply(store, [sha("a")], at=T0 + timedelta(hours=2))
    assert result.added == 1
    reissued = only_pending(store)
    assert reissued["id"] == sha_id("a", generation=1)
    assert reissued["id"] != sha_id("a")
    assert "revoked" not in reissued
    assert active_values(store) == ["a" * 64]
    # A second false positive moves it on again.
    apply(store, [sha("a", revoked=True)], at=T0 + timedelta(hours=3))
    assert store.generation("feed", f"sha256:{'a' * 64}") == 2


def test_repeated_false_positive_flags_change_nothing(store):
    apply(store, [sha("a")])
    apply(store, [sha("a", revoked=True)], at=T0 + timedelta(hours=1))
    snapshot(store, T0 + timedelta(hours=1))
    for hour in range(2, 5):
        assert apply(store, [sha("a", revoked=True)], at=T0 + timedelta(hours=hour)).revoked == 0
    assert store.pending_objects(FEED) == []


def test_a_false_positive_ends_only_the_reporting_source(store):
    apply(store, [sha("a")], source="one")
    apply(store, [sha("a")], source="two")
    assert apply(store, [sha("a", revoked=True)], source="one").revoked == 1
    assert active_values(store, "one") == []
    assert active_values(store, "two") == ["a" * 64]
    assert store.generation("two", f"sha256:{'a' * 64}") == 0


def test_each_source_keeps_its_own_body(store):
    apply(store, [Indicator.create("sha256", "a" * 64, source="one", confidence=90)], source="one")
    other = Indicator.create("sha256", "a" * 64, source="two", confidence=10)
    for hour in range(1, 4):
        result = apply(store, [other], source="two", at=T0 + timedelta(hours=hour))
        assert (result.added, result.updated) == (int(hour == 1), 0)
    [one] = store.snapshot_objects(Stream("one", 0, 1))
    [two] = store.snapshot_objects(Stream("two", 0, 1))
    assert (one["confidence"], two["confidence"]) == (90, 10)
    assert one["id"] != two["id"]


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
    assert store.prune(expired_at + timedelta(days=30), PRUNE_DAYS, [FEED]) == 0
    first = expired_at + timedelta(hours=6)
    snapshot(store, first)
    almost = first + timedelta(days=PRUNE_DAYS) - timedelta(seconds=1)
    assert store.prune(almost, PRUNE_DAYS, [FEED]) == 0
    assert store.prune(first + timedelta(days=PRUNE_DAYS), PRUNE_DAYS, [FEED]) == 1
    assert store.counts() == {"active": 1, "expired": 0, "revoked": 0, "pending": 0}


def test_snapshots_before_the_expiry_do_not_count(store):
    snapshot(store, T0 + timedelta(hours=1))
    expired_at = expire_a(store)
    store.mark_sent(FEED, 1, 99, "delta", "2026-12-20T00:00:00Z", [])
    assert store.prune(expired_at + timedelta(days=60), PRUNE_DAYS, [FEED]) == 0


def test_unsent_inactive_versions_are_kept(store):
    expired_at = expire_a(store)
    snapshot(store, expired_at + timedelta(hours=6))
    # A new expiry after that snapshot is still pending and must reach the receiver first.
    apply(store, [], Mode.FULL, at=expired_at + timedelta(days=1))
    apply(store, [], Mode.FULL, at=expired_at + timedelta(days=2))
    apply(store, [], Mode.FULL, at=expired_at + timedelta(days=3))
    assert store.prune(expired_at + timedelta(days=60), PRUNE_DAYS, [FEED]) == 1
    assert store.counts()["expired"] == 1


def test_pruned_revocation_keeps_the_generation(store):
    apply(store, [sha("a")])
    apply(store, [sha("a", revoked=True)], at=T0 + timedelta(hours=1))
    snapshot(store, T0 + timedelta(hours=2))
    assert store.prune(T0 + timedelta(days=PRUNE_DAYS, hours=2), PRUNE_DAYS, [FEED]) == 1
    apply(store, [sha("a")], at=T0 + timedelta(days=20))
    [obj] = store.snapshot_objects(FEED)
    assert obj["id"] == sha_id("a", generation=1)


def test_pruned_expiry_starts_over_cleanly(store):
    expired_at = expire_a(store)
    first = expired_at + timedelta(hours=6)
    snapshot(store, first)
    store.prune(first + timedelta(days=PRUNE_DAYS), PRUNE_DAYS, [FEED])
    result = apply(store, [sha("a")], Mode.FULL, at=first + timedelta(days=PRUNE_DAYS + 1))
    assert result.added == 1
    assert active_values(store) == ["a" * 64, "b" * 64]


# Limits and durability ------------------------------------------------------------------


def test_object_limit_refuses_new_objects(tmp_path):
    with Store(tmp_path / "small.sqlite3", max_objects=2) as small:
        result = small.apply("feed", Mode.RECENT, [sha("a"), sha("b"), sha("c")], T0, K)
        assert (result.added, result.refused) == (2, 1)
        assert small.counts()["active"] == 2
        # Existing objects still update at the limit.
        changed = sha("a", labels=["x"])
        assert small.apply("feed", Mode.RECENT, [changed], T0, K).updated == 1


def test_delta_clears_only_what_it_carried(store):
    apply(store, [sha("a"), sha("b")])
    first = store.pending_objects(FEED)[0]["id"]
    store.mark_sent(FEED, 1, 1, "delta", "2026-12-12T09:00:00Z", [first])
    assert len(store.pending_objects(FEED)) == 1
    assert store.pending_objects(FEED)[0]["id"] != first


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
        first.apply("feed", Mode.FULL, [sha("a")], T0, K)
        first.mark_sent(FEED, 1, 1, "snapshot", "2026-12-12T09:00:00Z", [], decoded_bytes=9)
    with Store(path, max_objects=10) as second:
        assert second.last_run("feed", Mode.FULL) == T0
        assert second.last_snapshot("feed.00", 1) == T0
        assert second.latest_sent("feed.00") == (1, 1)
        assert len(second.snapshot_objects(FEED)) == 1
        [record] = second.streams()
        assert (record.stream, record.open, record.snapshot_bytes) == (FEED, True, 9)


def test_store_from_another_schema_is_refused(tmp_path):
    path = tmp_path / "old.sqlite3"
    with sqlite3.connect(path) as old:
        old.execute("CREATE TABLE objects (id TEXT)")
    with pytest.raises(StoreError, match="schema"):
        Store(path, max_objects=10)


# Shards ---------------------------------------------------------------------------------


def test_shard_is_the_first_eight_bytes_of_the_id_digest():
    object_id = sha_id("a")
    digest = hashlib.sha256(object_id.encode()).digest()
    assert shard_of(object_id, 7) == int.from_bytes(digest[:8], "big") % 7
    assert shard_of(object_id, 1) == 0


def test_shards_split_a_source_without_overlap(store):
    values = [f"{n:02x}" * 32 for n in range(40)]
    apply(store, [Indicator.create("sha256", v, source="feed") for v in values])
    apply(store, [sha("f")], source="other")
    shards = [store.snapshot_objects(Stream("feed", n, 4)) for n in range(4)]
    ids = [obj["id"] for shard in shards for obj in shard]
    assert len(ids) == len(set(ids)) == 40
    assert all(shard for shard in shards)
    for n, shard in enumerate(shards):
        assert all(shard_of(obj["id"], 4) == n for obj in shard)
        assert store.pending_objects(Stream("feed", n, 4)) == shard


def test_snapshot_clears_only_its_own_stream(store):
    values = [f"{n:02x}" * 32 for n in range(20)]
    apply(store, [Indicator.create("sha256", v, source="feed") for v in values])
    apply(store, [sha("f")], source="other")
    first, second = Stream("feed", 0, 2), Stream("feed", 1, 2)
    remaining = len(store.pending_objects(second))
    store.mark_sent(first, 1, 1, "snapshot", "2026-12-12T09:00:00Z", [])
    assert store.pending_objects(first) == []
    assert len(store.pending_objects(second)) == remaining > 0
    assert len(store.pending_objects(Stream("other", 0, 1))) == 1


def test_closing_snapshot_clears_nothing_and_closes_the_stream(store):
    apply(store, [sha("a")])
    store.mark_sent(Stream("feed", 3, 4), 1, 1, "snapshot", "2026-12-12T09:00:00Z", [])
    store.mark_sent(
        Stream("feed", 3, 4), 1, 2, "snapshot", "2026-12-12T09:15:00Z", [], closing=True
    )
    assert len(store.pending_objects(FEED)) == 1
    [record] = store.streams()
    assert (record.stream.name, record.open) == ("feed.03", False)


def test_sent_history_is_trimmed_per_stream(store, monkeypatch):
    monkeypatch.setattr("crossfeed.low.store.KEEP_SENT_ROWS", 3)
    quiet = Stream("quiet", 0, 1)
    store.mark_sent(quiet, 1, 1, "snapshot", "2026-12-12T09:00:00Z", [])
    for sequence in range(1, 10):
        store.mark_sent(FEED, 1, sequence, "delta", "2026-12-12T09:00:00Z", [])
    assert store.latest_sent("quiet.00") == (1, 1)
    count = store.db.execute("SELECT count(*) FROM sent WHERE stream = 'feed.00'").fetchone()
    assert count[0] == 3


def test_a_snapshot_carries_an_ending_once(store):
    apply(store, [sha("a"), sha("b")])
    snapshot(store, T0)
    for hour in range(1, K + 1):
        apply(store, [sha("b")], mode=Mode.FULL, at=T0 + timedelta(hours=hour))
    # "a" expired and no delta went out since: the next snapshot carries its last version.
    carried = {obj["pattern"][-66:-2]: obj for obj in store.snapshot_objects(FEED)}
    assert set(carried) == {"a" * 64, "b" * 64}
    assert is_passive(carried["a" * 64]) and not is_passive(carried["b" * 64])
    snapshot(store, T0 + timedelta(hours=K + 1))
    assert [obj["pattern"][-66:-2] for obj in store.snapshot_objects(FEED)] == ["b" * 64]


def test_changes_since_counts_every_kind_of_read(store):
    apply(store, [sha("a"), sha("b"), sha("c"), sha("d")], Mode.FULL)
    t1, t2 = T0 + timedelta(hours=1), T0 + timedelta(hours=2)
    apply(store, [sha("e"), sha("b", labels=["new"]), sha("9")], at=t1)
    full = [sha("a"), sha("b", labels=["new"]), sha("e"), sha("f")]
    apply(store, [*full, sha("c", revoked=True), sha("9", revoked=True)], Mode.FULL, at=t2)

    changes = store.changes_since(FEED, T0)
    # e and f are new, b changed, c ended; 9 came and went, and d is only missing so far.
    assert (changes.added, changes.changed, changes.ended) == (2, 1, 1)
    assert sorted(obj["id"] for obj in changes.objects) == sorted(
        [sha_id("b"), sha_id("c"), sha_id("e"), sha_id("f"), sha_id("9")]
    )
    assert store.missing("feed") == 1
    assert store.changes_since(FEED, t2).objects == []
    assert store.changes_since(Stream("other", 0, 1), T0).objects == []

    everything = store.changes_since(FEED, None)
    assert everything.added == store.active_count("feed") == 5
    assert everything.ended == 0


def test_changes_since_reads_one_shard_at_a_time(store):
    apply(store, [sha(c) for c in "0123456789abcdef"], Mode.FULL)
    shards = [store.changes_since(Stream("feed", s, 4), None) for s in range(4)]
    ids = [obj["id"] for changes in shards for obj in changes.objects]
    assert sorted(ids) == sorted(sha_id(c) for c in "0123456789abcdef")
    for shard, changes in enumerate(shards):
        assert {shard_of(obj["id"], 4) for obj in changes.objects} <= {shard}
    assert sum(changes.added for changes in shards) == 16


def test_carousel_takes_the_last_deltas_after_the_latest_snapshot(store):
    def sent(epoch, sequence, kind):
        store.mark_sent(FEED, epoch, sequence, kind, "2026-12-12T09:00:00Z", [])

    assert store.deltas_since_snapshot(FEED.name, 3) == []
    sent(1, 1, "delta")  # no snapshot in the epoch yet: nothing a receiver could use
    assert store.deltas_since_snapshot(FEED.name, 3) == []
    sent(1, 2, "snapshot")
    for sequence in range(3, 8):
        sent(1, sequence, "delta")
    assert store.deltas_since_snapshot(FEED.name, 3) == [(1, 5), (1, 6), (1, 7)]
    assert store.deltas_since_snapshot(FEED.name, 0) == []
    sent(1, 8, "snapshot")
    assert store.deltas_since_snapshot(FEED.name, 3) == []
    sent(2, 1, "snapshot")
    sent(2, 2, "delta")
    assert store.deltas_since_snapshot(FEED.name, 3) == [(2, 2)]
