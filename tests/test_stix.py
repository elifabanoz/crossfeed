import uuid
from datetime import UTC, datetime

import pytest

from crossfeed.errors import IndicatorError
from crossfeed.stix import Indicator, IndicatorType, sha256_from_pattern, source_identity, to_stix
from crossfeed.stix.normalize import NAMESPACE, identity_id, indicator_id, pattern_for

OBSERVED = datetime(2026, 12, 12, 9, 0, 0, 123000, tzinfo=UTC)


@pytest.mark.parametrize(
    ("kind", "raw", "expected"),
    [
        ("sha256", " " + "AB" * 32 + " ", "ab" * 32),
        ("md5", "44D88612FEA8A8F36DE82E1278ABB02F", "44d88612fea8a8f36de82e1278abb02f"),
        ("domain", "Update-Check.Example.TEST.", "update-check.example.test"),
        ("domain", "bücher.example", "xn--bcher-kva.example"),
        ("ipv4", "192.0.2.15", "192.0.2.15"),
        ("url", "HTTP://User@Login.Example.test/A?b=C", "http://User@login.example.test/A?b=C"),
    ],
)
def test_values_are_normalized(kind, raw, expected):
    assert Indicator.create(kind, raw, source="t").value == expected


@pytest.mark.parametrize(
    ("kind", "raw"),
    [
        ("sha256", "abc"),
        ("sha1", "g" * 40),
        ("ipv4", "999.1.1.1"),
        ("domain", "localhost"),
        ("domain", "-bad.example"),
        ("url", "ftp://example.test/file"),
        ("url", "http://exa mple.test/"),
    ],
)
def test_invalid_values_are_rejected(kind, raw):
    with pytest.raises(IndicatorError):
        Indicator.create(kind, raw, source="t")


def test_ids_are_per_source_and_ignore_how_the_value_was_written():
    first = to_stix(Indicator.create("sha256", "AA" * 32, source="feed-a"), OBSERVED)
    again = to_stix(Indicator.create("sha256", "aa" * 32, source="feed-a"), OBSERVED)
    other = to_stix(Indicator.create("sha256", "aa" * 32, source="feed-b"), OBSERVED)
    assert first["id"] == again["id"] != other["id"]
    row = Indicator.create("sha256", "aa" * 32, source="row")
    named = to_stix(row, OBSERVED, source="feed-a")
    assert named["id"] == first["id"]
    assert named["external_references"] == [{"source_name": "row"}]


def test_generation_zero_has_no_suffix():
    value = "aa" * 32
    expected = uuid.uuid5(NAMESPACE, f"feed:sha256:{value}")
    assert indicator_id("feed", IndicatorType.SHA256, value) == f"indicator--{expected}"
    renewed = uuid.uuid5(NAMESPACE, f"feed:sha256:{value}:1")
    assert indicator_id("feed", IndicatorType.SHA256, value, 1) == f"indicator--{renewed}"


def test_pattern_quotes_are_escaped():
    indicator = Indicator.create("url", "http://example.test/a'b\\c", source="t")
    assert pattern_for(indicator) == "[url:value = 'http://example.test/a\\'b\\\\c']"


def test_stix_object_shape():
    indicator = Indicator.create(
        "sha256", "ab" * 32, source="feed", malware_family="Family", confidence=80, labels=["x"]
    )
    obj = to_stix(indicator, OBSERVED)
    assert obj["spec_version"] == "2.1"
    assert obj["modified"] == "2026-12-12T09:00:00.123Z"
    assert obj["pattern_type"] == "stix"
    assert obj["name"] == "Family"
    assert sha256_from_pattern(obj["pattern"]) == "ab" * 32


@pytest.mark.parametrize(
    "extra",
    [
        {"labels": [f"l{n}" for n in range(33)]},
        {"labels": ["x" * 65]},
        {"labels": [""]},
        {"labels": [7]},
        {"malware_family": "x" * 129},
        {"malware_family": ""},
        {"malware_family": 7},
    ],
)
def test_free_text_fields_are_bounded(extra):
    with pytest.raises(IndicatorError):
        Indicator.create("sha256", "a" * 64, source="test", **extra)


def test_free_text_fields_at_their_limits_are_accepted():
    indicator = Indicator.create(
        "sha256",
        "a" * 64,
        source="test",
        labels=[f"{n:02d}" + "x" * 62 for n in range(32)],
        malware_family="x" * 128,
    )
    assert len(indicator.labels) == 32


def test_indicators_are_created_by_their_source():
    row = Indicator.create("sha256", "aa" * 32, source="row")
    assert to_stix(row, OBSERVED)["created_by_ref"] == source_identity("row")["id"]
    assert to_stix(row, OBSERVED, source="feed-a")["created_by_ref"] == identity_id("feed-a")
    assert identity_id("feed-a") != identity_id("feed-b")
    # The same object in every transfer, so a receiver never sees a new version of it.
    assert source_identity("feed-a") == source_identity("feed-a")
    assert source_identity("feed-a")["name"] == "feed-a"
