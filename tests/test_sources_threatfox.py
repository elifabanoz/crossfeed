import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from crossfeed.errors import FetchError, SourceError
from crossfeed.low.sources import ThreatFoxSource
from crossfeed.low.sources.abusech import AUTH_KEY_ENV
from crossfeed.stix import IndicatorType

FIXTURE = Path(__file__).parent / "fixtures" / "threatfox" / "get_iocs.json"
ROWS = json.loads(FIXTURE.read_bytes())["data"]


def parse(rows):
    source = ThreatFoxSource(auth_key="unused")
    indicators = list(source.parse(json.dumps({"query_status": "ok", "data": rows}).encode()))
    return source, indicators


def first(predicate):
    return next(row for row in ROWS if predicate(row))


def test_recorded_response_parses_completely():
    source = ThreatFoxSource(auth_key="unused")
    indicators = list(source.parse(FIXTURE.read_bytes()))
    assert source.skipped == 0
    assert len(indicators) == len(ROWS)
    assert {i.type for i in indicators} == {
        IndicatorType.IPV4,
        IndicatorType.DOMAIN,
        IndicatorType.URL,
        IndicatorType.SHA256,
    }
    assert all(i.source == "threatfox" for i in indicators)


def test_ip_port_keeps_only_the_address():
    row = first(lambda r: r["ioc_type"] == "ip:port")
    _, [indicator] = parse([row])
    assert indicator.type is IndicatorType.IPV4
    assert indicator.value == row["ioc"].rpartition(":")[0]


def test_row_fields_are_mapped():
    row = first(lambda r: not r["malware"].startswith("unknown") and r["tags"])
    _, [indicator] = parse([row])
    assert indicator.malware_family == row["malware_printable"]
    assert indicator.confidence == row["confidence_level"]
    assert row["threat_type"] in indicator.labels
    assert set(row["tags"]) <= set(indicator.labels)
    assert indicator.first_seen == datetime.strptime(
        row["first_seen"], "%Y-%m-%d %H:%M:%S UTC"
    ).replace(tzinfo=UTC)


def test_placeholder_malware_names_are_dropped():
    row = first(lambda r: r["malware"] == "unknown")
    _, [indicator] = parse([row])
    assert indicator.malware_family is None


def test_compromised_hosts_are_labelled():
    row = first(lambda r: r["is_compromised"])
    _, [indicator] = parse([row])
    assert "compromised" in indicator.labels


def test_null_tags_are_accepted():
    row = first(lambda r: r["tags"] is None)
    _, [indicator] = parse([row])
    assert indicator.labels == (row["threat_type"],)


def test_missing_confidence_uses_the_source_default():
    row = dict(ROWS[0], confidence_level=None)
    _, [indicator] = parse([row])
    assert indicator.confidence == ThreatFoxSource.default_confidence
    source = ThreatFoxSource(auth_key="unused", default_confidence=30)
    [indicator] = source.parse(json.dumps({"query_status": "ok", "data": [row]}).encode())
    assert indicator.confidence == 30


def test_odd_tags_cost_the_tag_not_the_row():
    row = dict(ROWS[0], tags=["ok", "x" * 65, 7, None, "", *[f"t{n}" for n in range(40)]])
    source, [indicator] = parse([row])
    assert source.skipped == 0
    assert "ok" in indicator.labels
    assert all(isinstance(label, str) and 0 < len(label) <= 64 for label in indicator.labels)
    assert len(indicator.labels) == 32


@pytest.mark.parametrize(
    "change",
    [
        {"ioc": None},
        {"ioc": 12345},
        {"ioc_type": "ja3_fingerprint"},
        {"ioc_type": ["ip:port"]},
        {"ioc_type": "ip:port", "ioc": "192.0.2.1"},
        {"ioc_type": "ip:port", "ioc": "192.0.2.1:http"},
        {"ioc_type": "ip:port", "ioc": "[2001:db8::1]:443"},
        {"ioc_type": "sha256_hash", "ioc": "not-a-hash"},
        {"ioc_type": "domain", "ioc": "-bad-.example.test"},
        {"confidence_level": 150},
        {"confidence_level": "high"},
        {"first_seen": "yesterday"},
    ],
)
def test_invalid_rows_are_skipped_and_counted(change):
    good = ROWS[0]
    source, indicators = parse([dict(good, **change), good])
    assert source.skipped == 1
    assert len(indicators) == 1


def test_rows_without_required_keys_or_not_objects_are_skipped():
    source, indicators = parse([{"ioc_type": "domain"}, "row", 7, None, ROWS[0]])
    assert source.skipped == 4
    assert len(indicators) == 1


def test_fetch_posts_the_query_with_the_key_in_a_header(fake_https):
    handler, opener = fake_https(FIXTURE.read_bytes())
    source = ThreatFoxSource(auth_key="test-key", days=2, opener=opener)
    assert source.fetch() == FIXTURE.read_bytes()
    [request] = handler.requests
    assert request.full_url == "https://threatfox-api.abuse.ch/api/v1/"
    assert request.get_method() == "POST"
    assert json.loads(request.data) == {"query": "get_iocs", "days": 2}
    assert request.get_header("Auth-key") == "test-key"
    assert request.get_header("Content-type") == "application/json"
    assert "test-key" not in request.full_url


def test_fetch_reads_the_key_from_the_environment(fake_https, monkeypatch):
    monkeypatch.setenv(AUTH_KEY_ENV, " env-key ")
    handler, opener = fake_https(b"{}")
    ThreatFoxSource(opener=opener).fetch()
    assert handler.requests[0].get_header("Auth-key") == "env-key"


def test_fetch_without_key_fails_before_any_request(fake_https, monkeypatch):
    monkeypatch.delenv(AUTH_KEY_ENV, raising=False)
    handler, opener = fake_https(b"{}")
    with pytest.raises(SourceError, match=AUTH_KEY_ENV):
        ThreatFoxSource(opener=opener).fetch()
    assert handler.requests == []


def test_rejected_key_is_reported_without_the_key(fake_https):
    _, opener = fake_https(b'{"error": "Unauthorized"}', status=401)
    with pytest.raises(FetchError, match="rejected the Auth-Key") as caught:
        ThreatFoxSource(auth_key="wrong-key", opener=opener).fetch()
    assert "wrong-key" not in str(caught.value)


@pytest.mark.parametrize("days", [0, 8])
def test_days_must_be_in_range(days):
    with pytest.raises(SourceError):
        ThreatFoxSource(days=days)
