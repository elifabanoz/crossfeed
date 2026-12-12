import json
from datetime import timedelta
from pathlib import Path

import pytest

from crossfeed.errors import SourceError
from crossfeed.low.config import load_config
from crossfeed.low.sources import UrlhausSource
from crossfeed.stix import IndicatorType

FIXTURE = Path(__file__).parent / "fixtures" / "urlhaus" / "urls_recent.json"
ROWS = json.loads(FIXTURE.read_bytes())["urls"]


DEFAULT = load_config().sources["urlhaus"].default_confidence


def parse(rows):
    source = UrlhausSource(auth_key="unused", default_confidence=DEFAULT)
    indicators = list(source.parse(json.dumps({"query_status": "ok", "urls": rows}).encode()))
    return source, indicators


def test_recorded_response_parses_completely():
    source = UrlhausSource(auth_key="unused", default_confidence=DEFAULT)
    indicators = list(source.parse(FIXTURE.read_bytes()))
    assert source.skipped == 0
    assert len(indicators) == len(ROWS)
    assert all(i.type is IndicatorType.URL and i.source == "urlhaus" for i in indicators)
    assert all(i.confidence == DEFAULT for i in indicators)


def test_threat_and_tags_become_labels():
    row = next(r for r in ROWS if r["tags"])
    _, [indicator] = parse([row])
    assert indicator.labels == tuple(sorted({row["threat"], *row["tags"]}))
    assert indicator.first_seen.utcoffset() == timedelta(0)


def test_null_tags_are_accepted():
    row = next(r for r in ROWS if r["tags"] is None)
    _, [indicator] = parse([row])
    assert indicator.labels == (row["threat"],)


@pytest.mark.parametrize(
    "change",
    [
        {"url": None},
        {"url": "ftp://files.example.test/payload"},
        {"url": "http://exa mple.test/"},
        {"url": "http://example.test/" + "a" * 2100},
        {"date_added": "2026-13-45 00:00:00 UTC"},
    ],
)
def test_invalid_rows_are_skipped_and_counted(change):
    source, indicators = parse([dict(ROWS[0], **change), ROWS[0]])
    assert source.skipped == 1
    assert len(indicators) == 1


def test_fetch_uses_get_with_the_key_in_a_header(fake_https):
    handler, opener = fake_https(FIXTURE.read_bytes())
    UrlhausSource(auth_key="test-key", opener=opener).fetch()
    UrlhausSource(auth_key="test-key", limit=50, opener=opener).fetch()
    first, second = handler.requests
    assert first.full_url == "https://urlhaus-api.abuse.ch/v1/urls/recent/"
    assert second.full_url == "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/50/"
    assert first.get_method() == "GET"
    assert first.get_header("Auth-key") == "test-key"


@pytest.mark.parametrize("limit", [0, 1001])
def test_limit_must_be_in_range(limit):
    with pytest.raises(SourceError):
        UrlhausSource(limit=limit)
