"""Behaviour shared by all abuse.ch sources, run against each of them."""

import json
from pathlib import Path

import pytest

from crossfeed.cli import main
from crossfeed.errors import FetchError, SourceError
from crossfeed.low.config import load_config
from crossfeed.low.sources import (
    REMOTE_SOURCES,
    JsonlSource,
    MalwareBazaarSource,
    ThreatFoxSource,
    UrlhausSource,
    build_source,
)
from crossfeed.low.sources.abusech import AUTH_KEY_ENV, auth_key_from_env
from crossfeed.low.sources.http import FetchPolicy

FIXTURES = Path(__file__).parent / "fixtures"
SOURCES = [
    (ThreatFoxSource, "data", FIXTURES / "threatfox" / "get_iocs.json"),
    (UrlhausSource, "urls", FIXTURES / "urlhaus" / "urls_recent.json"),
    (MalwareBazaarSource, "data", FIXTURES / "malwarebazaar" / "get_recent.json"),
]
IDS = [source.name for source, _, _ in SOURCES]


@pytest.fixture(params=SOURCES, ids=IDS)
def source_case(request):
    return request.param


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"<html>maintenance</html>",
        b"\xff\xfe",
        b"[]",
        b'"ok"',
        b'{"query_status": "illegal_search_term"}',
        b'{"query_status": null}',
        b"[" * 100_000 + b"]" * 100_000,
    ],
)
def test_malformed_documents_raise(source_case, raw):
    source_class, _, _ = source_case
    with pytest.raises(SourceError):
        list(source_class(auth_key="unused").parse(raw))


def test_missing_row_list_raises(source_case):
    source_class, list_key, _ = source_case
    raw = json.dumps({"query_status": "ok", list_key: {"not": "a list"}}).encode()
    with pytest.raises(SourceError, match=list_key):
        list(source_class(auth_key="unused").parse(raw))


def test_no_results_is_an_empty_feed(source_case):
    source_class, _, _ = source_case
    assert list(source_class(auth_key="unused").parse(b'{"query_status": "no_results"}')) == []


def test_oversized_response_is_refused(source_case, fake_https):
    source_class, _, fixture = source_case
    raw = fixture.read_bytes()
    policy = FetchPolicy(allowed_hosts=frozenset({source_class.host}), max_bytes=len(raw) - 1)
    _, opener = fake_https(raw)
    with pytest.raises(FetchError, match="larger than"):
        source_class(auth_key="k", policy=policy, opener=opener).fetch()


def test_redirect_is_refused(source_case, fake_https):
    source_class, _, _ = source_case
    handler, opener = fake_https(status=302, headers={"Location": "https://elsewhere.test/"})
    with pytest.raises(FetchError, match="HTTP 302"):
        source_class(auth_key="k", opener=opener).fetch()
    assert len(handler.requests) == 1


def test_default_policy_allows_only_the_source_host(source_case):
    source_class, _, _ = source_case
    assert source_class().policy.allowed_hosts == {source_class.host}


def test_repr_does_not_show_the_key(source_case):
    source_class, _, _ = source_case
    assert "secret-key" not in repr(source_class(auth_key="secret-key"))


@pytest.mark.parametrize("confidence", [-1, 101])
def test_default_confidence_is_validated(source_case, confidence):
    source_class, _, _ = source_case
    with pytest.raises(SourceError):
        source_class(default_confidence=confidence)


@pytest.mark.parametrize("value", ["", "   ", "two words", "line\nbreak", "kéy"])
def test_unusable_keys_are_refused(value):
    with pytest.raises(SourceError, match=AUTH_KEY_ENV):
        auth_key_from_env({AUTH_KEY_ENV: value})


def test_collect_writes_jsonl_that_pack_accepts(tmp_path, monkeypatch, capsys):
    raw = (FIXTURES / "threatfox" / "get_iocs.json").read_bytes()
    monkeypatch.setattr(ThreatFoxSource, "fetch_recent", lambda self: raw)
    out = tmp_path / "collected" / "threatfox.jsonl"

    assert main(["collect", "--source", "threatfox", "--out", str(out)]) == 0
    assert "threatfox: 25 indicators, 0 rows skipped" in capsys.readouterr().out

    reread = JsonlSource(out)
    config = load_config()
    expected = list(build_source(config.sources["threatfox"], config, auth_key="unused").parse(raw))
    assert list(reread.parse(reread.fetch())) == expected
    assert reread.skipped == 0

    keys = tmp_path / "keys"
    assert main(["keygen", "--out", str(keys), "--name", "low"]) == 0
    pack = ["pack", "--input", str(out), "--key", str(keys / "low.key")]
    pack += ["--state", str(tmp_path / "state.json"), "--out", str(tmp_path / "outbox")]
    assert main(pack) == 0
    # The response reports one address twice: one object for it, 24 in all, plus the
    # source's identity.
    assert "25 objects" in capsys.readouterr().out


def test_collect_without_key_fails_cleanly(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv(AUTH_KEY_ENV, raising=False)
    out = tmp_path / "x.jsonl"
    assert main(["collect", "--source", "urlhaus", "--out", str(out)]) == 1
    assert AUTH_KEY_ENV in capsys.readouterr().err
    assert not out.exists()


def test_every_remote_source_is_registered():
    assert sorted(REMOTE_SOURCES) == sorted(IDS)
