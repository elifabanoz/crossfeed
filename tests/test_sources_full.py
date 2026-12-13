"""Full export reads: parsing recorded exports, and keeping the key out of every output."""

import dataclasses
import io
import json
import logging
import traceback
import zipfile
from pathlib import Path

import pytest
from test_scheduler import lab  # noqa: F401 - fixture

from crossfeed.errors import FetchError, SourceError
from crossfeed.low.config import load_config
from crossfeed.low.scheduler import LowRunner
from crossfeed.low.sources import Mode, ThreatFoxSource, UrlhausSource
from crossfeed.stix import IndicatorType

FIXTURES = Path(__file__).parent / "fixtures"
KEY = "Sup3rSecretAuthKey-0123456789abcdef"
EXPORT_URL = "https://threatfox-api.abuse.ch/v2/files/exports/{secret}/full.json.zip"


def export_zip(fixture, member):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(member, (FIXTURES / fixture).read_bytes())
    return buffer.getvalue()


TF_ZIP = export_zip("threatfox/full.json", "full.json")
UH_ZIP = export_zip("urlhaus/full.json", "urlhaus_full.json")
TF_ROWS = [rows[0] for rows in json.loads((FIXTURES / "threatfox/full.json").read_bytes()).values()]


def chain(error):
    """The error and everything chained to it, as text."""
    seen = []
    while error is not None and error not in seen:
        seen.append(error)
        error = error.__cause__ or error.__context__
    return "".join(repr(e) + str(e) + repr(e.args) for e in seen)


# Parsing --------------------------------------------------------------------------------


def test_threatfox_export_parses_every_valid_row():
    source = ThreatFoxSource(auth_key=KEY, default_confidence=50, compromised_cap=30)
    indicators = list(source.parse(TF_ZIP, Mode.FULL))
    # Two rows cannot become indicators, as in real exports: an IPv6 address and a domain
    # with an underscore. They are counted, and the rest of the export still loads.
    assert source.skipped == 2
    assert len(indicators) == len(TF_ROWS) - 2
    assert {i.type for i in indicators} == set(IndicatorType)


def test_threatfox_export_tags_are_split_and_compromised_hosts_capped():
    source = ThreatFoxSource(auth_key=KEY, default_confidence=50, compromised_cap=30)
    by_value = {i.value: i for i in source.parse(TF_ZIP, Mode.FULL)}
    multi = next(r for r in TF_ROWS if r["tags"] and "," in r["tags"])
    value = (
        multi["ioc_value"].rpartition(":")[0]
        if multi["ioc_type"] == "ip:port"
        else multi["ioc_value"]
    )
    assert set(multi["tags"].split(",")) <= set(by_value[value.lower()].labels)
    compromised = by_value["compromised-shop.example.test"]
    assert "compromised" in compromised.labels
    assert compromised.confidence <= 30
    assert by_value["192.0.2.80"].confidence <= 30


def test_urlhaus_export_parses_every_valid_row():
    source = UrlhausSource(auth_key=KEY, default_confidence=70)
    rows = json.loads((FIXTURES / "urlhaus/full.json").read_bytes())
    indicators = list(source.parse(UH_ZIP, Mode.FULL))
    # One URL has a space in its path and is refused.
    assert (len(indicators), source.skipped) == (len(rows) - 1, 1)
    assert all(i.first_seen is not None for i in indicators)


@pytest.mark.parametrize(
    "archive",
    [
        b"not a zip",
        export_zip("threatfox/get_iocs.json", "full.json")[:-30],
    ],
)
def test_broken_exports_raise(archive):
    with pytest.raises(SourceError):
        list(ThreatFoxSource(auth_key=KEY).parse(archive, Mode.FULL))


def test_export_that_is_not_an_object_raises():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("full.json", b"[1, 2, 3]")
    with pytest.raises(SourceError, match="not a JSON object"):
        list(ThreatFoxSource(auth_key=KEY).parse(buffer.getvalue(), Mode.FULL))


def test_invalid_export_rows_are_skipped():
    rows = {"1": [dict(TF_ROWS[0], ioc_value="not-an-ip")], "2": ["text"], "3": [TF_ROWS[1]]}
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("full.json", json.dumps(rows))
    source = ThreatFoxSource(auth_key=KEY)
    assert len(list(source.parse(buffer.getvalue(), Mode.FULL))) == 1
    assert source.skipped == 2


# Fetching -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source_class", "host"),
    [(ThreatFoxSource, "threatfox-api.abuse.ch"), (UrlhausSource, "urlhaus-api.abuse.ch")],
)
def test_full_fetch_puts_the_key_in_the_path_only(fake_https, source_class, host):
    handler, opener = fake_https(TF_ZIP)
    assert source_class(auth_key=KEY, opener=opener).fetch(Mode.FULL) == TF_ZIP
    [request] = handler.requests
    assert request.full_url == f"https://{host}/v2/files/exports/{KEY}/full.json.zip"
    assert request.get_method() == "GET"
    assert request.get_header("Auth-key") is None


def test_full_fetch_size_is_capped(fake_https):
    _, opener = fake_https(TF_ZIP)
    source = ThreatFoxSource(auth_key=KEY, opener=opener)
    source.full_policy = dataclasses.replace(source.full_policy, max_bytes=len(TF_ZIP) - 1)
    with pytest.raises(FetchError, match="larger than"):
        source.fetch(Mode.FULL)


# The key never shows ---------------------------------------------------------------------


@pytest.mark.parametrize("status", [301, 302, 400, 401, 403, 404, 410, 429, 500, 503])
def test_http_errors_never_carry_the_key(fake_https, caplog, status):
    headers = {"Location": f"https://elsewhere.test/{KEY}", "Retry-After": "3600"}
    handler, opener = fake_https(f"error for {KEY}".encode(), status=status, headers=headers)
    with caplog.at_level(logging.DEBUG), pytest.raises(FetchError) as caught:
        ThreatFoxSource(auth_key=KEY, opener=opener).fetch(Mode.FULL)
    error = caught.value
    assert error.status == status
    assert KEY not in chain(error)
    assert KEY not in "".join(traceback.format_exception(error))
    assert KEY not in caplog.text
    assert "<redacted>" in caplog.text
    assert len(handler.requests) == 1  # a redirect is not followed


def test_source_repr_never_carries_the_key():
    source = ThreatFoxSource(auth_key=KEY)
    assert KEY not in repr(source)
    assert KEY not in repr(source.export_url("full.json.zip"))


def test_failed_full_read_in_the_loop_logs_no_key(lab, fake_https, caplog):  # noqa: F811
    _, opener = fake_https(b"", status=429, headers={"Retry-After": "3600"})
    source = ThreatFoxSource(auth_key=KEY, opener=opener)
    settings = dataclasses.replace(
        load_config().sources["threatfox"], enabled=True, recent_every_seconds=0
    )
    base = lab.runner()
    runner = LowRunner(base.config, [(settings, source)], base.store, lab.key, base.send, lab.clock)
    with caplog.at_level(logging.DEBUG):
        runner.run_once()
    assert "collect threatfox full failed: threatfox-api.abuse.ch: HTTP 429" in caplog.text
    assert KEY not in caplog.text
