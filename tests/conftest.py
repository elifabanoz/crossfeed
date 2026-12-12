import http.client
import io
import urllib.request
import urllib.response
from datetime import UTC, datetime

import pytest

from crossfeed.contract import Kind, TrustStore, generate_key
from crossfeed.low.packager import Packager
from crossfeed.low.sources.http import build_opener
from crossfeed.stix import Indicator, producer_identity, to_stix

FIXED_TIME = datetime(2026, 12, 12, 9, 0, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def no_fsync(monkeypatch):
    """State files are written with fsync; nothing here tests a crash, and on some disks the
    flushes take most of the suite's time."""
    monkeypatch.setattr("crossfeed.statefile.os.fsync", lambda descriptor: None)


@pytest.fixture
def signing_key():
    return generate_key()


@pytest.fixture
def trust(signing_key):
    store = TrustStore()
    store.add(signing_key.public_key())
    return store


@pytest.fixture
def make_packager(signing_key, tmp_path):
    def factory(stream="ti", state_name="low-state.json"):
        return Packager(
            stream, "test-producer", signing_key, tmp_path / state_name, clock=lambda: FIXED_TIME
        )

    return factory


def sha256_objects(*digests, revoked=()):
    objects = [producer_identity("test-producer", FIXED_TIME)]
    for digest in digests:
        indicator = Indicator.create("sha256", digest, source="test")
        objects.append(to_stix(indicator, "test-producer", FIXED_TIME))
    for digest in revoked:
        indicator = Indicator.create("sha256", digest, source="test", revoked=True)
        objects.append(to_stix(indicator, "test-producer", FIXED_TIME))
    return objects


@pytest.fixture
def snapshot_transfer(make_packager):
    return make_packager().build(sha256_objects("a" * 64, "b" * 64), Kind.SNAPSHOT)


class FakeHttps(urllib.request.HTTPSHandler):
    """Answers HTTPS requests from memory and records them; urllib's own redirect and error
    handling still runs on the answers."""

    def __init__(self, body=b"", status=200, headers=None, error=None):
        super().__init__()
        self.body, self.status, self.headers, self.error = body, status, headers or {}, error
        self.requests = []

    def https_open(self, request):
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        headers = http.client.HTTPMessage()
        for name, value in self.headers.items():
            headers[name] = value
        response = urllib.response.addinfourl(
            io.BytesIO(self.body), headers, request.full_url, self.status
        )
        response.msg = "fake"
        return response


@pytest.fixture
def fake_https():
    def factory(body=b"", status=200, headers=None, error=None):
        handler = FakeHttps(body, status, headers, error)
        return handler, build_opener(handler)

    return factory
