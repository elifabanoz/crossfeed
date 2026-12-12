import gzip
import io
import itertools
import logging
import pickle
import traceback
import urllib.error
import zipfile

import pytest

from crossfeed.errors import FetchError
from crossfeed.low.sources.http import FetchPolicy, SecretUrl, fetch, unzip_single

HOST = "feed.example.test"
URL = f"https://{HOST}/api/v1/"
POLICY = FetchPolicy(allowed_hosts=frozenset({HOST}), max_bytes=1024, max_decoded_bytes=4096)


def test_fetch_returns_body_and_sends_headers(fake_https):
    handler, opener = fake_https(b'{"ok": true}')
    body = fetch(URL, POLICY, data=b"q=1", headers={"Auth-Key": "k"}, opener=opener)
    assert body == b'{"ok": true}'
    request = handler.requests[0]
    assert request.get_method() == "POST"
    assert request.get_header("Auth-key") == "k"
    assert request.get_header("Accept-encoding") == "gzip"


def test_get_without_data(fake_https):
    handler, opener = fake_https(b"x")
    fetch(URL, POLICY, opener=opener)
    assert handler.requests[0].get_method() == "GET"


@pytest.mark.parametrize(
    "url",
    [
        f"http://{HOST}/",
        f"ftp://{HOST}/",
        f"file:///{HOST}",
        "https://other.example.test/",
        f"https://{HOST}.attacker.test/",
        f"https://user:pass@{HOST}/",
        f"https://{HOST}:8443/",
        f"https://{HOST}:99999/",
    ],
)
def test_refuses_urls_outside_policy(fake_https, url):
    handler, opener = fake_https(b"x")
    with pytest.raises(FetchError):
        fetch(url, POLICY, opener=opener)
    assert handler.requests == []


def test_explicit_default_port_is_allowed(fake_https):
    _, opener = fake_https(b"x")
    assert fetch(f"https://{HOST}:443/", POLICY, opener=opener) == b"x"


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_redirects_are_not_followed(fake_https, status):
    location = {"Location": "https://other.example.test/steal"}
    handler, opener = fake_https(b"", status=status, headers=location)
    with pytest.raises(FetchError) as caught:
        fetch(URL, POLICY, headers={"Auth-Key": "secret"}, opener=opener)
    assert caught.value.status == status
    assert len(handler.requests) == 1


def test_http_error_keeps_status_and_hides_headers(fake_https):
    _, opener = fake_https(b"boom", status=500)
    with pytest.raises(FetchError) as caught:
        fetch(URL, POLICY, headers={"Auth-Key": "secret"}, opener=opener)
    assert caught.value.status == 500
    assert "secret" not in str(caught.value)


def test_connection_failure_becomes_fetch_error(fake_https):
    _, opener = fake_https(error=urllib.error.URLError("connection refused"))
    with pytest.raises(FetchError, match="connection refused"):
        fetch(URL, POLICY, opener=opener)


def test_declared_length_over_cap(fake_https):
    _, opener = fake_https(b"x", headers={"Content-Length": "1025"})
    with pytest.raises(FetchError, match="larger than 1024"):
        fetch(URL, POLICY, opener=opener)


def test_streamed_body_over_cap(fake_https):
    _, opener = fake_https(b"x" * 1025)
    with pytest.raises(FetchError, match="larger than 1024"):
        fetch(URL, POLICY, opener=opener)


def test_body_at_cap_is_accepted(fake_https):
    _, opener = fake_https(b"x" * 1024)
    assert len(fetch(URL, POLICY, opener=opener)) == 1024


def test_download_deadline(fake_https):
    _, opener = fake_https(b"x" * 10)
    clock = itertools.count(step=200).__next__
    with pytest.raises(FetchError, match="exceeded"):
        fetch(URL, POLICY, opener=opener, clock=clock)


def test_gzip_body_is_decoded(fake_https):
    _, opener = fake_https(gzip.compress(b"a" * 3000), headers={"Content-Encoding": "gzip"})
    assert fetch(URL, POLICY, opener=opener) == b"a" * 3000


def test_gzip_bomb_is_refused(fake_https):
    bomb = gzip.compress(b"\0" * 1_000_000)
    assert len(bomb) < POLICY.max_bytes
    _, opener = fake_https(bomb, headers={"Content-Encoding": "gzip"})
    with pytest.raises(FetchError, match="decompressed body larger"):
        fetch(URL, POLICY, opener=opener)


@pytest.mark.parametrize(
    "body",
    [b"not gzip at all", gzip.compress(b"a" * 100)[:-6], gzip.compress(b"a") + b"trailing"],
)
def test_broken_gzip_is_refused(fake_https, body):
    _, opener = fake_https(body, headers={"Content-Encoding": "gzip"})
    with pytest.raises(FetchError, match="gzip"):
        fetch(URL, POLICY, opener=opener)


def test_unknown_content_encoding_is_refused(fake_https):
    _, opener = fake_https(b"x", headers={"Content-Encoding": "br"})
    with pytest.raises(FetchError, match="content encoding"):
        fetch(URL, POLICY, opener=opener)


def make_zip(*members):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in members:
            archive.writestr(name, content)
    return buffer.getvalue()


def test_unzip_single_file():
    assert unzip_single(make_zip(("export.csv", b"a,b\n")), 100) == b"a,b\n"


@pytest.mark.parametrize(
    "archive",
    [
        make_zip(),
        make_zip(("a.csv", b"1"), ("b.csv", b"2")),
        make_zip(("folder/", b"")),
    ],
)
def test_unzip_requires_exactly_one_file(archive):
    with pytest.raises(FetchError, match="exactly one file"):
        unzip_single(archive, 100)


def test_unzip_refuses_oversized_member():
    with pytest.raises(FetchError, match="larger than 100"):
        unzip_single(make_zip(("big.csv", b"\0" * 101)), 100)


def test_unzip_does_not_trust_the_declared_size():
    archive = bytearray(make_zip(("big.csv", b"\0" * 5000)))
    # Rewrite the uncompressed size in the central directory to claim 10 bytes.
    central = archive.rfind(b"PK\x01\x02")
    archive[central + 24 : central + 28] = (10).to_bytes(4, "little")
    with pytest.raises(FetchError):
        unzip_single(bytes(archive), 100)


def test_unzip_refuses_encrypted_member():
    archive = bytearray(make_zip(("x.csv", b"1")))
    # zipfile cannot write encrypted entries, so set the "encrypted" flag bit by hand.
    archive[archive.rfind(b"PK") + 8] |= 0x1
    with pytest.raises(FetchError, match="encrypted"):
        unzip_single(bytes(archive), 100)


def test_unzip_refuses_garbage():
    with pytest.raises(FetchError, match="unreadable archive"):
        unzip_single(b"PK not really", 100)


# Secrets in URLs --------------------------------------------------------------------------

KEY = "Sup3rSecretAuthKey-0123456789abcdef"
EXPORT_URL = f"https://{HOST}/v2/files/exports/{{secret}}/full.json.zip"


def chain(error):
    """The error and everything chained to it, as text."""
    seen = []
    while error is not None and error not in seen:
        seen.append(error)
        error = error.__cause__ or error.__context__
    return "".join(repr(e) + str(e) + repr(e.args) for e in seen)


def test_secret_url_shows_redacted_everywhere():
    url = SecretUrl(EXPORT_URL, KEY)
    # Every way Python turns an object into text, old styles included on purpose.
    shown = [str(url), repr(url), f"{url}", f"{url!r}", "%s" % url, "{}".format(url)]  # noqa: UP031, UP032
    assert all("<redacted>" in text and KEY not in text for text in shown)
    assert KEY in url.reveal()
    with pytest.raises(TypeError):
        pickle.dumps(url)


@pytest.mark.parametrize("secret", ["", "a/b", "a?b", "a#b", "a b", "a%2Fb", "a@b", "ключ"])
def test_secrets_that_could_escape_the_path_segment_are_refused(secret):
    with pytest.raises(ValueError):
        SecretUrl(EXPORT_URL, secret)


def test_connection_errors_never_carry_the_key(fake_https, caplog):
    leaky = urllib.error.URLError(f"cannot reach https://h/v2/files/exports/{KEY}/full.json.zip")
    _, opener = fake_https(error=leaky)
    with caplog.at_level(logging.DEBUG), pytest.raises(FetchError) as caught:
        fetch(SecretUrl(EXPORT_URL, KEY), POLICY, opener=opener)
    assert "<redacted>" in str(caught.value)
    assert KEY not in chain(caught.value)
    assert KEY not in caplog.text


@pytest.mark.parametrize("status", [302, 401, 404, 429, 500])
def test_fetch_errors_never_carry_the_secret(fake_https, caplog, status):
    headers = {"Location": f"https://elsewhere.test/{KEY}"}
    handler, opener = fake_https(f"error for {KEY}".encode(), status=status, headers=headers)
    with caplog.at_level(logging.DEBUG), pytest.raises(FetchError) as caught:
        fetch(SecretUrl(EXPORT_URL, KEY), POLICY, opener=opener)
    assert handler.requests[0].full_url == EXPORT_URL.replace("{secret}", KEY)
    assert KEY not in chain(caught.value)
    assert KEY not in "".join(traceback.format_exception(caught.value))
    assert KEY not in caplog.text
    assert "<redacted>" in caplog.text
