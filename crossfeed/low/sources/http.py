"""HTTPS fetch with the limits every remote source shares.

Feed responses are untrusted input, so the limits live here instead of in each source:
HTTPS only, an explicit host allow-list, no redirects (a redirect would carry the request,
and its Auth-Key header, to whatever host the response names), a timeout on every socket
operation plus a deadline for the whole download, and separate caps on the bytes received
and on the bytes after decompression.

Only the standard library is used; the low side should not need an HTTP client dependency
to fetch a handful of JSON documents.
"""

import http.client
import io
import logging
import re
import time
import urllib.error
import urllib.request
import zipfile
import zlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

from crossfeed.errors import FetchError

USER_AGENT = "crossfeed"
READ_CHUNK = 64 * 1024
REDACTED = "<redacted>"
SECRET_CHARACTERS = re.compile(r"[A-Za-z0-9._~-]+")

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class FetchPolicy:
    allowed_hosts: frozenset[str]
    timeout_seconds: float = 30.0
    deadline_seconds: float = 300.0
    max_bytes: int = 16 * 1024 * 1024
    max_decoded_bytes: int = 64 * 1024 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Turn every 3xx answer into an HTTPError instead of following it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def build_opener(*handlers: urllib.request.BaseHandler) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(NoRedirect, *handlers)


def check_url(url: str, policy: FetchPolicy) -> str:
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise FetchError("only https URLs are allowed")
    try:
        port = parts.port
    except ValueError:
        raise FetchError("invalid port in URL") from None
    host = parts.hostname
    if parts.username is not None or port not in (None, 443) or host not in policy.allowed_hosts:
        raise FetchError(f"host {host!r} is not allowed")
    return host


class SecretUrl:
    """A URL with a secret in its path, such as an API key some export endpoints require.

    The real URL exists only for the moment ``fetch`` sends the request (``reveal``). Every
    other way of turning the object into text (str, repr, format, f-strings, logging) shows
    the secret as ``<redacted>``, so a SecretUrl can be logged or put into an error message.
    """

    def __init__(self, template: str, secret: str) -> None:
        if template.count("{secret}") != 1:
            raise ValueError("template must contain {secret} exactly once")
        # Restricting the secret to unreserved URL characters keeps it inside one path
        # segment: it cannot change the host, the query or the scheme.
        if not secret or not SECRET_CHARACTERS.fullmatch(secret):
            raise ValueError("secret contains characters that are not allowed in a URL path")
        self._template = template
        self._secret = secret

    def __str__(self) -> str:
        return self._template.replace("{secret}", REDACTED)

    def __repr__(self) -> str:
        return f"SecretUrl({str(self)!r})"

    def __format__(self, spec: str) -> str:
        return format(str(self), spec)

    def __reduce__(self):
        raise TypeError("SecretUrl cannot be pickled")

    def redact(self, text: str) -> str:
        return text.replace(self._secret, REDACTED)

    def reveal(self) -> str:
        return self._template.replace("{secret}", self._secret)


def fetch(
    url: str | SecretUrl,
    policy: FetchPolicy,
    *,
    data: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    opener: urllib.request.OpenerDirector | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> bytes:
    """Download one document and return its decoded body.

    Error messages name the host and the status, never the request headers or a secret in
    the URL. Errors are raised outside the ``except`` blocks so that urllib's own exception,
    which holds the full URL, is not chained to them either.
    """
    host = check_url(str(url), policy)
    log.debug("fetching %s", url)
    failure: FetchError | None = None
    started = clock()
    try:
        request = urllib.request.Request(  # noqa: S310 - check_url allows https only
            url.reveal() if isinstance(url, SecretUrl) else url,
            data=data,
            headers={"User-Agent": USER_AGENT, "Accept-Encoding": "gzip", **(headers or {})},
            method="GET" if data is None else "POST",
        )
        with (opener or build_opener()).open(request, timeout=policy.timeout_seconds) as response:
            encoding = response.headers.get("Content-Encoding", "identity").strip().lower()
            declared = response.headers.get("Content-Length", "")
            if declared.isdigit() and int(declared) > policy.max_bytes:
                raise FetchError(f"{host}: response larger than {policy.max_bytes} bytes")
            body = _read_capped(response, host, policy, started, clock)
    except urllib.error.HTTPError as error:
        error.close()
        failure = FetchError(f"{host}: HTTP {error.code}", status=error.code)
    except (urllib.error.URLError, OSError, http.client.HTTPException) as error:
        reason = str(getattr(error, "reason", error))
        if isinstance(url, SecretUrl):
            reason = url.redact(reason)
        failure = FetchError(f"{host}: {reason}")
    if failure is not None:
        raise failure
    return decode_body(body, encoding, policy.max_decoded_bytes)


def _read_capped(response, host, policy, started, clock) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        if clock() - started > policy.deadline_seconds:
            raise FetchError(f"{host}: download exceeded {policy.deadline_seconds:g} seconds")
        chunk = response.read(min(READ_CHUNK, policy.max_bytes + 1 - total))
        if not chunk:
            return b"".join(chunks)
        total += len(chunk)
        if total > policy.max_bytes:
            raise FetchError(f"{host}: response larger than {policy.max_bytes} bytes")
        chunks.append(chunk)


def decode_body(body: bytes, encoding: str, limit: int) -> bytes:
    if encoding in ("", "identity"):
        if len(body) > limit:
            raise FetchError(f"body larger than {limit} bytes")
        return body
    if encoding != "gzip":
        raise FetchError(f"unsupported content encoding {encoding!r}")
    decompressor = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
    try:
        decoded = decompressor.decompress(body, limit + 1)
    except zlib.error:
        raise FetchError("corrupt gzip body") from None
    if len(decoded) > limit or decompressor.unconsumed_tail:
        raise FetchError(f"decompressed body larger than {limit} bytes")
    if not decompressor.eof or decompressor.unused_data:
        raise FetchError("truncated or trailing data in gzip body")
    return decoded


def unzip_single(data: bytes, limit: int) -> bytes:
    """Return the only file in a ZIP archive, refusing anything that could expand unbounded.

    The size in the archive's directory is checked first, but it is attacker-controlled, so
    the read itself is capped as well.
    """
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) != 1 or entries[0].is_dir():
                raise FetchError("archive must contain exactly one file")
            entry = entries[0]
            if entry.flag_bits & 0x1:
                raise FetchError("encrypted archives are not supported")
            if entry.file_size > limit:
                raise FetchError(f"archived file larger than {limit} bytes")
            with archive.open(entry) as member:
                content = member.read(limit + 1)
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError) as error:
        raise FetchError(f"unreadable archive: {error}") from None
    if len(content) > limit:
        raise FetchError(f"archived file larger than {limit} bytes")
    return content
