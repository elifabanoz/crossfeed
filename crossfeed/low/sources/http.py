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


def fetch(
    url: str,
    policy: FetchPolicy,
    *,
    data: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    opener: urllib.request.OpenerDirector | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> bytes:
    """Download one document and return its decoded body.

    Error messages name the host and the status but never the request headers, so a secret
    sent as a header cannot end up in a log line.
    """
    host = check_url(url, policy)
    request = urllib.request.Request(  # noqa: S310 - check_url allows https only
        url,
        data=data,
        headers={"User-Agent": USER_AGENT, "Accept-Encoding": "gzip", **(headers or {})},
        method="GET" if data is None else "POST",
    )
    started = clock()
    try:
        with (opener or build_opener()).open(request, timeout=policy.timeout_seconds) as response:
            encoding = response.headers.get("Content-Encoding", "identity").strip().lower()
            declared = response.headers.get("Content-Length", "")
            if declared.isdigit() and int(declared) > policy.max_bytes:
                raise FetchError(f"{host}: response larger than {policy.max_bytes} bytes")
            body = _read_capped(response, host, policy, started, clock)
    except urllib.error.HTTPError as error:
        error.close()
        raise FetchError(f"{host}: HTTP {error.code}", status=error.code) from None
    except (urllib.error.URLError, OSError, http.client.HTTPException) as error:
        reason = getattr(error, "reason", error)
        raise FetchError(f"{host}: {reason}") from None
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
