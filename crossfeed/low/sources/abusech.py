"""Shared parts of the abuse.ch sources (ThreatFox, URLhaus, MalwareBazaar).

Recent reads use the v1 query APIs, which take the Auth-Key as a request header and wrap
their rows in a JSON document with a ``query_status`` field.

Full reads use the export files, which are served only with the Auth-Key in the URL path.
The URL is a ``SecretUrl``: the key is put into it only when the request is sent, and every
log line, error message and repr shows it as ``<redacted>``. Exports count against a daily
download allowance, so full reads are limited to one every six hours and four a day.
"""

import json
import logging
import os
import urllib.request
from collections.abc import Iterable, Iterator, Mapping
from datetime import UTC, datetime
from typing import Any

from crossfeed.errors import FetchError, IndicatorError, SourceError
from crossfeed.low.sources.base import Mode
from crossfeed.low.sources.http import FetchPolicy, SecretUrl, fetch, unzip_single
from crossfeed.stix.indicator import MAX_LABEL_LENGTH, MAX_LABELS, MAX_NAME_LENGTH, Indicator

log = logging.getLogger(__name__)

AUTH_KEY_ENV = "CROSSFEED_ABUSECH_AUTH_KEY"
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
# A full export is a ZIP of one JSON file. Measured in December 2026: ThreatFox 7 MB zipped,
# 116 MB unzipped; URLhaus 10 MB and 157 MB. Parsing takes about four times the unzipped size
# in memory.
FULL_EXPORT_POLICY = {
    "max_bytes": 64 * 1024 * 1024,
    "max_decoded_bytes": 512 * 1024 * 1024,
    "deadline_seconds": 900.0,
}


def auth_key_from_env(environ: Mapping[str, str] = os.environ) -> str:
    key = environ.get(AUTH_KEY_ENV, "").strip()
    if not key:
        raise SourceError(f"{AUTH_KEY_ENV} is not set; abuse.ch APIs require an Auth-Key")
    if not key.isascii() or not key.isprintable() or any(c.isspace() for c in key):
        raise SourceError(f"{AUTH_KEY_ENV} contains characters that are not allowed in a header")
    return key


def parse_time(value: Any) -> datetime | None:
    """Parse ``2026-12-12 12:22:00 UTC``; MalwareBazaar omits the suffix but means UTC too."""
    if value is None:
        return None
    return datetime.strptime(value.removesuffix(" UTC"), TIME_FORMAT).replace(tzinfo=UTC)


def labels(*groups: Iterable[Any] | None) -> list[str]:
    """Collect tags into labels, dropping the ones the indicator model would refuse.

    Tags are free text typed by reporters. One odd tag should cost the tag, not the row.
    """
    result: list[str] = []
    for group in groups:
        for tag in group or ():
            if isinstance(tag, str) and 0 < len(tag.strip()) <= MAX_LABEL_LENGTH:
                result.append(tag.strip())
    return sorted(set(result))[:MAX_LABELS]


def family(value: Any) -> str | None:
    """Keep a malware name only if the indicator model accepts it; an odd name costs the name."""
    if isinstance(value, str) and 0 < len(value.strip()) <= MAX_NAME_LENGTH:
        return value.strip()
    return None


def load_export_rows(raw: bytes, member_limit: int) -> Iterator[Any]:
    """Rows of a full export: a ZIP holding one JSON object that maps ids to row lists."""
    try:
        document = json.loads(unzip_single(raw, member_limit))
    except (ValueError, RecursionError):
        raise SourceError("export is not valid JSON") from None
    if not isinstance(document, dict):
        raise SourceError("export is not a JSON object")
    for rows in document.values():
        if isinstance(rows, list):
            yield from rows
        else:
            yield rows


def load_rows(raw: bytes, list_key: str) -> list[Any]:
    try:
        document = json.loads(raw)
    except (ValueError, RecursionError):
        raise SourceError("response is not valid JSON") from None
    if not isinstance(document, dict):
        raise SourceError("response is not a JSON object")
    status = document.get("query_status")
    if status == "no_results":
        return []
    if status != "ok":
        raise SourceError(f"query failed with status {str(status)[:64]!r}")
    rows = document.get(list_key)
    if not isinstance(rows, list):
        raise SourceError(f"response has no {list_key!r} list")
    return rows


class AbuseChSource:
    """Fetch and parse skeleton; subclasses provide the requests and the row mappings."""

    name: str
    host: str
    list_key: str
    modes = frozenset({Mode.RECENT})
    min_full_interval_seconds = 6 * 3600
    max_full_reads_per_day = 4

    def __init__(
        self,
        *,
        auth_key: str | None = None,
        default_confidence: int | None = None,
        policy: FetchPolicy | None = None,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        if default_confidence is not None and not 0 <= default_confidence <= 100:
            raise SourceError("default confidence must be between 0 and 100")
        # Resolved lazily so that parse() works on recorded responses without a key.
        self._auth_key = auth_key
        self.default_confidence = default_confidence
        self.policy = policy or FetchPolicy(allowed_hosts=frozenset({self.host}))
        self.full_policy = FetchPolicy(allowed_hosts=frozenset({self.host}), **FULL_EXPORT_POLICY)
        self.opener = opener
        self.skipped = 0

    def __repr__(self) -> str:
        return f"{type(self).__name__}(host={self.host!r})"

    def key(self) -> str:
        return self._auth_key or auth_key_from_env()

    def request(self, url: str, *, data: bytes | None = None, content_type: str | None = None):
        headers = {"Auth-Key": self.key(), "Accept": "application/json"}
        if content_type:
            headers["Content-Type"] = content_type
        return self._checked(
            lambda: fetch(url, self.policy, data=data, headers=headers, opener=self.opener)
        )

    def export_url(self, name: str) -> SecretUrl:
        """The one place an export URL with the key is described."""
        return SecretUrl(f"https://{self.host}/v2/files/exports/{{secret}}/{name}", self.key())

    def fetch_full(self) -> bytes:
        url = self.export_url("full.json.zip")
        return self._checked(lambda: fetch(url, self.full_policy, opener=self.opener))

    def _checked(self, call):
        failure = None
        try:
            return call()
        except FetchError as error:
            if error.status not in (401, 403):
                raise
            failure = FetchError(
                f"{self.host} rejected the Auth-Key (HTTP {error.status})", error.status
            )
        raise failure

    def check_mode(self, mode: Mode) -> None:
        if mode not in self.modes:
            raise SourceError(f"{self.name} cannot be read in {mode} mode")

    def fetch(self, mode: Mode = Mode.RECENT) -> bytes:
        self.check_mode(mode)
        return self.fetch_full() if mode is Mode.FULL else self.fetch_recent()

    def fetch_recent(self) -> bytes:
        raise NotImplementedError

    def convert(self, row: Mapping[str, Any]) -> Indicator:
        raise NotImplementedError

    def export_row(self, row: Mapping[str, Any]) -> Mapping[str, Any]:
        """Map a full export row onto the field names of the query API."""
        raise NotImplementedError

    def parse(self, raw: bytes, mode: Mode = Mode.RECENT) -> Iterator[Indicator]:
        self.check_mode(mode)
        if mode is Mode.FULL:
            rows = load_export_rows(raw, self.full_policy.max_decoded_bytes)
        else:
            rows = load_rows(raw, self.list_key)
        for number, row in enumerate(rows, start=1):
            try:
                if not isinstance(row, dict):
                    raise TypeError("row is not an object")
                yield self.convert(self.export_row(row) if mode is Mode.FULL else row)
            except (IndicatorError, KeyError, ValueError, TypeError, AttributeError) as error:
                self.skipped += 1
                log.debug("%s row %d skipped: %s", self.name, number, error)

    def indicator(self, kind: str, value: Any, row_confidence: Any = None, **extra) -> Indicator:
        if not isinstance(value, str):
            raise TypeError("indicator value is not a string")
        confidence = self.default_confidence if row_confidence is None else row_confidence
        return Indicator.create(kind, value, source=self.name, confidence=confidence, **extra)
