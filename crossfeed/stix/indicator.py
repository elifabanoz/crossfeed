"""Source-neutral indicator model with strict value normalization.

Every feed parser produces these, and only these are turned into STIX. Normalizing here is
what makes deduplication work: the same observable from two feeds maps to the same value,
and therefore to the same deterministic STIX id.
"""

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from urllib.parse import urlsplit

from crossfeed.errors import IndicatorError


class IndicatorType(StrEnum):
    SHA256 = "sha256"
    SHA1 = "sha1"
    MD5 = "md5"
    URL = "url"
    DOMAIN = "domain"
    IPV4 = "ipv4"


HEX_LENGTH = {IndicatorType.SHA256: 64, IndicatorType.SHA1: 40, IndicatorType.MD5: 32}
DOMAIN_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
MAX_URL_LENGTH = 2048


def normalize_value(kind: IndicatorType, raw: str) -> str:
    value = raw.strip()
    if kind in HEX_LENGTH:
        value = value.lower()
        if len(value) != HEX_LENGTH[kind] or any(c not in "0123456789abcdef" for c in value):
            raise IndicatorError(f"invalid {kind} value")
        return value
    if kind is IndicatorType.IPV4:
        try:
            return str(ipaddress.IPv4Address(value))
        except ValueError:
            raise IndicatorError("invalid ipv4 value") from None
    if kind is IndicatorType.DOMAIN:
        value = value.lower().rstrip(".")
        try:
            value = value.encode("idna").decode("ascii")
        except UnicodeError:
            raise IndicatorError("invalid domain value") from None
        labels = value.split(".")
        if len(value) > 253 or len(labels) < 2 or not all(DOMAIN_LABEL.match(x) for x in labels):
            raise IndicatorError("invalid domain value")
        return value
    if kind is IndicatorType.URL:
        if len(value) > MAX_URL_LENGTH or any(c.isspace() for c in value):
            raise IndicatorError("invalid url value")
        parts = urlsplit(value)
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
            raise IndicatorError("invalid url value")
        userinfo, at, hostport = parts.netloc.rpartition("@")
        netloc = userinfo + at + hostport.lower()
        return parts._replace(scheme=parts.scheme.lower(), netloc=netloc).geturl()
    raise IndicatorError(f"unsupported indicator type {kind}")


@dataclass(frozen=True)
class Indicator:
    type: IndicatorType
    value: str
    source: str
    first_seen: datetime | None = None
    malware_family: str | None = None
    confidence: int | None = None
    labels: tuple[str, ...] = field(default_factory=tuple)
    revoked: bool = False

    @classmethod
    def create(cls, type: str, value: str, source: str, **extra) -> "Indicator":
        kind = IndicatorType(type)
        confidence = extra.get("confidence")
        if confidence is not None and not 0 <= int(confidence) <= 100:
            raise IndicatorError("confidence must be between 0 and 100")
        first_seen = extra.get("first_seen")
        if first_seen is not None and first_seen.tzinfo is None:
            raise IndicatorError("first_seen must be timezone-aware")
        return cls(
            type=kind,
            value=normalize_value(kind, value),
            source=source,
            first_seen=first_seen,
            malware_family=extra.get("malware_family"),
            confidence=None if confidence is None else int(confidence),
            labels=tuple(sorted(set(extra.get("labels", ())))),
            revoked=bool(extra.get("revoked", False)),
        )
