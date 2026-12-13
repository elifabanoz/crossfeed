"""Indicator to STIX 2.1 mapping with deterministic identifiers.

Lifecycle, as both sides read it (docs/protocol.md, ADR 6): an indicator is passive when it
is revoked, or when it carries a ``valid_until`` that is not later than its own ``modified``.
Expiry is decided by the producer and written into the object, so the receiver never needs a
clock of its own. Revocation is reserved for a definite false positive and is final for that
id; if the value comes back, it is issued under the next generation's id.

Ids are per source (ADR 7): each source asserts its own indicator for a value, with its own
confidence, labels and lifecycle, and travels on its own streams. A receiver that wants one
answer per value joins them; the hash list does so by union. Each source also has an identity
object, and its indicators name it in ``created_by_ref``, so a STIX consumer sees who asserts
an indicator without reading crossfeed's stream names.
"""

import re
import uuid
from datetime import UTC, datetime
from typing import Any

from crossfeed.errors import IndicatorError
from crossfeed.stix.indicator import Indicator, IndicatorType, normalize_value

# Fixed namespace so that every crossfeed deployment derives the same id for the same value.
NAMESPACE = uuid.UUID("6f1c3c0e-8d5f-5b8a-9a43-2f5c1d7e9b10")

# A source's identity never changes, so it carries one fixed timestamp: the object is then the
# same in every transfer and every deployment, and a receiver never sees a new version of it.
IDENTITY_TIME = "2026-01-01T00:00:00.000Z"

PATTERN_PATH = {
    IndicatorType.SHA256: "file:hashes.'SHA-256'",
    IndicatorType.SHA1: "file:hashes.'SHA-1'",
    IndicatorType.MD5: "file:hashes.MD5",
    IndicatorType.URL: "url:value",
    IndicatorType.DOMAIN: "domain-name:value",
    IndicatorType.IPV4: "ipv4-addr:value",
}

SHA256_PATTERN = re.compile(r"^\[file:hashes\.'SHA-256' = '([0-9a-f]{64})'\]$")
# One comparison of one observable, as pattern_for writes it; a value is a quoted string
# with backslash escapes.
SINGLE_PATTERN = re.compile(r"^\[(.+?) = '((?:[^'\\]|\\.)*)'\]$", re.DOTALL)
ESCAPED = re.compile(r"\\(.)", re.DOTALL)
PATH_TYPE = {path: kind for kind, path in PATTERN_PATH.items()}


def stix_time(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + (
        f"{moment.microsecond // 1000:03d}Z"
    )


def indicator_id(source: str, kind: IndicatorType, value: str, generation: int = 0) -> str:
    # Generation 0 has no suffix, so a value that was never revoked keeps the same id in
    # every deployment that reads the same source.
    name = f"{source}:{kind}:{value}"
    if generation:
        name += f":{generation}"
    return f"indicator--{uuid.uuid5(NAMESPACE, name)}"


def identity_id(source: str) -> str:
    return f"identity--{uuid.uuid5(NAMESPACE, f'source:{source}')}"


def escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def pattern_for(indicator: Indicator) -> str:
    return f"[{PATTERN_PATH[indicator.type]} = '{escape(indicator.value)}']"


def source_identity(source: str) -> dict[str, Any]:
    """The identity a source's indicators are created by; a feed is a system, not a person."""
    return {
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id(source),
        "created": IDENTITY_TIME,
        "modified": IDENTITY_TIME,
        "name": source,
        "identity_class": "system",
    }


def parse_stix_time(value: str) -> datetime:
    moment = datetime.fromisoformat(value)
    if moment.tzinfo is None:
        raise ValueError("STIX timestamps must carry a time zone")
    return moment


def to_stix(
    indicator: Indicator,
    observed: datetime,
    *,
    source: str | None = None,
    generation: int = 0,
) -> dict[str, Any]:
    """``source`` names the source that asserts the indicator, for its id and its creator;
    the indicator's own source field by default."""
    source = source or indicator.source
    created = stix_time(indicator.first_seen or observed)
    obj: dict[str, Any] = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": indicator_id(source, indicator.type, indicator.value, generation),
        "created": created,
        "modified": stix_time(observed),
        "created_by_ref": identity_id(source),
        "indicator_types": ["malicious-activity"],
        "pattern": pattern_for(indicator),
        "pattern_type": "stix",
        "valid_from": created,
        "external_references": [{"source_name": indicator.source}],
    }
    if indicator.malware_family:
        obj["name"] = indicator.malware_family
    if indicator.labels:
        obj["labels"] = list(indicator.labels)
    if indicator.confidence is not None:
        obj["confidence"] = indicator.confidence
    if indicator.revoked:
        obj["revoked"] = True
    return obj


def is_passive(obj: dict[str, Any]) -> bool:
    """Revoked, or expired by its own valid_until; raises ValueError on bad timestamps."""
    if obj.get("revoked") is True:
        return True
    valid_until = obj.get("valid_until")
    if valid_until is None:
        return False
    if not isinstance(valid_until, str) or not isinstance(obj.get("modified"), str):
        raise ValueError("valid_until and modified must be timestamps")
    return parse_stix_time(valid_until) <= parse_stix_time(obj["modified"])


def sha256_from_pattern(pattern: str) -> str | None:
    match = SHA256_PATTERN.match(pattern)
    return match.group(1) if match else None


def observable_from_pattern(pattern: str) -> tuple[IndicatorType, str] | None:
    """The type and normalized value a single-comparison pattern matches, or None for any
    other pattern, so that a value can be compared however its producer wrote it."""
    match = SINGLE_PATTERN.match(pattern)
    if match is None or match.group(1) not in PATH_TYPE:
        return None
    kind = PATH_TYPE[match.group(1)]
    value = ESCAPED.sub(r"\1", match.group(2))
    try:
        return kind, normalize_value(kind, value)
    except IndicatorError:
        return None
