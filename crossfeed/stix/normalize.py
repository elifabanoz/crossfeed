"""Indicator to STIX 2.1 mapping with deterministic identifiers."""

import re
import uuid
from datetime import UTC, datetime
from typing import Any

from crossfeed.stix.indicator import Indicator, IndicatorType

# Fixed namespace so that every crossfeed deployment derives the same id for the same value.
NAMESPACE = uuid.UUID("6f1c3c0e-8d5f-5b8a-9a43-2f5c1d7e9b10")

PATTERN_PATH = {
    IndicatorType.SHA256: "file:hashes.'SHA-256'",
    IndicatorType.SHA1: "file:hashes.'SHA-1'",
    IndicatorType.MD5: "file:hashes.MD5",
    IndicatorType.URL: "url:value",
    IndicatorType.DOMAIN: "domain-name:value",
    IndicatorType.IPV4: "ipv4-addr:value",
}

SHA256_PATTERN = re.compile(r"^\[file:hashes\.'SHA-256' = '([0-9a-f]{64})'\]$")


def stix_time(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + (
        f"{moment.microsecond // 1000:03d}Z"
    )


def indicator_id(kind: IndicatorType, value: str) -> str:
    return f"indicator--{uuid.uuid5(NAMESPACE, f'{kind}:{value}')}"


def identity_id(producer_id: str) -> str:
    return f"identity--{uuid.uuid5(NAMESPACE, f'producer:{producer_id}')}"


def escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def pattern_for(indicator: Indicator) -> str:
    return f"[{PATTERN_PATH[indicator.type]} = '{escape(indicator.value)}']"


def producer_identity(producer_id: str, created: datetime) -> dict[str, Any]:
    timestamp = stix_time(created)
    return {
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id(producer_id),
        "created": timestamp,
        "modified": timestamp,
        "name": producer_id,
        "identity_class": "system",
    }


def to_stix(indicator: Indicator, producer_id: str, observed: datetime) -> dict[str, Any]:
    created = stix_time(indicator.first_seen or observed)
    obj: dict[str, Any] = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": indicator_id(indicator.type, indicator.value),
        "created": created,
        "modified": stix_time(observed),
        "created_by_ref": identity_id(producer_id),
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


def sha256_from_pattern(pattern: str) -> str | None:
    match = SHA256_PATTERN.match(pattern)
    return match.group(1) if match else None
