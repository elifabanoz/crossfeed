"""ThreatFox IOCs via the v1 ``get_iocs`` query.

The query returns IOCs first seen in the last 1 to 7 days, so a collector that runs at least
once a day with ``days=1`` sees every IOC; overlap between runs is harmless because the STIX
id of an indicator depends only on its type and value.
"""

import json
from collections.abc import Mapping
from typing import Any

from crossfeed.errors import SourceError
from crossfeed.low.sources.abusech import AbuseChSource, family, labels, parse_time
from crossfeed.low.sources.base import Mode
from crossfeed.stix.indicator import Indicator

API_URL = "https://threatfox-api.abuse.ch/api/v1/"

IOC_TYPES = {
    "ip:port": "ipv4",
    "domain": "domain",
    "url": "url",
    "md5_hash": "md5",
    "sha1_hash": "sha1",
    "sha256_hash": "sha256",
}
COMPROMISED_CAPPED = {"ipv4", "domain"}


class ThreatFoxSource(AbuseChSource):
    name = "threatfox"
    host = "threatfox-api.abuse.ch"
    list_key = "data"
    modes = frozenset({Mode.RECENT, Mode.FULL})

    def __init__(self, *, days: int = 1, compromised_cap: int | None = None, **options) -> None:
        if not 1 <= days <= 7:
            raise SourceError("ThreatFox accepts 1 to 7 days")
        if compromised_cap is not None and not 0 <= compromised_cap <= 100:
            raise SourceError("compromised confidence cap must be between 0 and 100")
        super().__init__(**options)
        self.days = days
        self.compromised_cap = compromised_cap

    def export_row(self, row: Mapping[str, Any]) -> Mapping[str, Any]:
        tags = row.get("tags")
        if isinstance(tags, str):
            # The export joins tags with commas; the query API returns a list.
            tags = [tag for tag in tags.split(",") if tag.strip()]
        return {
            "ioc": row["ioc_value"],
            "ioc_type": row["ioc_type"],
            "threat_type": row.get("threat_type"),
            "malware": row.get("malware"),
            "malware_printable": row.get("malware_printable"),
            "confidence_level": row.get("confidence_level"),
            "first_seen": row.get("first_seen_utc"),
            "is_compromised": row.get("is_compromised"),
            "tags": tags,
        }

    def fetch_recent(self) -> bytes:
        body = json.dumps({"query": "get_iocs", "days": self.days}).encode()
        return self.request(API_URL, data=body, content_type="application/json")

    def convert(self, row: Mapping[str, Any]) -> Indicator:
        kind = IOC_TYPES.get(row["ioc_type"])
        if kind is None:
            raise ValueError(f"unsupported ioc_type {str(row['ioc_type'])[:32]!r}")
        value = row["ioc"]
        if row["ioc_type"] == "ip:port":
            value, separator, port = value.rpartition(":")
            if not separator or not port.isdigit():
                raise ValueError("ip:port value without a port")
        # "unknown", "unknown_loader" and friends are ThreatFox placeholders, not families:
        # naming thousands of unrelated indicators "Unknown malware" would group them. What
        # the placeholder does say ("Unknown Loader" -> loader) is kept as a label.
        malware = str(row.get("malware") or "")
        printable = row.get("malware_printable")
        extra = []
        if malware.startswith("unknown"):
            name = None
            if isinstance(printable, str) and printable.lower().startswith("unknown "):
                extra.append(printable[len("unknown ") :].strip().lower())
        else:
            name = family(printable) if malware else None
        confidence = row.get("confidence_level")
        if row.get("is_compromised") is True:
            extra.append("compromised")
            if kind in COMPROMISED_CAPPED and self.compromised_cap is not None:
                # Compromised domains and addresses belong to legitimate hosts.
                base = self.default_confidence if confidence is None else int(confidence)
                confidence = None if base is None else min(base, self.compromised_cap)
        return self.indicator(
            kind,
            value,
            confidence,
            first_seen=parse_time(row.get("first_seen")),
            malware_family=name,
            labels=labels([row.get("threat_type")], row.get("tags"), extra),
        )
