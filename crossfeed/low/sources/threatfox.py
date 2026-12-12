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


class ThreatFoxSource(AbuseChSource):
    name = "threatfox"
    host = "threatfox-api.abuse.ch"
    list_key = "data"
    # Only used when a row has no confidence_level; ThreatFox normally sets one.
    default_confidence = 50

    def __init__(self, *, days: int = 1, **options) -> None:
        if not 1 <= days <= 7:
            raise SourceError("ThreatFox accepts 1 to 7 days")
        super().__init__(**options)
        self.days = days

    def fetch(self) -> bytes:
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
        # naming thousands of unrelated indicators "Unknown malware" would group them.
        malware = str(row.get("malware") or "")
        named = malware and not malware.startswith("unknown")
        extra = ["compromised"] if row.get("is_compromised") is True else []
        return self.indicator(
            kind,
            value,
            row.get("confidence_level"),
            first_seen=parse_time(row.get("first_seen")),
            malware_family=family(row.get("malware_printable")) if named else None,
            labels=labels([row.get("threat_type")], row.get("tags"), extra),
        )
