"""URLhaus malware URLs via the v1 ``urls/recent`` endpoint.

The endpoint returns additions from the last three days, at most 1000 of them.
"""

from collections.abc import Mapping
from typing import Any

from crossfeed.errors import SourceError
from crossfeed.low.sources.abusech import AbuseChSource, labels, parse_time
from crossfeed.low.sources.base import Mode
from crossfeed.stix.indicator import Indicator

API_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
MAX_LIMIT = 1000


class UrlhausSource(AbuseChSource):
    name = "urlhaus"
    host = "urlhaus-api.abuse.ch"
    list_key = "urls"
    # The full export lists URLs that are online or were added in the last 90 days.
    modes = frozenset({Mode.RECENT, Mode.FULL})

    def __init__(self, *, limit: int = MAX_LIMIT, **options) -> None:
        if not 1 <= limit <= MAX_LIMIT:
            raise SourceError(f"URLhaus accepts a limit of 1 to {MAX_LIMIT}")
        super().__init__(**options)
        self.limit = limit

    def fetch_recent(self) -> bytes:
        url = API_URL if self.limit == MAX_LIMIT else f"{API_URL}limit/{self.limit}/"
        return self.request(url)

    def export_row(self, row: Mapping[str, Any]) -> Mapping[str, Any]:
        return {
            "url": row["url"],
            "date_added": row.get("dateadded"),
            "threat": row.get("threat"),
            "tags": row.get("tags"),
        }

    def convert(self, row: Mapping[str, Any]) -> Indicator:
        return self.indicator(
            "url",
            row["url"],
            first_seen=parse_time(row.get("date_added")),
            labels=labels([row.get("threat")], row.get("tags")),
        )
