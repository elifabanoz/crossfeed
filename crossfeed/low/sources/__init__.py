"""Feed sources. Each one turns a remote or local feed into normalized indicators."""

from crossfeed.low.sources.base import Source
from crossfeed.low.sources.jsonl import JsonlSource, to_jsonl_line
from crossfeed.low.sources.malwarebazaar import MalwareBazaarSource
from crossfeed.low.sources.threatfox import ThreatFoxSource
from crossfeed.low.sources.urlhaus import UrlhausSource

REMOTE_SOURCES = {
    source.name: source for source in (ThreatFoxSource, UrlhausSource, MalwareBazaarSource)
}

__all__ = [
    "REMOTE_SOURCES",
    "JsonlSource",
    "MalwareBazaarSource",
    "Source",
    "ThreatFoxSource",
    "UrlhausSource",
    "to_jsonl_line",
]
