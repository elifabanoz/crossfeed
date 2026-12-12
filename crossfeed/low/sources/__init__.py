"""Feed sources. Each one turns a remote or local feed into normalized indicators."""

from crossfeed.low.sources.base import Source
from crossfeed.low.sources.jsonl import JsonlSource

__all__ = ["JsonlSource", "Source"]
