"""Interface every feed source implements.

Fetching and parsing are separate on purpose: parse() works on bytes, so each source can be
tested against recorded fixtures with no network access, and the fetch policy (timeouts,
size caps, allowed hosts, refresh interval) lives in one place instead of in every parser.
"""

from collections.abc import Iterator
from typing import Protocol

from crossfeed.stix.indicator import Indicator


class Source(Protocol):
    name: str

    def fetch(self) -> bytes:
        """Download the raw feed. Must enforce a size cap and an allowed host."""
        ...

    def parse(self, raw: bytes) -> Iterator[Indicator]:
        """Yield normalized indicators. Invalid rows are skipped and counted, not raised."""
        ...
