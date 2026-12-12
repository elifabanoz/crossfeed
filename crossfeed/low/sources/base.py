"""Interface every feed source implements.

Fetching and parsing are separate on purpose: parse() works on bytes, so each source can be
tested against recorded fixtures with no network access, and the fetch policy (timeouts,
size caps, allowed hosts, refresh interval) lives in one place instead of in every parser.

A source also declares which modes it can be read in. A recent read returns what was added
lately and says nothing about what is gone, so it may only add or update indicators. A full
read returns everything the feed still serves; only a full read can show that an indicator
was withdrawn, so only sources with a full mode ever cause a revocation.
"""

from collections.abc import Iterator
from enum import StrEnum
from typing import Protocol

from crossfeed.stix.indicator import Indicator


class Mode(StrEnum):
    RECENT = "recent"
    FULL = "full"


class Source(Protocol):
    name: str
    modes: frozenset[Mode]
    skipped: int

    def fetch(self, mode: Mode) -> bytes:
        """Download the raw feed. Must enforce a size cap and an allowed host."""
        ...

    def parse(self, raw: bytes, mode: Mode) -> Iterator[Indicator]:
        """Yield normalized indicators. Invalid rows are skipped and counted, not raised."""
        ...
