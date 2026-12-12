"""Streams: one per source and shard (ADR 7).

A source's indicators are spread over ``shards`` streams by their STIX id, so a snapshot of
one stream stays well below the receiver's decoding limit however large the feed grows. Each
stream is numbered, snapshotted and closed on its own; receivers join the streams back
together.
"""

import hashlib
import re
from dataclasses import dataclass

MAX_SHARDS = 256
# Leaves room for "." and three shard digits inside the manifest's 64-character stream name.
SOURCE_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,59}$")


def shard_of(object_id: str, shards: int) -> int:
    """The first eight bytes of SHA-256 over the id, as a big-endian number, modulo shards."""
    digest = hashlib.sha256(object_id.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % shards


@dataclass(frozen=True, order=True)
class Stream:
    source: str
    shard: int
    shards: int

    @property
    def name(self) -> str:
        return stream_name(self.source, self.shard)


def stream_name(source: str, shard: int) -> str:
    return f"{source}.{shard:02d}"
