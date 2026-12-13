"""Transfers that arrived ahead of a gap, kept on disk until the gap closes.

A delta can only be applied right after its predecessor. One that arrives early waits here,
as the envelope and payload bytes that came over the link, and is verified again when its
turn comes: nothing read back from disk is trusted more than what came off the wire.

Layout: ``<root>/<stream>/<epoch>-<sequence>.envelope`` and ``.payload``. The payload is
written first and the envelope last, so an entry without its envelope is incomplete and is
removed on start. The spool is a cache: losing it costs only the wait for the stream's next
snapshot, so it is written without fsync.

Bounded twice: per stream by count, keeping the oldest positions because they are the ones
that unblock progress, and in total by bytes, taking from the stream that holds the most.
"""

import logging
import re
from dataclasses import dataclass
from pathlib import Path

from crossfeed.contract import Manifest, Position
from crossfeed.statefile import write_atomic

log = logging.getLogger(__name__)

ENTRY = re.compile(r"^(\d{6})-(\d{12})\.envelope$")


@dataclass(frozen=True)
class Spooled:
    envelope: bytes
    payload: bytes


class PendingSpool:
    def __init__(
        self, root: Path, max_per_stream: int = 256, max_bytes: int = 1024 * 1024 * 1024
    ) -> None:
        self.root = root
        self.max_per_stream = max_per_stream
        self.max_bytes = max_bytes
        self.sizes: dict[str, dict[Position, int]] = {}
        self._load()

    def _load(self) -> None:
        if not self.root.is_dir():
            return
        for directory in sorted(p for p in self.root.iterdir() if p.is_dir()):
            stream = directory.name
            for path in directory.iterdir():
                match = ENTRY.match(path.name)
                if match is None:
                    if not (path.suffix == ".payload" and path.with_suffix(".envelope").exists()):
                        path.unlink()  # an interrupted write
                    continue
                payload = path.with_suffix(".payload")
                if not payload.exists():
                    path.unlink()
                    continue
                position = Position(int(match.group(1)), int(match.group(2)))
                size = path.stat().st_size + payload.stat().st_size
                self.sizes.setdefault(stream, {})[position] = size
        if self.total:
            log.info("%d pending transfers restored from %s", self.count, self.root)

    @property
    def total(self) -> int:
        return sum(sum(entries.values()) for entries in self.sizes.values())

    @property
    def count(self) -> int:
        return sum(len(entries) for entries in self.sizes.values())

    def positions(self, stream: str) -> list[Position]:
        return sorted(self.sizes.get(stream, {}))

    def streams(self) -> list[str]:
        return sorted(stream for stream, entries in self.sizes.items() if entries)

    def _paths(self, stream: str, position: Position) -> tuple[Path, Path]:
        # Stream names come from verified manifests and cannot contain path separators.
        stem = self.root / stream / f"{position.epoch:06d}-{position.sequence:012d}"
        return stem.with_suffix(".envelope"), stem.with_suffix(".payload")

    def put(self, manifest: Manifest, envelope: bytes, payload: bytes) -> bool:
        """Keep a transfer; False if the limits leave no room for it."""
        size = len(envelope) + len(payload)
        if size > self.max_bytes:
            log.warning("%s: transfer of %d bytes is larger than the spool", manifest.stream, size)
            return False
        position = Position(manifest.epoch, manifest.sequence)
        stream = manifest.stream
        if position in self.sizes.get(stream, {}):
            return True
        envelope_path, payload_path = self._paths(stream, position)
        write_atomic(payload_path, payload, durable=False)
        write_atomic(envelope_path, envelope, durable=False)
        self.sizes.setdefault(stream, {})[position] = size
        entries = self.sizes[stream]
        while len(entries) > self.max_per_stream:
            self.remove(stream, max(entries))
        while self.total > self.max_bytes:
            fullest = max(self.sizes, key=lambda name: (sum(self.sizes[name].values()), name))
            self.remove(fullest, max(self.sizes[fullest]))
        return position in self.sizes.get(stream, {})

    def take(self, stream: str, position: Position) -> Spooled | None:
        """Read and remove one entry."""
        if position not in self.sizes.get(stream, {}):
            return None
        envelope_path, payload_path = self._paths(stream, position)
        try:
            entry = Spooled(envelope_path.read_bytes(), payload_path.read_bytes())
        except OSError as error:
            log.warning("pending %s %s unreadable: %s", stream, position, error)
            entry = None
        self.remove(stream, position)
        return entry

    def remove(self, stream: str, position: Position) -> None:
        self.sizes.get(stream, {}).pop(position, None)
        for path in self._paths(stream, position):
            path.unlink(missing_ok=True)

    def discard_up_to(self, stream: str, position: Position) -> None:
        """Drop what an applied position has made stale: anything at or before it, and
        anything from an older epoch."""
        for held in self.positions(stream):
            if held <= position or held.epoch < position.epoch:
                self.remove(stream, held)
