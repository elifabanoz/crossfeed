"""Where verified transfers go on the high side.

Sinks are applied in order and must be idempotent: the receiver commits its stream position
only after every sink succeeded, so after a crash the same transfer may be applied again.
A sink that publishes a view also offers ``republish()``, which the receiver calls when the
allow list changed.
"""

import logging
from pathlib import Path
from typing import Any, Protocol

from crossfeed.contract import Kind, Manifest
from crossfeed.contract.canonical import canonical_json
from crossfeed.high.allowlist import AllowList
from crossfeed.statefile import write_atomic
from crossfeed.stix import IndicatorType
from crossfeed.stix.normalize import is_passive, sha256_from_pattern

log = logging.getLogger(__name__)


class Sink(Protocol):
    def apply(self, manifest: Manifest, bundle: dict[str, Any]) -> None: ...


class ArchiveSink:
    """Keeps every applied bundle on disk, one file per transfer.

    This is the source of truth the TAXII server reads from; rebuilding any other view
    means replaying the archive from the latest snapshot onward.
    """

    def __init__(self, root: Path) -> None:
        self.root = root

    def path_for(self, manifest: Manifest) -> Path:
        name = f"{manifest.sequence:012d}-{manifest.kind}.json"
        return self.root / manifest.stream / f"{manifest.epoch:06d}" / name

    def apply(self, manifest: Manifest, bundle: dict[str, Any]) -> None:
        write_atomic(self.path_for(manifest), canonical_json(bundle) + b"\n")


class HashListSink:
    """Maintains a plain SHA-256 list, one lowercase hex digest per line.

    The format matches the local hash list EASS already reads, so a scanner on the protected
    network gets reputation data without any connection to the outside.

    Each stream keeps its own set in ``<list>.d/<stream>.txt``, and the list is the union of
    those sets. A snapshot replaces only its own stream's set, so one source or shard can be
    refreshed, or closed with an empty snapshot, without touching what the others reported.

    An indicator leaves its stream's set when it is passive: revoked, or expired by a
    valid_until that is not later than its own modified. The receiver's clock plays no part.
    The stream sets hold what the streams reported; values on the allow list are left out
    only of the published list, so taking one off the list restores it at once.
    """

    def __init__(self, path: Path, allow_list: AllowList | None = None) -> None:
        self.path = path
        self.streams = path.with_suffix(".d")
        self.allow_list = allow_list

    def stream_path(self, stream: str) -> Path:
        # The stream name comes from a verified manifest and matches the schema's pattern,
        # which allows no path separators.
        return self.streams / f"{stream}.txt"

    def current(self, stream: str | None = None) -> set[str]:
        """The published list, or one stream's set."""
        return read_hashes(self.path if stream is None else self.stream_path(stream))

    def apply(self, manifest: Manifest, bundle: dict[str, Any]) -> None:
        active, passive = set(), set()
        for obj in bundle.get("objects", []):
            if obj.get("type") != "indicator":
                continue
            digest = sha256_from_pattern(obj.get("pattern", ""))
            if digest is None:
                continue
            try:
                (passive if is_passive(obj) else active).add(digest)
            except ValueError as error:
                log.warning("indicator %s ignored: %s", str(obj.get("id"))[:64], error)
        stream = manifest.stream
        hashes = active if manifest.kind is Kind.SNAPSHOT else self.current(stream) | active
        # One value can arrive twice in a bundle: the passive last version of an old id and
        # an active new generation. The set holds values, so the active one wins.
        hashes -= passive - active
        path = self.stream_path(stream)
        if hashes:
            write_hashes(path, hashes)
        else:
            path.unlink(missing_ok=True)
        self.republish()

    def republish(self) -> None:
        union: set[str] = set()
        for part in sorted(self.streams.glob("*.txt")):
            union |= read_hashes(part)
        if self.allow_list is not None:
            cleared = union & self.allow_list.values(IndicatorType.SHA256)
            if cleared:
                log.info("%d hashes left out of %s by the allow list", len(cleared), self.path)
            union -= cleared
        write_hashes(self.path, union)


def read_hashes(path: Path) -> set[str]:
    if not path.exists():
        return set()
    return {line.strip() for line in path.read_text("utf-8").splitlines() if line.strip()}


def write_hashes(path: Path, hashes: set[str]) -> None:
    write_atomic(path, "".join(f"{h}\n" for h in sorted(hashes)).encode("ascii"))
