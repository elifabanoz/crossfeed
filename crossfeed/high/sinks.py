"""Where verified transfers go on the high side.

Sinks are applied in order and must be idempotent: the receiver commits its stream position
only after every sink succeeded, so after a crash the same transfer may be applied again.
"""

import logging
from pathlib import Path
from typing import Any, Protocol

from crossfeed.contract import Kind, Manifest
from crossfeed.contract.canonical import canonical_json
from crossfeed.statefile import write_atomic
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

    An indicator leaves the list when it is passive: revoked, or expired by a valid_until
    that is not later than its own modified. The receiver's clock plays no part.
    """

    def __init__(self, path: Path) -> None:
        self.path = path

    def current(self) -> set[str]:
        if not self.path.exists():
            return set()
        return {line.strip() for line in self.path.read_text("utf-8").splitlines() if line.strip()}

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
        hashes = active if manifest.kind is Kind.SNAPSHOT else (self.current() | active)
        # One value can arrive twice in a bundle: the passive last version of an old id and
        # an active new generation. The list holds values, so the active one wins.
        hashes -= passive - active
        write_atomic(self.path, "".join(f"{h}\n" for h in sorted(hashes)).encode("ascii"))
