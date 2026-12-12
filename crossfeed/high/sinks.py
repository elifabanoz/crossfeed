"""Where verified transfers go on the high side.

Sinks are applied in order and must be idempotent: the receiver commits its stream position
only after every sink succeeded, so after a crash the same transfer may be applied again.
"""

from pathlib import Path
from typing import Any, Protocol

from crossfeed.contract import Kind, Manifest
from crossfeed.contract.canonical import canonical_json
from crossfeed.statefile import write_atomic
from crossfeed.stix.normalize import sha256_from_pattern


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
    """

    def __init__(self, path: Path) -> None:
        self.path = path

    def current(self) -> set[str]:
        if not self.path.exists():
            return set()
        return {line.strip() for line in self.path.read_text("utf-8").splitlines() if line.strip()}

    def apply(self, manifest: Manifest, bundle: dict[str, Any]) -> None:
        active, revoked = set(), set()
        for obj in bundle.get("objects", []):
            if obj.get("type") != "indicator":
                continue
            digest = sha256_from_pattern(obj.get("pattern", ""))
            if digest is None:
                continue
            (revoked if obj.get("revoked") else active).add(digest)
        hashes = active if manifest.kind is Kind.SNAPSHOT else (self.current() | active)
        hashes -= revoked
        write_atomic(self.path, "".join(f"{h}\n" for h in sorted(hashes)).encode("ascii"))
