"""Ordering rules for transfers within a stream.

The receiver keeps one position per stream: the (epoch, sequence) of the last transfer it
applied. Every incoming transfer is classified against that position. The rules are pure
functions so that they can be tested exhaustively and reused by any receiver.

    snapshot  newer position              -> APPLY   (replaces state, may enter a new epoch)
    snapshot  same position               -> DUPLICATE
    snapshot  older position              -> STALE
    delta     no state yet                -> GAP     (wait for a snapshot)
    delta     same epoch, sequence = n+1  -> APPLY
    delta     same epoch, sequence = n    -> DUPLICATE
    delta     same epoch, sequence < n    -> STALE
    delta     same epoch, sequence > n+1  -> GAP     (buffer until the missing ones arrive)
    delta     newer epoch                 -> GAP     (only a snapshot can open an epoch)
    delta     older epoch                 -> STALE
"""

from dataclasses import dataclass
from enum import StrEnum

from crossfeed.contract.manifest import Kind, Manifest


class Verdict(StrEnum):
    APPLY = "apply"
    DUPLICATE = "duplicate"
    STALE = "stale"
    GAP = "gap"


@dataclass(frozen=True, order=True)
class Position:
    epoch: int
    sequence: int


def classify(current: Position | None, manifest: Manifest) -> Verdict:
    incoming = Position(manifest.epoch, manifest.sequence)
    if manifest.kind is Kind.SNAPSHOT:
        if current is None or incoming > current:
            return Verdict.APPLY
        return Verdict.DUPLICATE if incoming == current else Verdict.STALE

    if current is None or incoming.epoch > current.epoch:
        return Verdict.GAP
    if incoming.epoch < current.epoch:
        return Verdict.STALE
    if incoming.sequence == current.sequence + 1:
        return Verdict.APPLY
    if incoming.sequence == current.sequence:
        return Verdict.DUPLICATE
    if incoming.sequence < current.sequence:
        return Verdict.STALE
    return Verdict.GAP
