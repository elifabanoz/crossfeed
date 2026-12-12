from dataclasses import replace

import pytest

from crossfeed.contract import Kind, Position, Verdict, classify


@pytest.fixture
def manifest(snapshot_transfer):
    def build(kind, epoch, sequence):
        return replace(snapshot_transfer.manifest, kind=Kind(kind), epoch=epoch, sequence=sequence)

    return build


@pytest.mark.parametrize(
    ("current", "kind", "epoch", "sequence", "expected"),
    [
        (None, "snapshot", 1, 1, Verdict.APPLY),
        (None, "delta", 1, 2, Verdict.GAP),
        ((1, 5), "snapshot", 1, 9, Verdict.APPLY),
        ((1, 5), "snapshot", 2, 1, Verdict.APPLY),
        ((1, 5), "snapshot", 1, 5, Verdict.DUPLICATE),
        ((1, 5), "snapshot", 1, 3, Verdict.STALE),
        ((2, 1), "snapshot", 1, 9, Verdict.STALE),
        ((1, 5), "delta", 1, 6, Verdict.APPLY),
        ((1, 5), "delta", 1, 5, Verdict.DUPLICATE),
        ((1, 5), "delta", 1, 4, Verdict.STALE),
        ((1, 5), "delta", 1, 8, Verdict.GAP),
        ((1, 5), "delta", 2, 2, Verdict.GAP),
        ((2, 5), "delta", 1, 6, Verdict.STALE),
    ],
)
def test_classification_table(manifest, current, kind, epoch, sequence, expected):
    position = Position(*current) if current else None
    assert classify(position, manifest(kind, epoch, sequence)) is expected
