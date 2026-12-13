"""The burst simulation's decisions against the real chunker and reassembler."""

import csv
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "benchmarks"))
import fec_bursts  # noqa: E402

from crossfeed.transport import ChunkingOptions, Reassembler, chunk_transfer  # noqa: E402


@pytest.mark.parametrize("interleave", [False, True])
def test_decisions_match_the_reassembler(interleave):
    size, group_size, rounds = 30 * fec_bursts.BLOCK_SIZE + 17, 4, 2
    options = ChunkingOptions(group_size=group_size, interleave=interleave)
    frames = chunk_transfer(b"e" * fec_bursts.ENVELOPE_BYTES, bytes(size), options)
    shape = fec_bursts.layout(size, group_size, interleave)
    assert len(shape.groups) == len(frames)
    generator = random.Random(5)
    outcomes = set()
    for _ in range(300):
        lost = fec_bursts.by_round(
            fec_bursts.gilbert_elliott(generator, len(frames) * rounds, 0.15, 6),
            len(frames),
            rounds,
        )
        reassembler = Reassembler()
        real = any(
            reassembler.feed(frame) is not None
            for round_lost in lost
            for position, frame in enumerate(frames)
            if position not in round_lost
        )
        expected = fec_bursts.delivered(shape, lost)
        assert real == expected
        outcomes.add(real)
    assert outcomes == {True, False}  # both outcomes were exercised


def test_the_channel_keeps_its_mean_loss_and_burst_length():
    generator = random.Random(3)
    length = 400_000
    lost = fec_bursts.gilbert_elliott(generator, length, 0.02, 40)
    bursts = 1 + sum(1 for a, b in zip(lost, lost[1:], strict=False) if b != a + 1)
    assert len(lost) / length == pytest.approx(0.02, rel=0.15)
    assert len(lost) / bursts == pytest.approx(40, rel=0.15)


def test_command_writes_the_table_and_the_chart(tmp_path):
    size = 24 * fec_bursts.BLOCK_SIZE
    assert fec_bursts.main(["--size", str(size), "--trials", "20", "--out", str(tmp_path)]) == 0
    rows = list(csv.DictReader((tmp_path / "fec_bursts.csv").open()))
    expected = len(fec_bursts.LOSS_RATES) * len(fec_bursts.BURST_LENGTHS) * 2 * 3
    assert len(rows) == expected
    chart = (tmp_path / "fec_bursts.svg").read_text()
    assert "<polyline" in chart and chart.count("<circle") == 9 * 2 * len(fec_bursts.LOSS_RATES)
