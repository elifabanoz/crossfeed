"""The benchmark's model against the real chunker and reassembler."""

import csv
import importlib.util
import math
from pathlib import Path

import pytest

PATH = Path(__file__).parent.parent / "benchmarks" / "fec_sim.py"
spec = importlib.util.spec_from_file_location("fec_sim", PATH)
fec_sim = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fec_sim)


def binomial_tail(trials, probability, observed):
    """Two-sided chance of a count at least as far from the mean as ``observed``."""
    mean = trials * probability
    distance = abs(observed - mean)
    total = 0.0
    for count in range(trials + 1):
        if abs(count - mean) >= distance - 1e-9:
            total += (
                math.comb(trials, count)
                * probability**count
                * (1 - probability) ** (trials - count)
            )
    return total


@pytest.mark.parametrize(
    ("group_size", "loss", "rounds"), [(4, 0.15, 1), (4, 0.3, 2), (8, 0.2, 2), (8, 0.4, 3)]
)
def test_model_matches_the_code(group_size, loss, rounds):
    size = 12 * fec_sim.BLOCK_SIZE  # three groups of four, or one and a half of eight
    shape = fec_sim.geometry(size, group_size)
    expected = 1 - fec_sim.failure_model(shape, loss, rounds)
    trials = 400
    delivered = round(fec_sim.delivery_simulated(size, group_size, loss, rounds, trials) * trials)
    assert binomial_tail(trials, expected, delivered) > 0.001, (expected, delivered / trials)


def test_geometry_and_overhead():
    shape = fec_sim.geometry(10 * fec_sim.BLOCK_SIZE + 1, 4)
    assert (shape.blocks, shape.groups, shape.manifest_copies) == (11, (4, 4, 3), 3)
    frames, wire = fec_sim.overhead(shape, 2, 10 * fec_sim.BLOCK_SIZE + 1)
    assert frames == pytest.approx(2 * (11 + 3 + 3) / 11)
    assert wire > frames  # headers and the envelope cost bytes on top of frames


def test_failure_stays_exact_far_below_double_precision():
    shape = fec_sim.geometry(fec_sim.DEFAULT_SIZE, 8)
    # Each group fails with about 36 * 1e-18; no subtraction from 1 could show it.
    failure = fec_sim.failure_model(shape, 0.001, 3)
    assert failure == pytest.approx(len(shape.groups) * 36 * 1e-18, rel=1e-3)


def test_command_writes_the_table_and_the_chart(tmp_path):
    assert fec_sim.main(["--size", str(4 * fec_sim.BLOCK_SIZE), "--out", str(tmp_path)]) == 0
    rows = list(csv.DictReader((tmp_path / "fec.csv").open()))
    assert len(rows) == len(fec_sim.LOSS_RATES) * len(fec_sim.GROUP_SIZES) * len(fec_sim.ROUNDS)
    chart = (tmp_path / "fec.svg").read_text()
    assert chart.startswith("<svg") and chart.count("<polyline") == 15
    assert "prefers-color-scheme: dark" in chart
