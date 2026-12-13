"""The snapshot interval analysis: its arithmetic, and a run on a small log."""

import csv
import json
import math
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "benchmarks"))
import fec_bursts  # noqa: E402
import snapshot_tradeoff as tradeoff  # noqa: E402

BURSTS_CSV = Path(__file__).parent.parent / "benchmarks" / "results" / "fec_bursts.csv"


def rates(**changes):
    values = {
        "name": "threatfox",
        "shards": 4,
        "read_seconds": 3600,
        "observed_seconds": 36000,
        "reads": 1,
        "changes_per_second": 40 / 3600,
        "bytes_per_object": 80.0,
        "snapshot_bytes": 3_000_000.0,
    }
    return tradeoff.SourceRates(**(values | changes))


def test_a_stream_sends_a_delta_after_each_read_that_touches_it():
    busy = rates()  # 10 changes per stream and read: nearly every read sends
    per_day, size = tradeoff.delta_payload(busy)
    assert per_day == pytest.approx(24 * -math.expm1(-10))
    assert size == pytest.approx(tradeoff.identity_bytes("threatfox") + 80 * 10 / -math.expm1(-10))

    quiet = rates(changes_per_second=0.4 / 3600)  # a tenth of a change per stream and read
    per_day, size = tradeoff.delta_payload(quiet)
    assert per_day == pytest.approx(24 * -math.expm1(-0.1))
    # A delta that is sent carries at least one object.
    assert size > tradeoff.identity_bytes("threatfox") + 80


def test_a_lost_delta_keeps_the_stream_wrong_until_after_the_next_snapshot():
    interval, read, settle = 6 * 3600, 3600, 900
    assert tradeoff.stale_seconds(interval, read, 0.0, settle) == 0
    # The first delta of the interval is lost for certain: wrong for the whole interval.
    assert tradeoff.stale_seconds(interval, read, 1.0, settle) == interval + settle
    rare = tradeoff.stale_seconds(interval, read, 1e-6, settle)
    # Rare losses fall anywhere in the interval: half of it on average, six chances.
    assert rare == pytest.approx(6e-6 * (interval / 2 + read / 2 + settle), rel=1e-3)


def simulated(size, loss, burst, rounds, carried, trials, seed=3):
    """Monte Carlo with the burst benchmark's channel and the reassembler's decisions."""
    shape = fec_bursts.layout(size, 8, True)
    frames = len(shape.groups)
    generator = random.Random(seed)
    failed = 0
    for _ in range(trials):
        if carried:
            lost = fec_bursts.by_round(
                fec_bursts.gilbert_elliott(generator, frames * rounds, loss, burst), frames, rounds
            )
        else:
            lost = [
                set(fec_bursts.gilbert_elliott(generator, frames, loss, burst))
                for _ in range(rounds)
            ]
        failed += not fec_bursts.delivered(shape, lost)
    return failed / trials


@pytest.mark.parametrize("carried", [False, True])
@pytest.mark.parametrize("blocks", [1, 3])
def test_exact_delta_loss_agrees_with_simulation(blocks, carried):
    # A harsh channel, so that failures are common enough to count.
    size, loss, burst, rounds, trials = blocks * 1400 - 100, 0.3, 4, 2, 4000
    exact = tradeoff.delta_failure(size, loss, burst, rounds, carried)
    observed = simulated(size, loss, burst, rounds, carried, trials)
    spread = math.sqrt(exact * (1 - exact) / trials)
    assert abs(observed - exact) < 4 * spread


def test_union_bound_is_an_upper_bound_and_loose_under_bursts(monkeypatch):
    size = 3 * 1400 - 100
    values = {}
    for burst in (1.0001, 10):  # nearly independent loss, then bursts
        exact = tradeoff.delta_failure(size, 0.01, burst, 3, False)
        monkeypatch.setattr(tradeoff, "EXACT_FRAMES", 0)
        assert not tradeoff.is_exact(size)
        values[burst] = (exact, tradeoff.delta_failure(size, 0.01, burst, 3, False))
        monkeypatch.undo()
    exact, bound = values[1.0001]
    assert exact <= bound < 1.001 * exact
    exact, bound = values[10]
    assert bound > 2 * exact  # one burst breaks several pairs of a group at once


def test_bursts_that_outlast_a_round_take_every_round_of_a_small_delta():
    independent = tradeoff.delta_failure(1000, 0.05, 80, 3, False)
    carried = tradeoff.delta_failure(1000, 0.05, 80, 3, True)
    assert carried > 100 * independent


def log_line(source, at, interval, objects, delta_bytes, shards, snapshot_bytes):
    return {
        "at": at,
        "source": source,
        "shards": shards,
        "interval_seconds": interval,
        "delta": {"objects": objects, "transfers": shards, "bytes": delta_bytes},
        "snapshot": {"transfers": shards, "bytes": snapshot_bytes},
    }


def test_run_on_a_small_log(tmp_path, capsys):
    lines = [
        log_line("threatfox", "2026-12-12T13:09:23.000Z", None, 100, 9000, 2, 40_000),
        log_line("threatfox", "2026-12-12T22:44:13.000Z", 34490, 400, 33000, 2, 40_000),
        log_line("urlhaus", "2026-12-12T22:44:49.000Z", 34442, 300, 25000, 2, 30_000),
        log_line("other", "2026-12-12T22:45:00.000Z", 900, 1, 100, 1, 100),
    ]
    log = tmp_path / "delta-log.jsonl"
    log.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    out = tmp_path / "results"
    assert tradeoff.main(["--log", str(log), "--out", str(out)]) == 0

    with (out / "snapshot_tradeoff.csv").open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    intervals = tradeoff.INTERVALS_HOURS
    channels = len(tradeoff.LOSS_RATES) * len(tradeoff.BURST_LENGTHS)
    assert len(rows) == len(tradeoff.ROUND_MODELS) * len(intervals) * channels
    assert {row["streams"] for row in rows} == {"4"}  # the other source is not counted
    first = {
        int(r["interval_hours"]): r
        for r in rows
        if (r["round_model"], r["loss_rate"], r["burst_length"]) == ("independent", "0.01", "10")
    }
    cost = [int(first[h]["wire_bytes_per_day"]) for h in intervals]
    worst = [int(first[h]["worst_case_recovery_seconds"]) for h in intervals]
    assert cost == sorted(cost, reverse=True)
    assert worst == sorted(worst)
    assert worst[0] > 3600
    # The same channel loses more deltas when bursts span rounds.
    carried = {
        int(r["interval_hours"]): r
        for r in rows
        if (r["round_model"], r["loss_rate"], r["burst_length"]) == ("carried", "0.01", "10")
    }
    assert float(carried[6]["deltas_lost_per_day"]) > float(first[6]["deltas_lost_per_day"])
    svg = (out / "snapshot_tradeoff.svg").read_text(encoding="utf-8")
    assert svg.startswith("<svg") and "every 24 h" in svg
    assert "threatfox: 2 streams" in capsys.readouterr().out


def test_a_log_without_two_full_reads_is_refused(tmp_path):
    log = tmp_path / "delta-log.jsonl"
    lines = [
        log_line("threatfox", "2026-12-12T13:09:23.000Z", None, 100, 9000, 1, 40_000),
        log_line("urlhaus", "2026-12-12T13:10:00.000Z", None, 100, 9000, 1, 40_000),
    ]
    log.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    with pytest.raises(SystemExit, match="two full reads"):
        tradeoff.main(["--log", str(log), "--out", str(tmp_path)])


def test_snapshot_loss_is_read_from_the_burst_results():
    failures = tradeoff.snapshot_failures(BURSTS_CSV, rounds=3)
    assert set(failures) == {
        (loss, float(burst)) for loss in tradeoff.LOSS_RATES for burst in tradeoff.BURST_LENGTHS
    }
    chance, bound = failures[0.05, 10.0]
    assert (chance, bound) == (pytest.approx(2e-4), False)
    assert failures[0.01, 10.0][1] is True  # none seen: the rule-of-three bound
