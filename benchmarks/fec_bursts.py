"""Delivery under bursty loss, with the parity groups sent interleaved or one after another.

Losses on real one-way links come in clusters: a receiver that falls behind loses every
datagram until it catches up. This script replaces the independent losses of ``fec_sim.py``
with a Gilbert-Elliott channel, a two-state Markov chain: in the good state nothing is lost,
in the bad state everything is. The mean burst length is the mean time spent in the bad
state, and the transition into it is set so that the long-run loss rate is the same as in
the independent case. The chain runs on across rounds, as a link does.

Each trial draws one loss pattern for the whole send and decides the outcome the way the
reassembler does: a frame is missing if it was lost in every round, a group fails when two
or more of its frames are missing, and the transfer needs one manifest copy. A test checks
these decisions against the real reassembler fed with the same patterns. The frame order is
the real chunker's, with interleaving on or off.

Usage::

    python benchmarks/fec_bursts.py --out benchmarks/results

Writes ``fec_bursts.csv`` and ``fec_bursts.svg``.
"""

import argparse
import csv
import math
import random
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from fec_sim import (
    BLOCK_SIZE,
    DEFAULT_SIZE,
    ENVELOPE_BYTES,
    SERIES_DARK,
    SERIES_LIGHT,
    failure_model,
    geometry,
)

from crossfeed.transport import ChunkingOptions, chunk_transfer
from crossfeed.transport.frame import FrameType, decode

LOSS_RATES = (0.005, 0.01, 0.02, 0.05)
BURST_LENGTHS = (10, 40, 80)
ROUNDS = (1, 2, 3)
GROUP_SIZE = 8
DEFAULT_TRIALS = 20000


@dataclass(frozen=True)
class Layout:
    """What each position of a round carries: a group number, or -1 for a manifest copy."""

    groups: tuple[int, ...]

    @property
    def manifests(self) -> frozenset[int]:
        return frozenset(i for i, group in enumerate(self.groups) if group < 0)


def layout(size: int, group_size: int, interleave: bool) -> Layout:
    payload = bytes(size)
    options = ChunkingOptions(block_size=BLOCK_SIZE, group_size=group_size, interleave=interleave)
    groups = []
    for datagram in chunk_transfer(b"e" * ENVELOPE_BYTES, payload, options):
        frame = decode(datagram)
        if frame.type is FrameType.MANIFEST:
            groups.append(-1)
        elif frame.type is FrameType.PARITY:
            groups.append(frame.index)
        else:
            groups.append(frame.index // group_size)
    return Layout(tuple(groups))


def delivered(shape: Layout, lost_by_round: list[set[int]]) -> bool:
    missing = set.intersection(*lost_by_round)
    if shape.manifests <= missing:
        return False
    per_group = Counter(shape.groups[i] for i in missing if shape.groups[i] >= 0)
    return all(count < 2 for count in per_group.values())


def geometric(generator: random.Random, probability: float) -> int:
    """Run length of a state left with ``probability`` per step; at least 1."""
    if probability >= 1:
        return 1
    return int(math.log(1 - generator.random()) / math.log(1 - probability)) + 1


def gilbert_elliott(generator: random.Random, length: int, loss: float, burst: float) -> list[int]:
    """Lost positions in ``length`` steps of a channel with mean loss ``loss`` and mean
    burst length ``burst``, started from its stationary distribution."""
    leave_bad = 1 / burst
    enter_bad = loss * leave_bad / (1 - loss)
    bad = generator.random() < loss
    position, lost = 0, []
    while position < length:
        run = geometric(generator, leave_bad if bad else enter_bad)
        if bad:
            lost.extend(range(position, min(position + run, length)))
        position += run
        bad = not bad
    return lost


def by_round(lost: list[int], per_round: int, rounds: int) -> list[set[int]]:
    split: list[set[int]] = [set() for _ in range(rounds)]
    for position in lost:
        split[position // per_round].add(position % per_round)
    return split


def sweep(size: int, trials: int, seed: int = 1) -> list[dict]:
    rows = []
    shapes = {flag: layout(size, GROUP_SIZE, flag) for flag in (False, True)}
    independent = geometry(size, GROUP_SIZE)
    for loss in LOSS_RATES:
        for burst in BURST_LENGTHS:
            for interleave in (False, True):
                shape = shapes[interleave]
                per_round = len(shape.groups)
                # The same patterns with and without interleaving; simulated loss, not a secret.
                generator = random.Random(f"{seed}:{loss}:{burst}")  # noqa: S311
                failures = Counter()
                for _ in range(trials):
                    lost = by_round(
                        gilbert_elliott(generator, per_round * max(ROUNDS), loss, burst),
                        per_round,
                        max(ROUNDS),
                    )
                    for rounds in ROUNDS:
                        # The first rounds of a longer send are a shorter send.
                        failures[rounds] += not delivered(shape, lost[:rounds])
                for rounds in ROUNDS:
                    count = failures[rounds]
                    rows.append(
                        {
                            "size_bytes": size,
                            "group_size": GROUP_SIZE,
                            "loss_rate": loss,
                            "burst_length": burst,
                            "interleave": interleave,
                            "rounds": rounds,
                            "trials": trials,
                            "failures": count,
                            "failure_rate": count / trials,
                            # One-sided 95 % bound when nothing failed (the rule of three).
                            "failure_upper_95": 1 - 0.05 ** (1 / trials) if count == 0 else "",
                            "failure_independent": failure_model(independent, loss, rounds),
                        }
                    )
    return rows


def write_csv(rows: list[dict], path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: f"{v:.6g}" if isinstance(v, float) else v for k, v in row.items()})


# Chart -----------------------------------------------------------------------------------

REFERENCE = ("#666666", "#9c9c9c")  # independent loss, drawn as a recessive reference


def polylines(points: list[tuple[float, float] | None], attributes: str) -> list[str]:
    """One polyline per run of consecutive points; None breaks the line."""
    runs: list[list[tuple[float, float]]] = [[]]
    for point in points:
        if point is None:
            runs.append([])
        else:
            runs[-1].append(point)
    return [
        f'<polyline class="{attributes}" points="'
        + " ".join(f"{px:.1f},{py:.1f}" for px, py in run)
        + '"/>'
        for run in runs
        if len(run) > 1
    ]


def render_svg(rows: list[dict], path: Path) -> None:
    trials = rows[0]["trials"]
    floor = 10 ** math.floor(math.log10(1 / trials))
    panel_width, panel_height, gap_x, gap_y = 268, 140, 28, 56
    left, top = 64, 112
    width = left + 3 * panel_width + 2 * gap_x + 24
    height = top + 3 * panel_height + 2 * gap_y + 56
    x_low, x_high = math.log10(LOSS_RATES[0]), math.log10(LOSS_RATES[-1])
    y_low, y_high = math.log10(floor), 0.0

    def x(loss: float, column: int) -> float:
        start = left + column * (panel_width + gap_x)
        return start + (math.log10(loss) - x_low) / (x_high - x_low) * panel_width

    def y(failure: float, row: int) -> float:
        value = max(math.log10(max(failure, floor)), y_low)
        start = top + row * (panel_height + gap_y)
        return start + (y_high - value) / (y_high - y_low) * panel_height

    series = [
        ("not interleaved", 0, lambda r: not r["interleave"]),
        ("interleaved", 1, lambda r: r["interleave"]),
    ]
    # Slots 1 and 2 of the categorical palette, then a recessive gray for the reference.
    light = [SERIES_LIGHT[0], SERIES_LIGHT[1], REFERENCE[0]]
    dark = [SERIES_DARK[0], SERIES_DARK[1], REFERENCE[1]]
    style = (
        ".chart{font:12px system-ui,-apple-system,'Segoe UI',sans-serif}"
        ".surface{fill:#ffffff}.ink{fill:#191919}.muted{fill:#666666}"
        ".grid{stroke:#e7e7e7;stroke-width:1}.axis{stroke:#c2c2c2;stroke-width:1}"
        ".ring{stroke:#ffffff}.hollow{fill:#ffffff}"
        + "".join(f".s{i}{{stroke:{c};fill:none}}.f{i}{{fill:{c}}}" for i, c in enumerate(light))
        + "@media (prefers-color-scheme: dark){"
        ".surface{fill:#191919}.ink{fill:#efefef}.muted{fill:#9c9c9c}"
        ".grid{stroke:#303030}.axis{stroke:#474747}.ring{stroke:#191919}.hollow{fill:#191919}"
        + "".join(f".s{i}{{stroke:{c}}}.f{i}{{fill:{c}}}" for i, c in enumerate(dark))
        + "}"
    )
    size = rows[0]["size_bytes"]
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'class="chart" role="img" aria-labelledby="title desc">',
        f"<style>{style}</style>",
        f'<rect class="surface" width="{width}" height="{height}"/>',
        '<title id="title">Bursty loss, with and without interleaving</title>',
        f'<desc id="desc">Simulated failure probability of a {size / 2**20:.1f} MiB transfer in '
        f"groups of {GROUP_SIZE} under Gilbert-Elliott loss, {trials} trials per point; one "
        "row per number of rounds, one column per mean burst length. The CSV next to this "
        "file has every value.</desc>",
        f'<text class="ink" x="{left}" y="24" font-size="15" font-weight="600">'
        "Chance that a transfer is not delivered, under bursty loss</text>",
        f'<text class="muted" x="{left}" y="44">{size / 2**20:.1f} MiB, groups of '
        f"{GROUP_SIZE}, Gilbert-Elliott loss, {trials} simulated transfers per point. "
        "Hollow points on the bottom line: no failure seen. Lines are broken there.</text>",
    ]
    legend = [("not interleaved", 0), ("interleaved", 1), ("independent loss (model)", 2)]
    legend_x = left
    for label, index in legend:
        width_px = 1 if index == 2 else 2
        parts.append(
            f'<line class="s{index}" x1="{legend_x}" y1="66" x2="{legend_x + 18}" y2="66" '
            f'stroke-width="{width_px}"/>'
            f'<text class="muted" x="{legend_x + 24}" y="70">{label}</text>'
        )
        legend_x += 24 + 7 * len(label) + 24

    for row, rounds in enumerate(ROUNDS):
        for column, burst in enumerate(BURST_LENGTHS):
            start = left + column * (panel_width + gap_x)
            panel_top = top + row * (panel_height + gap_y)
            title = f"{rounds} round{'s' if rounds > 1 else ''}, bursts of {burst} on average"
            parts.append(
                f'<text class="ink" x="{start}" y="{panel_top - 10}" font-weight="600">'
                f"{title}</text>"
            )
            for exponent in range(int(y_low), 1):
                level = y(10.0**exponent, row)
                parts.append(
                    f'<line class="grid" x1="{start}" y1="{level:.1f}" '
                    f'x2="{start + panel_width}" y2="{level:.1f}"/>'
                )
                if column == 0 and (exponent % 2 == 0 or exponent == int(y_low)):
                    label = "1" if exponent == 0 else f"1e{exponent}"
                    if exponent == int(y_low):
                        label = "none seen"
                    parts.append(
                        f'<text class="muted" x="{start - 8}" y="{level + 4:.1f}" '
                        f'text-anchor="end">{label}</text>'
                    )
            base = panel_top + panel_height
            parts.append(
                f'<line class="axis" x1="{start}" y1="{base}" x2="{start + panel_width}" '
                f'y2="{base}"/>'
            )
            for loss, anchor in (
                (0.005, "start"),
                (0.01, "middle"),
                (0.02, "middle"),
                (0.05, "end"),
            ):
                parts.append(
                    f'<text class="muted" x="{x(loss, column):.1f}" y="{base + 16}" '
                    f'text-anchor="{anchor}">{loss * 100:g} %</text>'
                )
            panel = [r for r in rows if r["rounds"] == rounds and r["burst_length"] == burst]
            reference = [r for r in panel if not r["interleave"]]
            # The model line stops where it drops below what the simulation can resolve.
            points = [
                (x(r["loss_rate"], column), y(r["failure_independent"], row))
                if r["failure_independent"] >= floor
                else None
                for r in reference
            ]
            parts += polylines(points, 's2" stroke-width="1')
            for label, index, wanted in series:
                chosen = [r for r in panel if wanted(r)]
                points = [
                    (x(r["loss_rate"], column), y(r["failure_rate"] or floor, row)) for r in chosen
                ]
                css = index
                parts += polylines(
                    [p if r["failures"] else None for p, r in zip(points, chosen, strict=True)],
                    f's{css}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round',
                )
                for (px, py), r in zip(points, chosen, strict=True):
                    fill = f"f{css}" if r["failures"] else "hollow"
                    detail = (
                        f"{r['failures']} of {r['trials']} failed"
                        if r["failures"]
                        else f"none of {r['trials']} failed (at most {r['failure_upper_95']:.1g})"
                    )
                    parts.append(
                        f'<circle class="{fill} s{css}" cx="{px:.1f}" cy="{py:.1f}" r="4" '
                        f'stroke-width="2"><title>{label}, {title}, '
                        f"{r['loss_rate'] * 100:g} % loss: {detail}; independent loss "
                        f"{r['failure_independent']:.2g}</title></circle>"
                    )
    parts.append(
        f'<text class="muted" x="{left + (3 * panel_width + 2 * gap_x) / 2}" '
        f'y="{height - 14}" text-anchor="middle">mean datagram loss rate (log scale)</text>'
        f'<text class="muted" transform="translate(16 {top + (3 * panel_height + 2 * gap_y) / 2})'
        ' rotate(-90)" text-anchor="middle">failure probability (log)</text>'
    )
    parts.append("</svg>")
    path.write_text("\n".join(parts) + "\n", encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--size", type=int, default=DEFAULT_SIZE, help="payload bytes")
    parser.add_argument("--trials", type=int, default=DEFAULT_TRIALS)
    parser.add_argument("--out", type=Path, default=Path("benchmarks/results"))
    args = parser.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    rows = sweep(args.size, args.trials)
    write_csv(rows, args.out / "fec_bursts.csv")
    render_svg(rows, args.out / "fec_bursts.svg")
    print(f"{len(rows)} points -> {args.out / 'fec_bursts.csv'}, {args.out / 'fec_bursts.svg'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
