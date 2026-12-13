"""Delivery probability and overhead of XOR parity and repeated rounds, under random loss.

For each loss rate, parity group size and number of rounds, the script reports the chance
that one transfer is reassembled, and what it costs in frames. Two ways:

- **model**: closed form, following what the reassembler does. A block is received if any
  round delivers it. A group is complete when all its data blocks are received, or all but
  one and its parity block; recovery happens whenever a frame of the group arrives, so the
  order across rounds does not matter. The transfer also needs one of the manifest copies
  (three per round). Losses are independent, which real links are not: bursts hurt parity
  more than this predicts; ``fec_bursts.py`` measures how much, with and without interleaving.
- **simulation** (``--trials``): the real chunker and reassembler, with each datagram dropped
  at random. It checks the model against the code; it is slow for large transfers.

Usage::

    python benchmarks/fec_sim.py --out benchmarks/results
    python benchmarks/fec_sim.py --size 65536 --trials 2000 --out benchmarks/results/check

Writes ``fec.csv`` and ``fec.svg`` (failure probability by loss rate, one panel per group
size, one line per number of rounds).
"""

import argparse
import csv
import math
import random
from dataclasses import dataclass
from pathlib import Path

from crossfeed.transport import ChunkingOptions, Reassembler, chunk_transfer, fec

LOSS_RATES = (0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1)
GROUP_SIZES = (4, 8, 16)
ROUNDS = (1, 2, 3, 4, 5)
# A ThreatFox or URLhaus shard snapshot is about 3 MiB gzip-compressed (December 2026).
DEFAULT_SIZE = 3 * 1024 * 1024
BLOCK_SIZE = 1400
HEADER = 44
ENVELOPE_BYTES = 700


@dataclass(frozen=True)
class Geometry:
    blocks: int
    groups: tuple[int, ...]  # data blocks per group
    manifest_copies: int

    @property
    def frames_per_round(self) -> int:
        return self.blocks + len(self.groups) + self.manifest_copies


def geometry(size: int, group_size: int, block_size: int = BLOCK_SIZE) -> Geometry:
    blocks = math.ceil(size / block_size)
    groups = tuple(
        len(fec.group_range(g, group_size, blocks))
        for g in range(fec.group_count(group_size, blocks))
    )
    return Geometry(blocks, groups, ChunkingOptions().manifest_copies)


def failure_model(shape: Geometry, loss: float, rounds: int) -> float:
    """The chance that the transfer is not reassembled after ``rounds`` rounds.

    A group of k data blocks and its parity fails exactly when at least two of its k + 1
    frames never arrived. Summing those terms, instead of subtracting the chance of success
    from 1, keeps failure probabilities far below 1e-16 exact.
    """
    missing = loss**rounds
    received = 1 - missing
    log_delivered = math.log1p(-(loss ** (shape.manifest_copies * rounds)))
    for size in shape.groups:
        frames = size + 1
        failed = sum(
            math.comb(frames, lost) * missing**lost * received ** (frames - lost)
            for lost in range(2, frames + 1)
        )
        log_delivered += math.log1p(-min(failed, 1.0)) if failed < 1 else -math.inf
    return -math.expm1(log_delivered)


def overhead(shape: Geometry, rounds: int, size: int) -> tuple[float, float]:
    """Frames sent per data block, and bytes on the wire per payload byte."""
    frames = rounds * shape.frames_per_round
    wire = rounds * (
        (shape.blocks + len(shape.groups)) * (BLOCK_SIZE + HEADER)
        + shape.manifest_copies * (ENVELOPE_BYTES + HEADER)
    )
    return frames / shape.blocks, wire / size


def delivery_simulated(
    size: int, group_size: int, loss: float, rounds: int, trials: int, seed: int = 1
) -> float:
    generator = random.Random(seed)  # noqa: S311 - simulated loss, not a secret
    payload = generator.randbytes(size)
    options = ChunkingOptions(block_size=BLOCK_SIZE, group_size=group_size)
    frames = chunk_transfer(b"e" * ENVELOPE_BYTES, payload, options)
    delivered = 0
    for _ in range(trials):
        reassembler = Reassembler()
        done = False
        for _ in range(rounds):
            for frame in frames:
                if generator.random() >= loss and reassembler.feed(frame) is not None:
                    done = True
                    break
            if done:
                break
        delivered += done
    return delivered / trials


def sweep(size: int, trials: int) -> list[dict]:
    rows = []
    for group_size in GROUP_SIZES:
        shape = geometry(size, group_size)
        for loss in LOSS_RATES:
            for rounds in ROUNDS:
                frames, wire = overhead(shape, rounds, size)
                row = {
                    "size_bytes": size,
                    "blocks": shape.blocks,
                    "group_size": group_size,
                    "loss_rate": loss,
                    "rounds": rounds,
                    "failure_model": failure_model(shape, loss, rounds),
                    "frames_per_block": round(frames, 4),
                    "wire_bytes_per_payload_byte": round(wire, 4),
                }
                if trials:
                    row["failure_simulated"] = 1 - delivery_simulated(
                        size, group_size, loss, rounds, trials
                    )
                    row["trials"] = trials
                rows.append(row)
    return rows


def write_csv(rows: list[dict], path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: f"{v:.6g}" if isinstance(v, float) else v for k, v in row.items()})


# Chart -----------------------------------------------------------------------------------

# Categorical slots 1-5 of the reference palette, light and dark steps; validated as a set
# for adjacent pairs. Four light steps sit below 3:1 on white, so every line also carries
# markers and the CSV is the table view.
SERIES_LIGHT = ("#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac")
SERIES_DARK = ("#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b")
FLOOR = 1e-12  # failure probabilities below this are drawn on the floor line


def render_svg(rows: list[dict], path: Path) -> None:
    width, height = 960, 380
    left, top, panel_width, panel_height, gap = 64, 106, 268, 220, 28
    x_low, x_high = math.log10(LOSS_RATES[0]), math.log10(LOSS_RATES[-1])
    y_low, y_high = math.log10(FLOOR), 0.0

    def x(loss: float, panel: int) -> float:
        start = left + panel * (panel_width + gap)
        return start + (math.log10(loss) - x_low) / (x_high - x_low) * panel_width

    def y(failure: float) -> float:
        value = max(math.log10(max(failure, FLOOR)), y_low)
        return top + (y_high - value) / (y_high - y_low) * panel_height

    styles = [
        ".chart{font:12px system-ui,-apple-system,'Segoe UI',sans-serif}",
        ".surface{fill:#ffffff}.ink{fill:#191919}.muted{fill:#666666}",
        ".grid{stroke:#e7e7e7;stroke-width:1}.axis{stroke:#c2c2c2;stroke-width:1}",
        ".ring{stroke:#ffffff}",
    ]
    dark = [
        ".surface{fill:#191919}.ink{fill:#efefef}.muted{fill:#9c9c9c}",
        ".grid{stroke:#303030}.axis{stroke:#474747}.ring{stroke:#191919}",
    ]
    for index, (light_hex, dark_hex) in enumerate(zip(SERIES_LIGHT, SERIES_DARK, strict=True)):
        # Lines take the stroke, markers the fill: CSS would override a fill attribute.
        styles.append(f".s{index}{{stroke:{light_hex};fill:none}}.f{index}{{fill:{light_hex}}}")
        dark.append(f".s{index}{{stroke:{dark_hex}}}.f{index}{{fill:{dark_hex}}}")
    style = "".join(styles) + "@media (prefers-color-scheme: dark){" + "".join(dark) + "}"

    size = rows[0]["size_bytes"]
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'class="chart" role="img" aria-labelledby="title desc">',
        f"<style>{style}</style>",
        f'<rect class="surface" width="{width}" height="{height}"/>',
        '<title id="title">Chance that a transfer is not delivered</title>',
        f'<desc id="desc">Model for a {size / 2**20:.1f} MiB payload in {BLOCK_SIZE}-byte '
        "blocks under independent loss; one panel per parity group size, one line per number "
        "of rounds. The CSV next to this file has every value.</desc>",
        f'<text class="ink" x="{left}" y="24" font-size="15" font-weight="600">'
        "Chance that a transfer is not delivered</text>",
        f'<text class="muted" x="{left}" y="44">{size / 2**20:.1f} MiB payload, '
        f"{rows[0]['blocks']} blocks of {BLOCK_SIZE} bytes, independent loss (model). "
        f"Below 1e-12 is drawn on the bottom line.</text>",
    ]
    # Legend, one row above the panels.
    legend_x = left
    for index, rounds in enumerate(ROUNDS):
        label = f"{rounds} round{'s' if rounds > 1 else ''}"
        parts.append(
            f'<line class="s{index}" x1="{legend_x}" y1="62" x2="{legend_x + 18}" y2="62" '
            'stroke-width="2"/>'
            f'<circle class="f{index} ring" cx="{legend_x + 9}" cy="62" r="4" stroke-width="2"/>'
            f'<text class="muted" x="{legend_x + 24}" y="66">{label}</text>'
        )
        legend_x += 92

    for panel, group_size in enumerate(GROUP_SIZES):
        start = left + panel * (panel_width + gap)
        frames = next(r["frames_per_block"] for r in rows if r["group_size"] == group_size)
        parts.append(
            f'<text class="ink" x="{start}" y="{top - 8}" font-weight="600">'
            f"groups of {group_size}</text>"
            f'<text class="muted" x="{start + panel_width}" y="{top - 8}" text-anchor="end">'
            f"{frames:.3f} frames per block per round</text>"
        )
        for exponent in range(int(y_low), 1, 3):
            level = y(10.0**exponent)
            parts.append(
                f'<line class="grid" x1="{start}" y1="{level:.1f}" '
                f'x2="{start + panel_width}" y2="{level:.1f}"/>'
            )
            if panel == 0:
                label = "1" if exponent == 0 else f"1e{exponent}"
                parts.append(
                    f'<text class="muted" x="{start - 8}" y="{level + 4:.1f}" '
                    f'text-anchor="end">{label}</text>'
                )
        parts.append(
            f'<line class="axis" x1="{start}" y1="{top + panel_height}" '
            f'x2="{start + panel_width}" y2="{top + panel_height}"/>'
        )
        # The outer ticks are anchored inward so that neighbouring panels' labels never meet.
        for loss, anchor in ((0.001, "start"), (0.01, "middle"), (0.1, "end")):
            parts.append(
                f'<text class="muted" x="{x(loss, panel):.1f}" y="{top + panel_height + 18}" '
                f'text-anchor="{anchor}">{loss * 100:g} %</text>'
            )
        for index, rounds in enumerate(ROUNDS):
            series = [r for r in rows if r["group_size"] == group_size and r["rounds"] == rounds]
            points = [(x(r["loss_rate"], panel), y(r["failure_model"])) for r in series]
            path_data = " ".join(f"{px:.1f},{py:.1f}" for px, py in points)
            parts.append(
                f'<polyline class="s{index}" points="{path_data}" stroke-width="2" '
                'stroke-linejoin="round" stroke-linecap="round"/>'
            )
            for (px, py), r in zip(points, series, strict=True):
                failure = r["failure_model"]
                parts.append(
                    f'<circle class="f{index} ring" cx="{px:.1f}" cy="{py:.1f}" r="4" '
                    f'stroke-width="2"><title>groups of {group_size}, {rounds} round(s), '
                    f"{r['loss_rate'] * 100:g} % loss: delivered with probability "
                    f"{1 - failure:.6g} (failure {failure:.3g})</title></circle>"
                )
    middle = left + (3 * panel_width + 2 * gap) / 2
    parts.append(
        f'<text class="muted" x="{middle}" y="{top + panel_height + 44}" '
        'text-anchor="middle">datagram loss rate (log scale)</text>'
        f'<text class="muted" transform="translate(16 {top + panel_height / 2}) rotate(-90)" '
        'text-anchor="middle">failure probability (log)</text>'
    )
    parts.append("</svg>")
    path.write_text("\n".join(parts) + "\n", encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--size", type=int, default=DEFAULT_SIZE, help="payload bytes")
    parser.add_argument("--trials", type=int, default=0, help="simulated transfers per point")
    parser.add_argument("--out", type=Path, default=Path("benchmarks/results"))
    args = parser.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    rows = sweep(args.size, args.trials)
    write_csv(rows, args.out / "fec.csv")
    render_svg(rows, args.out / "fec.svg")
    print(f"{len(rows)} points -> {args.out / 'fec.csv'}, {args.out / 'fec.svg'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
