"""Snapshot interval against bytes on the link and time to recover from a lost delta.

A lost delta cannot be repaired from the far side: the stream stops at the gap, later deltas
wait in the receiver's spool, and the stream is right again only when its next snapshot
arrives. A shorter snapshot interval shortens that wait and costs a snapshot of every stream
more often. This script puts numbers on both sides, for snapshot intervals of 1, 6, 12 and 24
hours, from what real feeds change:

- **Change rate** per source, from the low side's ``delta-log.jsonl`` (one line per full read):
  the objects that changed between full reads, their gzip size per object, and the size of a
  snapshot of each stream. With several days of log, every interval is pooled.
- **Bytes per day on the link**, frames and parity included: every stream sends a snapshot
  once per interval and a delta after each read that changed it, each in ``rounds`` rounds
  through the real chunker.
- **Delta loss** under the same Gilbert-Elliott channels as ``fec_bursts.py``. A delta is a
  small transfer (a block or two), so its chance of loss is computed exactly at its own size
  rather than read off the 3 MiB results, under two models. *independent*: the sender pauses
  between rounds (``round_gap_seconds``, 0.5 s, some 3700 datagram times at the default
  rate, far longer than any burst here), so each round meets the channel in its stationary
  state. *carried*: the chain runs on across rounds, as in ``fec_bursts.py``; that is a link
  whose bursts last longer than the pause, such as a receiver that stalls for seconds. A
  burst that outlasts a small transfer's round then takes all of its rounds. Snapshot loss
  comes from ``fec_bursts.csv``.
- **Recovery**: in the worst case a delta is lost right after its stream's snapshot, and the
  stream is wrong until the next one: one interval, plus one cycle until it is packaged, plus
  the time to send it. Each lost snapshot adds another interval; the CSV gives the chance.
  The expected time streams spend out of date per day adds up every lost delta's wait.

Usage::

    python benchmarks/snapshot_tradeoff.py --out benchmarks/results
    python benchmarks/snapshot_tradeoff.py --log delta-log.jsonl --out benchmarks/results

Writes ``snapshot_tradeoff.csv`` and ``snapshot_tradeoff.svg``.
"""

import argparse
import csv
import itertools
import json
import math
from dataclasses import dataclass
from pathlib import Path

from fec_bursts import BURST_LENGTHS, LOSS_RATES, layout, polylines
from fec_sim import BLOCK_SIZE, ENVELOPE_BYTES, SERIES_DARK, SERIES_LIGHT

from crossfeed.low.config import LowConfig, load_config
from crossfeed.low.packager import measure
from crossfeed.stix import source_identity
from crossfeed.transport import ChunkingOptions, chunk_transfer
from crossfeed.transport.udp import SendOptions

HERE = Path(__file__).parent
DEFAULT_LOG = HERE / "data" / "delta-log.jsonl"
DEFAULT_BURSTS = HERE / "results" / "fec_bursts.csv"
SOURCES = ("threatfox", "urlhaus")
INTERVALS_HOURS = (1, 6, 12, 24)
DAY = 86400
ROUND_MODELS = ("independent", "carried")
# The channels drawn in the chart; the CSV has every loss rate and burst length.
CHART_CHANNELS = ((0.01, 10), (0.05, 10), (0.05, 80))


@dataclass(frozen=True)
class SourceRates:
    """What the log says about one source, pooled over every interval it covers."""

    name: str
    shards: int
    read_seconds: int  # how often the low side reads it, from the configuration
    observed_seconds: int
    reads: int
    changes_per_second: float
    bytes_per_object: float
    snapshot_bytes: float  # per stream, from the latest full read

    def per_read(self) -> float:
        """Changed objects one stream gets per read, on average."""
        return self.changes_per_second * self.read_seconds / self.shards


def load_log(path: Path, sources: tuple[str, ...]) -> dict[str, list[dict]]:
    rows: dict[str, list[dict]] = {name: [] for name in sources}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            entry = json.loads(line)
            if entry["source"] in rows:
                rows[entry["source"]].append(entry)
    missing = [name for name, entries in rows.items() if not entries]
    if missing:
        raise SystemExit(f"{path}: no lines for {', '.join(missing)}")
    return rows


def read_seconds(config: LowConfig, name: str) -> int:
    settings = config.sources[name]
    return settings.recent_every_seconds or settings.full_every_seconds


def identity_bytes(name: str) -> int:
    """The gzip size of a bundle holding only the source identity: a delta's fixed part."""
    return measure(f"{name}.0", [source_identity(name)])[0]


def source_rates(name: str, entries: list[dict], config: LowConfig) -> SourceRates:
    intervals = [e for e in entries if e["interval_seconds"]]
    if not intervals:
        raise SystemExit(f"{name}: the log needs two full reads to measure a change rate")
    seconds = sum(e["interval_seconds"] for e in intervals)
    objects = sum(e["delta"]["objects"] for e in intervals)
    fixed = identity_bytes(name)
    variable = sum(e["delta"]["bytes"] - e["delta"]["transfers"] * fixed for e in intervals)
    latest = entries[-1]
    return SourceRates(
        name=name,
        shards=latest["shards"],
        read_seconds=read_seconds(config, name),
        observed_seconds=seconds,
        reads=len(intervals),
        changes_per_second=objects / seconds,
        bytes_per_object=variable / objects if objects else 0.0,
        snapshot_bytes=latest["snapshot"]["bytes"] / latest["snapshot"]["transfers"],
    )


_WIRE: dict[int, int] = {}


def wire_bytes(payload: int, rounds: int) -> int:
    """Datagram bytes the sender puts on the link for a payload of this size."""
    if payload not in _WIRE:
        frames = chunk_transfer(
            b"e" * ENVELOPE_BYTES, bytes(payload), ChunkingOptions(block_size=BLOCK_SIZE)
        )
        _WIRE[payload] = sum(len(frame) for frame in frames)
    return rounds * _WIRE[payload]


def delta_payload(rates: SourceRates) -> tuple[float, float]:
    """Deltas one stream sends per day, and their mean payload size.

    Changes reach the store at reads; a stream sends a delta after a read only if at least one
    of them falls on it. The number per stream and read is taken as Poisson.
    """
    per_read = rates.per_read()
    sending = -math.expm1(-per_read)  # chance that a read changes the stream at all
    per_day = DAY / rates.read_seconds * sending
    objects = per_read / sending if sending else 0.0
    return per_day, identity_bytes(rates.name) + rates.bytes_per_object * objects


# Up to this many frames per round (six blocks, about 8 KiB), every loss pattern is
# enumerated; each frame more takes four times as long.
EXACT_FRAMES = 10

State = tuple[float, float]  # chance of the good and the bad state


def step(state: State, loss: float, burst: float) -> State:
    """One datagram later on a Gilbert-Elliott channel with this mean loss and burst."""
    leave_bad = 1 / burst
    enter_bad = loss * leave_bad / (1 - loss)
    good, bad = state
    return good * (1 - enter_bad) + bad * leave_bad, good * enter_bad + bad * (1 - leave_bad)


def round_patterns(frames: int, first: State, loss: float, burst: float) -> dict:
    """(lost positions as a bit mask, state at the last frame) -> chance, for one round whose
    first frame meets the channel in ``first``."""
    patterns = {(0, 0): first[0], (1, 1): first[1]}
    for position in range(1, frames):
        following = {}
        for (mask, state), chance in patterns.items():
            good, bad = step((1.0, 0.0) if state == 0 else (0.0, 1.0), loss, burst)
            following[mask, 0] = following.get((mask, 0), 0.0) + chance * good
            lost = mask | 1 << position
            following[lost, 1] = following.get((lost, 1), 0.0) + chance * bad
        patterns = following
    return patterns


def all_lost(steps: int, wanted: frozenset[int], loss: float, burst: float) -> float:
    """Chance that the channel, from its stationary state, loses every position in
    ``wanted`` within ``steps`` datagrams; a forward pass over the chain."""
    good, bad = 1 - loss, loss
    for position in range(steps):
        if position:
            good, bad = step((good, bad), loss, burst)
        if position in wanted:
            good = 0.0
    return bad + good


def is_exact(size: int) -> bool:
    """Whether ``delta_failure`` is exact for a transfer of this size, or an upper bound."""
    return len(layout(size, ChunkingOptions().group_size, True).groups) <= EXACT_FRAMES


def delta_failure(size: int, loss: float, burst: float, rounds: int, contiguous: bool) -> float:
    """Chance that a transfer of ``size`` bytes is not reassembled, from its frame layout.

    The transfer fails when some group misses two of its frames in every round, or when every
    manifest copy is missed in every round. A delta has only a few frames per round, so the
    chance is exact: every loss pattern of a round is enumerated with its probability, and the
    frames missed in every round are followed from round to round. Rare failures are where a
    Monte Carlo run would see none. Larger transfers add up the chance of each fatal set of
    positions instead: an upper bound, close under independent loss but several times too
    high under bursts, which break several of those sets at once. The positions follow the
    real chunker with interleaving; ``contiguous`` keeps the channel state across rounds,
    otherwise each round meets the channel in its stationary state.
    """
    shape = layout(size, ChunkingOptions().group_size, True)
    frames = len(shape.groups)
    members: dict[int, list[int]] = {}
    for position, group in enumerate(shape.groups):
        members.setdefault(group, []).append(position)
    manifests = sum(1 << position for position in shape.manifests)
    groups = [
        sum(1 << position for position in positions)
        for group, positions in members.items()
        if group >= 0
    ]
    stationary = (1 - loss, loss)

    if is_exact(size):

        def fatal(missing: int) -> bool:
            return missing & manifests == manifests or any(
                (missing & group).bit_count() >= 2 for group in groups
            )

        # (frames missed in every round so far, state at the last frame) -> chance
        progress = {((1 << frames) - 1, 0): 1.0}
        fresh = round_patterns(frames, stationary, loss, burst)
        # A round that follows on the channel starts one step after the last frame's state.
        carried = {
            state: round_patterns(frames, step(entry, loss, burst), loss, burst)
            for state, entry in ((0, (1.0, 0.0)), (1, (0.0, 1.0)))
        }
        for number in range(rounds):
            following: dict = {}
            for (missing, state), chance in progress.items():
                patterns = carried[state] if contiguous and number else fresh
                for (lost, end), weight in patterns.items():
                    key = (missing & lost, end)
                    following[key] = following.get(key, 0.0) + chance * weight
            progress = following
        return sum(chance for (missing, _), chance in progress.items() if fatal(missing))

    fatal_sets = [frozenset(shape.manifests)]
    for group, positions in members.items():
        if group >= 0:
            fatal_sets += [frozenset(pair) for pair in itertools.combinations(positions, 2)]
    total = 0.0
    for wanted in fatal_sets:
        if contiguous:
            every_round = frozenset(r * frames + p for r in range(rounds) for p in wanted)
            total += all_lost(frames * rounds, every_round, loss, burst)
        else:
            total += all_lost(frames, wanted, loss, burst) ** rounds
    return min(total, 1.0)


def snapshot_failures(path: Path, rounds: int) -> dict[tuple[float, float], tuple[float, bool]]:
    """(loss, burst) -> (failure probability, whether it is only an upper bound)."""
    result = {}
    with path.open(encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            if row["interleave"] != "True" or int(row["rounds"]) != rounds:
                continue
            key = (float(row["loss_rate"]), float(row["burst_length"]))
            if int(row["failures"]):
                result[key] = (float(row["failure_rate"]), False)
            else:
                result[key] = (float(row["failure_upper_95"]), True)
    if not result:
        raise SystemExit(f"{path} has no interleaved points for {rounds} rounds")
    return result


def stale_seconds(interval: float, read: float, chance: float, settle: float) -> float:
    """Expected seconds one stream spends out of date per snapshot interval.

    Deltas go out at reads, ``read`` seconds apart, each lost with ``chance``. The first loss
    stops the stream until the next snapshot, ``settle`` seconds after the interval ends.
    """
    slots = max(1, round(interval / read))
    expected = 0.0
    for slot in range(slots):
        expected += (1 - chance) ** slot * chance * (interval - slot * read + settle)
    return expected


def tradeoff(
    rates: list[SourceRates],
    config: LowConfig,
    snapshots: dict[tuple[float, float], tuple[float, bool]],
) -> list[dict]:
    rounds = config.send.rounds
    rate = config.send.bytes_per_second or SendOptions("", 0).bytes_per_second
    streams = sum(r.shards for r in rates)
    deltas = {r.name: delta_payload(r) for r in rates}
    failures = {
        (model, r.name, loss, burst): delta_failure(
            round(deltas[r.name][1]), loss, burst, rounds, model == "carried"
        )
        for model in ROUND_MODELS
        for r in rates
        for loss in LOSS_RATES
        for burst in BURST_LENGTHS
    }
    rows = []
    for model in ROUND_MODELS:
        for hours in INTERVALS_HOURS:
            interval = hours * 3600
            snapshot_wire = sum(
                r.shards * DAY / interval * wire_bytes(round(r.snapshot_bytes), rounds)
                for r in rates
            )
            delta_wire = sum(
                r.shards * deltas[r.name][0] * wire_bytes(round(deltas[r.name][1]), rounds)
                for r in rates
            )
            send_time = max(wire_bytes(round(r.snapshot_bytes), rounds) / rate for r in rates)
            settle = config.cycle_seconds + send_time
            for loss in LOSS_RATES:
                for burst in BURST_LENGTHS:
                    lost = stale = 0.0
                    for r in rates:
                        chance = failures[model, r.name, loss, burst]
                        lost += r.shards * deltas[r.name][0] * chance
                        sending = deltas[r.name][0] * r.read_seconds / DAY
                        per_interval = stale_seconds(
                            interval, r.read_seconds, sending * chance, settle
                        )
                        stale += r.shards * DAY / interval * per_interval
                    snapshot_chance, snapshot_bound = snapshots[loss, burst]
                    rows.append(
                        {
                            "round_model": model,
                            "interval_hours": hours,
                            "loss_rate": loss,
                            "burst_length": burst,
                            "streams": streams,
                            "wire_bytes_per_day": round(snapshot_wire + delta_wire),
                            "snapshot_share": snapshot_wire / (snapshot_wire + delta_wire),
                            "deltas_per_day": sum(r.shards * deltas[r.name][0] for r in rates),
                            "delta_failure": max(
                                failures[model, r.name, loss, burst] for r in rates
                            ),
                            "delta_failure_exact": all(
                                is_exact(round(deltas[r.name][1])) for r in rates
                            ),
                            "deltas_lost_per_day": lost,
                            "stale_stream_seconds_per_day": stale,
                            "worst_case_recovery_seconds": round(interval + settle),
                            "snapshot_failure": snapshot_chance,
                            "snapshot_failure_is_bound": snapshot_bound,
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

DASHES = {"independent": "", "carried": ' stroke-dasharray="5 4"'}
MODEL_LABELS = {
    "independent": "independent rounds",
    "carried": "bursts span rounds",
}


def render_svg(rows: list[dict], rates: list[SourceRates], path: Path) -> None:
    hours = INTERVALS_HOURS
    first = [r for r in rows if r["round_model"] == ROUND_MODELS[0]]
    cost = {r["interval_hours"]: r["wire_bytes_per_day"] / 1e9 for r in first}
    worst = {r["interval_hours"]: r["worst_case_recovery_seconds"] / 3600 for r in first}
    panel_width, panel_height, gap_x = 360, 240, 84
    left, top = 72, 168
    width = left + 2 * panel_width + gap_x + 32
    height = top + panel_height + 64
    observed = sum(r.observed_seconds for r in rates) / len(rates) / 3600
    reads = sum(r.reads for r in rates)

    style = (
        ".chart{font:12px system-ui,-apple-system,'Segoe UI',sans-serif}"
        ".surface{fill:#ffffff}.ink{fill:#191919}.muted{fill:#666666}"
        ".grid{stroke:#e7e7e7;stroke-width:1}.axis{stroke:#c2c2c2;stroke-width:1}"
        ".hollow{fill:#ffffff}"
        + "".join(
            f".s{i}{{stroke:{c};fill:none}}.f{i}{{fill:{c}}}" for i, c in enumerate(SERIES_LIGHT)
        )
        + "@media (prefers-color-scheme: dark){"
        ".surface{fill:#191919}.ink{fill:#efefef}.muted{fill:#9c9c9c}"
        ".grid{stroke:#303030}.axis{stroke:#474747}.hollow{fill:#191919}"
        + "".join(f".s{i}{{stroke:{c}}}.f{i}{{fill:{c}}}" for i, c in enumerate(SERIES_DARK))
        + "}"
    )
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'class="chart" role="img" aria-labelledby="title desc">',
        f"<style>{style}</style>",
        f'<rect class="surface" width="{width}" height="{height}"/>',
        '<title id="title">Snapshot interval: bytes on the link against recovery</title>',
        '<desc id="desc">Left: bytes sent per day, frames and parity included, against the '
        "worst-case time for a stream to become correct after a lost delta, one point per "
        "snapshot interval. Right: expected time streams spend out of date per day, by "
        "snapshot interval, for three Gilbert-Elliott channels, with rounds independent or "
        "bursts carried across rounds. The CSV next to this file has every value.</desc>",
        f'<text class="ink" x="{left}" y="24" font-size="15" font-weight="600">'
        "What a snapshot interval costs, and what it buys</text>",
        f'<text class="muted" x="{left}" y="44">{len(rates)} sources, '
        f"{sum(r.shards for r in rates)} streams; change rates from {reads} measured "
        f"interval{'s' if reads > 1 else ''} ({observed:.1f} h per source); "
        f"{first[0]['deltas_per_day']:.0f} deltas a day. Delta loss computed exactly at delta "
        "size.</text>",
    ]

    # Left panel: cost against worst-case recovery.
    x0, y0 = left, top
    gb = [cost[h] for h in hours]
    # Room on the right for the label of the most expensive point.
    x_low, x_high = math.log10(min(gb) / 1.6), math.log10(max(gb) * 3.5)
    y_high = math.ceil(max(worst.values()) / 6) * 6

    def lx(value: float) -> float:
        return x0 + (math.log10(value) - x_low) / (x_high - x_low) * panel_width

    def ly(value: float) -> float:
        return y0 + panel_height - value / y_high * panel_height

    parts.append(
        f'<text class="ink" x="{x0}" y="{y0 - 34}" font-weight="600">'
        "Bytes per day against worst-case recovery</text>"
        f'<text class="muted" x="{x0}" y="{y0 - 16}">one point per snapshot interval; '
        "frames and parity included</text>"
    )
    for tick in range(0, y_high + 1, 6):
        parts.append(
            f'<line class="grid" x1="{x0}" y1="{ly(tick):.1f}" x2="{x0 + panel_width}" '
            f'y2="{ly(tick):.1f}"/><text class="muted" x="{x0 - 8}" y="{ly(tick) + 4:.1f}" '
            f'text-anchor="end">{tick} h</text>'
        )
    for exponent in range(math.floor(x_low), math.ceil(x_high) + 1):
        for mantissa in (1, 2, 5):
            value = mantissa * 10.0**exponent
            if x_low <= math.log10(value) <= x_high:
                label = f"{value:g} GB" if value >= 1 else f"{value * 1000:g} MB"
                parts.append(
                    f'<text class="muted" x="{lx(value):.1f}" y="{y0 + panel_height + 16}" '
                    f'text-anchor="middle">{label}</text>'
                )
    parts.append(
        f'<line class="axis" x1="{x0}" y1="{y0 + panel_height}" x2="{x0 + panel_width}" '
        f'y2="{y0 + panel_height}"/>'
    )
    points = [(lx(cost[h]), ly(worst[h])) for h in hours]
    parts += polylines(points, 's0" stroke-width="2" stroke-linejoin="round')
    for h, (px, py) in zip(hours, points, strict=True):
        parts.append(
            f'<circle class="f0 s0" cx="{px:.1f}" cy="{py:.1f}" r="4" stroke-width="2">'
            f"<title>snapshot every {h} h: {cost[h]:.3g} GB a day; a lost delta is repaired "
            f"within {worst[h]:.2f} h</title></circle>"
            f'<text class="ink" x="{px + 8:.1f}" y="{py - 8:.1f}">every {h} h, '
            f"{cost[h]:.2g} GB</text>"
        )
    parts.append(
        f'<text class="muted" x="{x0 + panel_width / 2}" y="{y0 + panel_height + 40}" '
        'text-anchor="middle">bytes on the link per day (log scale)</text>'
        f'<text class="muted" transform="translate({x0 - 52} {y0 + panel_height / 2}) '
        'rotate(-90)" text-anchor="middle">worst-case recovery</text>'
    )

    # Right panel: expected stale time per day, by interval; color is the channel, the line
    # style the round model.
    x1 = left + panel_width + gap_x
    series = {
        (model, channel): {
            r["interval_hours"]: r
            for r in rows
            if r["round_model"] == model and (r["loss_rate"], r["burst_length"]) == channel
        }
        for model in ROUND_MODELS
        for channel in CHART_CHANNELS
    }
    values = [r["stale_stream_seconds_per_day"] / 60 for s in series.values() for r in s.values()]
    low = math.floor(math.log10(min(values)))
    high = max(math.ceil(math.log10(max(values))), low + 1)

    def rx(index: int) -> float:
        return x1 + index / (len(hours) - 1) * panel_width

    def ry(minutes: float) -> float:
        return y0 + panel_height - (math.log10(minutes) - low) / (high - low) * panel_height

    parts.append(
        f'<text class="ink" x="{x1}" y="{y0 - 34}" font-weight="600">'
        "Expected time out of date per day</text>"
        f'<text class="muted" x="{x1}" y="{y0 - 16}">stream-minutes, summed over all '
        "streams (log scale)</text>"
    )
    for exponent in range(low, high + 1):
        level = ry(10.0**exponent)
        parts.append(
            f'<line class="grid" x1="{x1}" y1="{level:.1f}" x2="{x1 + panel_width}" '
            f'y2="{level:.1f}"/>'
        )
        if (exponent - low) % 2 == 0:
            parts.append(
                f'<text class="muted" x="{x1 - 8}" y="{level + 4:.1f}" text-anchor="end">'
                f"{10.0**exponent:g}</text>"
            )
    parts.append(
        f'<line class="axis" x1="{x1}" y1="{y0 + panel_height}" x2="{x1 + panel_width}" '
        f'y2="{y0 + panel_height}"/>'
    )
    for index, h in enumerate(hours):
        parts.append(
            f'<text class="muted" x="{rx(index):.1f}" y="{y0 + panel_height + 16}" '
            f'text-anchor="middle">{h} h</text>'
        )
    # Legend: channels by color in one column, round models by line style in the next.
    for row, (loss, burst) in enumerate(CHART_CHANNELS):
        y = 70 + 18 * row
        parts.append(
            f'<line class="s{row + 1}" x1="{x1}" y1="{y}" x2="{x1 + 18}" y2="{y}" '
            f'stroke-width="2"/><text class="muted" x="{x1 + 24}" y="{y + 4}">'
            f"{loss * 100:g} % loss, bursts of {burst}</text>"
        )
    for row, model in enumerate(ROUND_MODELS):
        y = 70 + 18 * row
        key_x = x1 + 200
        # A neutral gray key: filled points for independent rounds, hollow ones otherwise.
        marker = 'style="stroke:#8a8a8a;fill:#8a8a8a"'
        if model != "independent":
            marker = 'class="hollow" style="stroke:#8a8a8a"'
        parts.append(
            f'<line x1="{key_x}" y1="{y}" x2="{key_x + 24}" y2="{y}" '
            f'style="stroke:#8a8a8a" stroke-width="2"{DASHES[model]}/>'
            f'<circle {marker} cx="{key_x + 12}" cy="{y}" r="4" stroke-width="2"/>'
            f'<text class="muted" x="{key_x + 30}" y="{y + 4}">{MODEL_LABELS[model]}</text>'
        )
    for (model, channel), points_by_hour in series.items():
        css = CHART_CHANNELS.index(channel) + 1
        label = f"{channel[0] * 100:g} % loss, bursts of {channel[1]}"
        points = [
            (rx(i), ry(points_by_hour[h]["stale_stream_seconds_per_day"] / 60))
            for i, h in enumerate(hours)
        ]
        parts += polylines(
            points,
            f's{css}" stroke-width="2" stroke-linejoin="round" '
            f'stroke-linecap="round"{DASHES[model]} data-model="{model}',
        )
        for h, (px, py) in zip(hours, points, strict=True):
            row = points_by_hour[h]
            fill = f"f{css}" if model == "independent" else "hollow"
            parts.append(
                f'<circle class="{fill} s{css}" cx="{px:.1f}" cy="{py:.1f}" r="4" '
                f'stroke-width="2"><title>{label}, {MODEL_LABELS[model]}, snapshot every '
                f"{h} h: {row['stale_stream_seconds_per_day'] / 60:.3g} stream-minutes a day, "
                f"{row['deltas_lost_per_day']:.3g} of {row['deltas_per_day']:.0f} deltas lost "
                f"(each with chance {row['delta_failure']:.2g})</title></circle>"
            )
    parts.append(
        f'<text class="muted" x="{x1 + panel_width / 2}" y="{y0 + panel_height + 40}" '
        'text-anchor="middle">snapshot interval</text>'
    )
    parts.append("</svg>")
    path.write_text("\n".join(parts) + "\n", encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--log", type=Path, default=DEFAULT_LOG, help="delta-log.jsonl")
    parser.add_argument("--bursts", type=Path, default=DEFAULT_BURSTS, help="fec_bursts.csv")
    parser.add_argument("--config", type=Path, help="low side configuration (default: packaged)")
    parser.add_argument("--source", action="append", help="sources to count (default: both)")
    parser.add_argument("--out", type=Path, default=HERE / "results")
    args = parser.parse_args(argv)
    config = load_config(args.config)
    sources = tuple(args.source or SOURCES)
    entries = load_log(args.log, sources)
    rates = [source_rates(name, entries[name], config) for name in sources]
    snapshots = snapshot_failures(args.bursts, config.send.rounds)
    rows = tradeoff(rates, config, snapshots)
    args.out.mkdir(parents=True, exist_ok=True)
    write_csv(rows, args.out / "snapshot_tradeoff.csv")
    render_svg(rows, rates, args.out / "snapshot_tradeoff.svg")
    for r in rates:
        per_day, size = delta_payload(r)
        print(
            f"{r.name}: {r.shards} streams, {r.changes_per_second * 3600:.1f} changes/h over "
            f"{r.observed_seconds / 3600:.1f} h ({r.reads} intervals), "
            f"{r.bytes_per_object:.0f} B/object, snapshot {r.snapshot_bytes:,.0f} B/stream, "
            f"{per_day:.1f} deltas/stream/day of {size:.0f} B"
        )
    print(f"{len(rows)} points -> {args.out / 'snapshot_tradeoff.csv'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
