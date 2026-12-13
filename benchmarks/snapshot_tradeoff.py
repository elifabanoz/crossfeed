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
- **Delta carousel** (ADR 8): each cycle, every stream repeats its last N deltas since its
  snapshot, one round each. For N of 0, 4 and 8 and intervals of 6, 12 and 24 hours: the
  bytes the repeats add, the worst wait after one lost delta (one cycle with N >= 1, assuming
  a copy arrives), and the wait after a receiver outage of 15 minutes, 1 hour or 4 hours,
  expected and worst over where the outage falls.

Usage::

    python benchmarks/snapshot_tradeoff.py --out benchmarks/results
    python benchmarks/snapshot_tradeoff.py --log delta-log.jsonl --out benchmarks/results

Writes ``snapshot_tradeoff.csv`` (without the carousel), ``snapshot_carousel.csv`` and
``snapshot_tradeoff.svg``.
"""

import argparse
import csv
import itertools
import json
import math
from collections.abc import Callable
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
# The channels drawn in the chart, and their palette slots after the three carousel
# lengths; the CSV has every loss rate and burst length.
CHART_CHANNELS = ((0.01, 10), (0.05, 80))
CHART_SLOTS = (3, 4)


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


# Carousel --------------------------------------------------------------------------------

CAROUSELS = (0, 4, 8)
CAROUSEL_INTERVALS_HOURS = (6, 12, 24)
OUTAGES_HOURS = (0.25, 1, 4)
CHART_OUTAGE_HOURS = 1
# Outage starts are tried every this many seconds across a snapshot interval.
OUTAGE_STEP = 60


def binomial(trials: int, chance: float, count: int) -> float:
    return math.comb(trials, count) * chance**count * (1 - chance) ** (trials - count)


def capped_mean(trials: int, chance: float, cap: int) -> float:
    """E[min(cap, X)] for X binomial with ``trials`` and ``chance``."""
    return sum(binomial(trials, chance, count) * min(cap, count) for count in range(trials + 1))


def at_most(trials: int, chance: float, cap: int) -> float:
    """P(X <= cap) for X binomial with ``trials`` and ``chance``."""
    return sum(binomial(trials, chance, count) for count in range(min(cap, trials) + 1))


def carousel_copies(interval: int, cycle: int, read: int, sending: float, carousel: int) -> float:
    """Repeats one stream sends per snapshot interval, on average.

    The stream reads every ``read`` seconds and a read leads to a delta with chance
    ``sending``. In each cycle after its snapshot, the stream repeats its deltas since the
    snapshot sent in earlier cycles, at most ``carousel`` of them. The phase of the reads
    against the snapshot is averaged over.
    """
    cycles = round(interval / cycle)
    every = max(1, round(read / cycle))
    total = 0.0
    for phase in range(every):
        reads = 0
        for later in range(1, cycles):
            total += capped_mean(reads, sending, carousel)
            if (later + phase) % every == 0:
                reads += 1  # this cycle's delta is repeated from the next cycle on
    return total / every


def outage_recovery(
    interval: int, cycle: int, read: int, sending: float, carousel: int, outage: float, send: float
) -> tuple[float, float, float]:
    """Wait after a receiver comes back from an outage until its stream is right again:
    expected and worst over where the outage falls, and the share of outages after which the
    stream waits for its next snapshot.

    Snapshots fall every ``interval`` seconds, cycles every ``cycle``, reads every ``read`` at
    every phase. A stream whose snapshot fell into the outage needs the next one. Otherwise
    it lost the deltas of the reads in the outage: none, and it is right at once; at most
    ``carousel``, and the next cycle repeats them; more, and it waits for the snapshot too.
    ``send`` is the time a snapshot takes on the link.
    """
    expected = worst = by_snapshot = 0.0
    count = 0
    for phase in range(0, read, cycle):
        for start in range(0, interval, OUTAGE_STEP):
            back = start + outage
            snapshot_wait = (math.floor(back / interval) + 1) * interval - back + send
            cycle_wait = math.ceil(back / cycle) * cycle - back
            reads = math.floor((back - phase) / read) - math.floor((start - phase) / read)
            if math.floor(back / interval) > math.floor(start / interval):
                waits, needs_snapshot = snapshot_wait, 1.0
                case_worst = snapshot_wait
            else:
                nothing = (1 - sending) ** reads
                repeated = at_most(reads, sending, carousel) - nothing if carousel else 0.0
                needs_snapshot = 1 - nothing - repeated
                waits = repeated * cycle_wait + needs_snapshot * snapshot_wait
                case_worst = 0.0
                if reads > carousel:
                    case_worst = snapshot_wait
                elif reads:
                    case_worst = cycle_wait
            expected += waits
            by_snapshot += needs_snapshot
            worst = max(worst, case_worst)
            count += 1
    return expected / count, worst, by_snapshot / count


def delta_rounds(config: LowConfig, size: float) -> int:
    send = config.send
    return len(send.spread_offsets_seconds) if size < send.spread_below_bytes else send.rounds


def carousel_tradeoff(rates: list[SourceRates], config: LowConfig) -> list[dict]:
    """Bytes and recovery times with the delta carousel of length 0, 4 and 8."""
    rounds = config.send.rounds
    rate = config.send.bytes_per_second or SendOptions("", 0).bytes_per_second
    cycle = config.cycle_seconds
    streams = sum(r.shards for r in rates)
    rows = []
    for carousel in CAROUSELS:
        for hours in CAROUSEL_INTERVALS_HOURS:
            interval = hours * 3600
            snapshot_wire = delta_wire = carousel_wire = 0.0
            send_time = 0.0
            outages = {outage: [0.0, 0.0, 0.0] for outage in OUTAGES_HOURS}
            for r in rates:
                per_day, size = delta_payload(r)
                sending = per_day * r.read_seconds / DAY
                one_round = wire_bytes(round(size), 1)
                snapshot = wire_bytes(round(r.snapshot_bytes), rounds)
                send_time = max(send_time, snapshot / rate)
                snapshot_wire += r.shards * DAY / interval * snapshot
                delta_wire += r.shards * per_day * one_round * delta_rounds(config, size)
                copies = carousel_copies(interval, cycle, r.read_seconds, sending, carousel)
                carousel_wire += r.shards * DAY / interval * copies * one_round
                for outage, totals in outages.items():
                    expected, worst, share = outage_recovery(
                        interval,
                        cycle,
                        r.read_seconds,
                        sending,
                        carousel,
                        outage * 3600,
                        snapshot / rate,
                    )
                    totals[0] += r.shards * expected / streams
                    totals[1] = max(totals[1], worst)
                    totals[2] += r.shards * share / streams
            # One lost delta: repeated in the next cycle, or wait for the next snapshot.
            single = (cycle if carousel else interval + cycle) + send_time
            for outage, (expected, worst, share) in outages.items():
                rows.append(
                    {
                        "carousel": carousel,
                        "interval_hours": hours,
                        "streams": streams,
                        "wire_bytes_per_day": round(snapshot_wire + delta_wire + carousel_wire),
                        "snapshot_bytes_per_day": round(snapshot_wire),
                        "delta_bytes_per_day": round(delta_wire),
                        "carousel_bytes_per_day": round(carousel_wire),
                        "lost_delta_recovery_worst_seconds": round(single),
                        "outage_hours": outage,
                        "outage_recovery_expected_seconds": round(expected),
                        "outage_recovery_worst_seconds": round(worst),
                        "outage_waits_for_snapshot": share,
                    }
                )
    return rows


# Chart -----------------------------------------------------------------------------------

DASHES = {"independent": "", "carried": ' stroke-dasharray="5 4"'}
MODEL_LABELS = {
    "independent": "rounds minutes apart",
    "carried": "rounds 0.5 s apart, bursts span them",
}
GRAY = "#8a8a8a"  # reference lines and keys, readable on both surfaces
PANEL_WIDTH, PANEL_HEIGHT, GAP_X, LEFT, TOP = 290, 230, 84, 72, 196


def carousel_label(carousel: int) -> str:
    return "no carousel" if carousel == 0 else f"carousel of {carousel}"


class Panel:
    """One plot area: its position, its title, and helpers for the axes."""

    def __init__(self, index: int, title: str, subtitle: str) -> None:
        self.x = LEFT + index * (PANEL_WIDTH + GAP_X)
        self.y = TOP
        self.parts = [
            f'<text class="ink" x="{self.x}" y="{self.y - 34}" font-weight="600">{title}</text>',
            f'<text class="muted" x="{self.x}" y="{self.y - 16}">{subtitle}</text>',
        ]

    @property
    def bottom(self) -> float:
        return self.y + PANEL_HEIGHT

    def grid(self, level: float, label: str | None) -> None:
        self.parts.append(
            f'<line class="grid" x1="{self.x}" y1="{level:.1f}" x2="{self.x + PANEL_WIDTH}" '
            f'y2="{level:.1f}"/>'
        )
        if label is not None:
            self.parts.append(
                f'<text class="muted" x="{self.x - 8}" y="{level + 4:.1f}" text-anchor="end">'
                f"{label}</text>"
            )

    def x_label(self, at: float, label: str) -> None:
        self.parts.append(
            f'<text class="muted" x="{at:.1f}" y="{self.bottom + 16}" text-anchor="middle">'
            f"{label}</text>"
        )

    def axes(self, x_title: str, y_title: str | None = None) -> None:
        self.parts.append(
            f'<line class="axis" x1="{self.x}" y1="{self.bottom}" x2="{self.x + PANEL_WIDTH}" '
            f'y2="{self.bottom}"/><text class="muted" x="{self.x + PANEL_WIDTH / 2}" '
            f'y="{self.bottom + 40}" text-anchor="middle">{x_title}</text>'
        )
        if y_title:
            self.parts.append(
                f'<text class="muted" transform="translate({self.x - 52} '
                f'{self.y + PANEL_HEIGHT / 2}) rotate(-90)" text-anchor="middle">{y_title}</text>'
            )


def hours_axis(panel: Panel, top_hours: int) -> Callable[[float], float]:
    def y(hours: float) -> float:
        return panel.bottom - hours / top_hours * PANEL_HEIGHT

    for tick in range(0, top_hours + 1, 6):
        panel.grid(y(tick), f"{tick} h")
    return y


def cost_panel(carousel_rows: list[dict]) -> Panel:
    """Bytes a day against the worst wait after one lost delta, a line per carousel."""
    panel = Panel(
        0, "Bytes per day against one lost delta", "worst wait until the stream is right again"
    )
    rows = [r for r in carousel_rows if r["outage_hours"] == OUTAGES_HOURS[0]]
    gb = [r["wire_bytes_per_day"] / 1e9 for r in rows]
    # Room on the right for the label of the most expensive point.
    x_low, x_high = math.log10(min(gb) / 1.5), math.log10(max(gb) * 4)
    top_hours = math.ceil(max(r["lost_delta_recovery_worst_seconds"] for r in rows) / 3600 / 6) * 6

    def x(value: float) -> float:
        return panel.x + (math.log10(value) - x_low) / (x_high - x_low) * PANEL_WIDTH

    y = hours_axis(panel, top_hours)
    for exponent in range(math.floor(x_low), math.ceil(x_high) + 1):
        for mantissa in (1, 2, 5):
            value = mantissa * 10.0**exponent
            if x_low <= math.log10(value) <= x_high:
                panel.x_label(x(value), f"{value:g} GB" if value >= 1 else f"{value * 1000:g} MB")
    for css, carousel in enumerate(CAROUSELS):
        series = [r for r in rows if r["carousel"] == carousel]
        points = [
            (x(r["wire_bytes_per_day"] / 1e9), y(r["lost_delta_recovery_worst_seconds"] / 3600))
            for r in series
        ]
        panel.parts += polylines(points, f's{css}" stroke-width="2" stroke-linejoin="round')
        for r, (px, py) in zip(series, points, strict=True):
            minutes = r["lost_delta_recovery_worst_seconds"] / 60
            panel.parts.append(
                f'<circle class="f{css} s{css}" cx="{px:.1f}" cy="{py:.1f}" r="4" '
                f'stroke-width="2"><title>{carousel_label(carousel)}, snapshot every '
                f"{r['interval_hours']} h: {r['wire_bytes_per_day'] / 1e6:.0f} MB a day "
                f"({r['carousel_bytes_per_day'] / 1e6:.1f} MB of repeats); a lost delta is "
                f"repaired within {minutes:.0f} min</title></circle>"
            )
            if carousel == 0:
                panel.parts.append(
                    f'<text class="ink" x="{px + 8:.1f}" y="{py - 8:.1f}">snapshot every '
                    f"{r['interval_hours']} h</text>"
                )
    # The carousel's points all sit one cycle above the axis; one label for them.
    lowest = max(y(r["lost_delta_recovery_worst_seconds"] / 3600) for r in rows)
    panel.parts.append(
        f'<text class="muted" x="{panel.x + 8}" y="{lowest - 12:.1f}">'
        "with a carousel: within one cycle</text>"
    )
    panel.axes("bytes on the link per day (log scale)", "worst wait")
    return panel


def outage_panel(carousel_rows: list[dict]) -> Panel:
    """Expected wait after a receiver outage, by snapshot interval, a line per carousel."""
    outage = CHART_OUTAGE_HOURS
    panel = Panel(
        1,
        f"After a {outage:g}-hour receiver outage",
        "expected wait once it is back; dashed: worst case",
    )
    rows = [r for r in carousel_rows if r["outage_hours"] == outage]
    hours = CAROUSEL_INTERVALS_HOURS
    top_hours = math.ceil(max(r["outage_recovery_worst_seconds"] for r in rows) / 3600 / 6) * 6
    y = hours_axis(panel, top_hours)

    def x(index: int) -> float:
        return panel.x + index / (len(hours) - 1) * PANEL_WIDTH

    for index, h in enumerate(hours):
        panel.x_label(x(index), f"{h} h")
    worst = {r["interval_hours"]: r["outage_recovery_worst_seconds"] / 3600 for r in rows}
    panel.parts += polylines(
        [(x(i), y(worst[h])) for i, h in enumerate(hours)],
        f'" style="stroke:{GRAY};fill:none" stroke-width="2" stroke-dasharray="5 4',
    )
    for css, carousel in enumerate(CAROUSELS):
        series = {r["interval_hours"]: r for r in rows if r["carousel"] == carousel}
        points = [
            (x(i), y(series[h]["outage_recovery_expected_seconds"] / 3600))
            for i, h in enumerate(hours)
        ]
        panel.parts += polylines(points, f's{css}" stroke-width="2" stroke-linejoin="round')
        for h, (px, py) in zip(hours, points, strict=True):
            r = series[h]
            panel.parts.append(
                f'<circle class="f{css} s{css}" cx="{px:.1f}" cy="{py:.1f}" r="4" '
                f'stroke-width="2"><title>{carousel_label(carousel)}, snapshot every {h} h: '
                f"{r['outage_recovery_expected_seconds'] / 3600:.2f} h on average, at worst "
                f"{r['outage_recovery_worst_seconds'] / 3600:.1f} h; "
                f"{r['outage_waits_for_snapshot'] * 100:.0f} % of outages end waiting for a "
                "snapshot</title></circle>"
            )
    same = {
        r["interval_hours"]: r["outage_recovery_expected_seconds"]
        for r in rows
        if r["carousel"] == CAROUSELS[-1]
    }
    if all(
        same[r["interval_hours"]] == r["outage_recovery_expected_seconds"]
        for r in rows
        if r["carousel"] == CAROUSELS[1]
    ):
        # Both carousels cover every delta lost in an outage this short: one line.
        panel.parts.append(
            f'<text class="muted" x="{x(len(hours) - 1):.1f}" '
            f'y="{y(same[hours[-1]] / 3600) - 12:.1f}" text-anchor="end">carousels of '
            f"{CAROUSELS[1]} and {CAROUSELS[2]} coincide</text>"
        )
    panel.axes("snapshot interval")
    return panel


def stale_panel(rows: list[dict]) -> Panel:
    """Without the carousel: time out of date per day, by interval, a line per channel."""
    panel = Panel(
        2, "Without the carousel: time out of date", "stream-minutes a day, all streams (log)"
    )
    hours = INTERVALS_HOURS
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

    def x(index: int) -> float:
        return panel.x + index / (len(hours) - 1) * PANEL_WIDTH

    def y(minutes: float) -> float:
        return panel.bottom - (math.log10(minutes) - low) / (high - low) * PANEL_HEIGHT

    for exponent in range(low, high + 1):
        panel.grid(y(10.0**exponent), f"{10.0**exponent:g}" if (exponent - low) % 2 == 0 else None)
    for index, h in enumerate(hours):
        panel.x_label(x(index), f"{h} h")
    for (model, channel), by_hour in series.items():
        css = CHART_SLOTS[CHART_CHANNELS.index(channel)]
        label = f"{channel[0] * 100:g} % loss, bursts of {channel[1]}"
        points = [
            (x(i), y(by_hour[h]["stale_stream_seconds_per_day"] / 60)) for i, h in enumerate(hours)
        ]
        panel.parts += polylines(
            points,
            f's{css}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"'
            f'{DASHES[model]} data-model="{model}',
        )
        for h, (px, py) in zip(hours, points, strict=True):
            r = by_hour[h]
            fill = f"f{css}" if model == "independent" else "hollow"
            panel.parts.append(
                f'<circle class="{fill} s{css}" cx="{px:.1f}" cy="{py:.1f}" r="4" '
                f'stroke-width="2"><title>{label}, {MODEL_LABELS[model]}, snapshot every '
                f"{h} h: {r['stale_stream_seconds_per_day'] / 60:.3g} stream-minutes a day, "
                f"{r['deltas_lost_per_day']:.3g} of {r['deltas_per_day']:.0f} deltas lost "
                f"(each with chance {r['delta_failure']:.2g})</title></circle>"
            )
    panel.axes("snapshot interval")
    return panel


def legend(parts: list[str]) -> None:
    """Carousel colors over the first two panels; channels and round models over the third."""
    key_x = LEFT
    for css, carousel in enumerate(CAROUSELS):
        label = carousel_label(carousel)
        parts.append(
            f'<line class="s{css}" x1="{key_x}" y1="76" x2="{key_x + 18}" y2="76" '
            f'stroke-width="2"/><text class="muted" x="{key_x + 24}" y="80">{label}</text>'
        )
        key_x += 24 + 6.6 * len(label) + 22
    parts.append(
        f'<line x1="{key_x}" y1="76" x2="{key_x + 18}" y2="76" style="stroke:{GRAY}" '
        f'stroke-width="2" stroke-dasharray="5 4"/>'
        f'<text class="muted" x="{key_x + 24}" y="80">worst case, any carousel</text>'
    )
    third = LEFT + 2 * (PANEL_WIDTH + GAP_X)
    for row, channel in enumerate(CHART_CHANNELS):
        y = 76 + 18 * row
        parts.append(
            f'<line class="s{CHART_SLOTS[row]}" x1="{third}" y1="{y}" x2="{third + 18}" '
            f'y2="{y}" stroke-width="2"/><text class="muted" x="{third + 24}" y="{y + 4}">'
            f"{channel[0] * 100:g} % loss, bursts of {channel[1]}</text>"
        )
    for row, model in enumerate(ROUND_MODELS):
        y = 76 + 18 * (row + len(CHART_CHANNELS))
        marker = f'style="stroke:{GRAY};fill:{GRAY}"'
        if model != "independent":
            marker = f'class="hollow" style="stroke:{GRAY}"'
        parts.append(
            f'<line x1="{third}" y1="{y}" x2="{third + 24}" y2="{y}" style="stroke:{GRAY}" '
            f'stroke-width="2"{DASHES[model]}/>'
            f'<circle {marker} cx="{third + 12}" cy="{y}" r="4" stroke-width="2"/>'
            f'<text class="muted" x="{third + 30}" y="{y + 4}">{MODEL_LABELS[model]}</text>'
        )


def render_svg(
    rows: list[dict], carousel_rows: list[dict], rates: list[SourceRates], path: Path
) -> None:
    width = LEFT + 3 * PANEL_WIDTH + 2 * GAP_X + 32
    height = TOP + PANEL_HEIGHT + 64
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
        '<title id="title">Snapshot interval and delta carousel: bytes against recovery</title>',
        '<desc id="desc">Left: bytes sent per day against the worst wait after one lost delta, '
        "for snapshot intervals of 6, 12 and 24 hours, without a carousel and with carousels "
        f"of {CAROUSELS[1]} and {CAROUSELS[2]} deltas. Middle: expected and worst wait after "
        f"a {CHART_OUTAGE_HOURS:g}-hour receiver outage. Right: without the carousel, expected "
        "time streams spend out of date per day under two Gilbert-Elliott channels, with "
        "rounds minutes apart or 0.5 s apart. The CSV files next to this file have every "
        "value.</desc>",
        f'<text class="ink" x="{LEFT}" y="24" font-size="15" font-weight="600">'
        "What a snapshot interval and a delta carousel cost, and what they buy</text>",
        f'<text class="muted" x="{LEFT}" y="44">{len(rates)} sources, '
        f"{sum(r.shards for r in rates)} streams; change rates from {reads} measured "
        f"interval{'s' if reads > 1 else ''} ({observed:.1f} h per source); "
        f"{rows[0]['deltas_per_day']:.0f} deltas a day. Bytes include frames, parity and "
        "every round.</text>",
    ]
    legend(parts)
    for panel in (cost_panel(carousel_rows), outage_panel(carousel_rows), stale_panel(rows)):
        parts += panel.parts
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
    carousel_rows = carousel_tradeoff(rates, config)
    args.out.mkdir(parents=True, exist_ok=True)
    write_csv(rows, args.out / "snapshot_tradeoff.csv")
    write_csv(carousel_rows, args.out / "snapshot_carousel.csv")
    render_svg(rows, carousel_rows, rates, args.out / "snapshot_tradeoff.svg")
    for r in rates:
        per_day, size = delta_payload(r)
        print(
            f"{r.name}: {r.shards} streams, {r.changes_per_second * 3600:.1f} changes/h over "
            f"{r.observed_seconds / 3600:.1f} h ({r.reads} intervals), "
            f"{r.bytes_per_object:.0f} B/object, snapshot {r.snapshot_bytes:,.0f} B/stream, "
            f"{per_day:.1f} deltas/stream/day of {size:.0f} B"
        )
    print(f"{len(rows) + len(carousel_rows)} points -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
