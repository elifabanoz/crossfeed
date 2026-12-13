"""The low side loop: collect from due sources, store, then package and send per stream.

Every source is spread over ``shards`` streams (ADR 7), and each stream is numbered and
snapshotted on its own. In one cycle a stream sends at most one transfer: a snapshot when it
has none in its epoch yet, when it is new or its source's shard count changed, and once per
snapshot interval at a phase of its own, so that the streams' snapshots do not all fall into
the same cycle; otherwise a delta with the objects that changed, or nothing. A stream that is
no longer configured, because its source was turned off or now has fewer shards, is closed
with an empty snapshot. New streams go out first and closing ones last, so that a value
moving between streams reaches its new stream before it leaves the old one.

Each cycle also expires indicators past their age limit and, after sending, prunes inactive
indicators that a snapshot of their stream has already left out for long enough. After each
full read of a source, a line in ``delta-log.jsonl`` records what changed since its previous
one, next to the size of a snapshot.

A source that fails is logged and skipped; the others still run and the cycle still sends.
A failed recent read is retried in the next cycle. Full reads download large export files
that count against a daily allowance, so they are scheduled by attempt rather than by
success: never more often than the source's ``min_full_interval_seconds`` and at most
``max_full_reads_per_day`` per UTC day. Every transfer is also written to the outbox
directory for diodes that carry files rather than datagrams.
"""

import dataclasses
import json
import logging
import math
import sqlite3
import sys
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from crossfeed.contract import Kind, Transfer
from crossfeed.errors import CrossfeedError
from crossfeed.low.config import ConfigError, LowConfig, SourceConfig
from crossfeed.low.packager import Packager, ProducerState, TransferTooLarge, measure
from crossfeed.low.sources.base import Mode, Source
from crossfeed.low.store import Store, StoreError, StreamRecord
from crossfeed.low.streams import Stream
from crossfeed.statefile import write_atomic
from crossfeed.stix import source_identity
from crossfeed.stix.normalize import stix_time

try:
    import resource
except ImportError:  # not available on Windows
    resource = None

log = logging.getLogger(__name__)

# Both return the datagram bytes they put or scheduled on the link, where they know it.
Sender = Callable[[Transfer], int | None]
Repeater = Callable[[bytes, bytes], int | None]  # envelope, payload of a transfer sent before

# A snapshot that decodes to more than this share of max_decoded_bytes is reported, so the
# source's shard count can be raised before its snapshots stop fitting at all.
NEAR_LIMIT = 0.75

# One line per full read of a source (see LowRunner.log_delta).
DELTA_LOG = "delta-log.jsonl"
MAX_DELTA_LOG_BYTES = 4 * 1024 * 1024


def outbox_stem(transfer: Transfer) -> str:
    manifest = transfer.manifest
    return f"{manifest.stream}-{manifest.epoch:06d}-{manifest.sequence:012d}"


def write_outbox(outbox: Path, transfer: Transfer, keep: int) -> None:
    outbox.mkdir(parents=True, exist_ok=True)
    stem = outbox_stem(transfer)
    (outbox / f"{stem}.envelope.json").write_bytes(transfer.envelope)
    (outbox / f"{stem}.payload").write_bytes(transfer.payload)
    # Within a stream, names sort by epoch and sequence; keep its newest transfers.
    for old in sorted(outbox.glob(f"{transfer.manifest.stream}-*.envelope.json"))[:-keep]:
        old.unlink()
        old.with_name(old.name.removesuffix(".envelope.json") + ".payload").unlink(missing_ok=True)


@dataclasses.dataclass
class LinkCounts:
    """What went on the link: new transfers, and repeats from the carousel.

    Bytes are datagram bytes over all rounds, as the sender reports them.
    """

    transfers: int = 0
    transfer_bytes: int = 0
    carousel_transfers: int = 0
    carousel_bytes: int = 0

    def add(self, other: "LinkCounts") -> None:
        for name, value in dataclasses.asdict(other).items():
            setattr(self, name, getattr(self, name) + value)


def append_bounded(path: Path, line: bytes, limit: int) -> None:
    """Append a line, first dropping the oldest lines if the file would pass ``limit``.

    The file is cut to half the limit at a time, so trimming is rare and a log that keeps
    growing costs one rewrite per half limit of new lines.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        size = 0
    if size + len(line) > limit:
        kept = path.read_bytes()[-(limit // 2) :]
        # Drop the partial first line; a line longer than half the limit is dropped whole.
        kept = kept[kept.find(b"\n") + 1 :] if b"\n" in kept else b""
        write_atomic(path, kept + line, durable=False)
        return
    with path.open("ab") as handle:
        handle.write(line)


def peak_rss_bytes() -> int | None:
    """The process's peak resident memory so far, where the platform reports it."""
    if resource is None:
        return None
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # Linux reports kibibytes, macOS bytes.
    return peak if sys.platform == "darwin" else peak * 1024


class LowRunner:
    def __init__(
        self,
        config: LowConfig,
        sources: Sequence[tuple[SourceConfig, Source]],
        store: Store,
        private_key: Ed25519PrivateKey,
        send: Sender,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        repeat: Repeater | None = None,
    ) -> None:
        for settings, source in sources:
            if settings.full_every_seconds and Mode.FULL not in source.modes:
                raise ConfigError(f"{settings.name} cannot be read in full mode")
            if settings.recent_every_seconds and Mode.RECENT not in source.modes:
                raise ConfigError(f"{settings.name} cannot be read in recent mode")
            floor = getattr(source, "min_full_interval_seconds", 0)
            if 0 < settings.full_every_seconds < floor:
                raise ConfigError(f"{settings.name} full reads may run at most every {floor} s")
        self.config = config
        self.sources = list(sources)
        self.store = store
        self.private_key = private_key
        self.send = send
        self.clock = clock
        # Without a way to repeat transfers, there is no carousel.
        self.repeat = repeat if config.send.carousel else None
        self.outbox = config.state_dir / "outbox"
        self.link = LinkCounts()
        self.last_cycle = LinkCounts()
        self.started = clock()

    def streams(self) -> list[Stream]:
        """The streams the configured sources send on."""
        return sorted(
            Stream(settings.name, shard, settings.shards)
            for settings, _ in self.sources
            for shard in range(settings.shards)
        )

    def packager(self, stream: str) -> Packager:
        path = self.config.state_dir / "streams" / f"{stream}.json"
        return Packager(stream, self.config.producer, self.private_key, path, clock=self.clock)

    def due(self, settings: SourceConfig, source: Source, mode: Mode, now: datetime) -> bool:
        if mode is Mode.RECENT:
            every = settings.recent_every_seconds
            last = self.store.last_run(settings.name, mode)
            return every > 0 and (last is None or now - last >= timedelta(seconds=every))
        every = timedelta(seconds=settings.full_every_seconds)
        if every <= timedelta(0):
            return False
        if any(now - at < every for at in self.store.attempts(settings.name, mode, now - every)):
            return False
        allowance = getattr(source, "max_full_reads_per_day", None)
        today = now.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
        if (
            allowance is not None
            and len(self.store.attempts(settings.name, mode, today)) >= allowance
        ):
            log.warning("%s: no full reads left for today (%d a day)", settings.name, allowance)
            return False
        return True

    def collect(self, now: datetime) -> None:
        for settings, source in self.sources:
            for mode in (Mode.FULL, Mode.RECENT):
                if not self.due(settings, source, mode, now):
                    continue
                if mode is Mode.FULL:
                    self.store.record_attempt(settings.name, mode, now)
                previous = self.store.last_run(settings.name, mode)
                try:
                    source.skipped = 0
                    indicators = list(source.parse(source.fetch(mode), mode))
                    result = self.store.apply(
                        settings.name,
                        mode,
                        indicators,
                        now,
                        self.config.expire_after_missing,
                    )
                except CrossfeedError as error:
                    log.error("collect %s %s failed: %s", settings.name, mode, error)
                    continue
                except Exception:
                    log.exception("collect %s %s failed", settings.name, mode)
                    continue
                log.info(
                    "collect %s %s: %d indicators, %d skipped, %d added, %d updated, "
                    "%d reactivated, %d expired, %d revoked, %d refused at the object limit",
                    settings.name,
                    mode,
                    len(indicators),
                    source.skipped,
                    result.added,
                    result.updated,
                    result.reactivated,
                    result.expired,
                    result.revoked,
                    result.refused,
                )
                if result.refused:
                    log.warning("store is full (%d objects)", self.config.max_objects)
                if mode is Mode.FULL:
                    self.log_delta(settings, previous, now, len(indicators), source.skipped)
                # A full read covers everything a recent read right after it would return.
                break

    def log_delta(
        self,
        settings: SourceConfig,
        previous: datetime | None,
        now: datetime,
        indicators: int,
        skipped: int,
    ) -> None:
        """Append what changed since the source's previous full read to ``delta-log.jsonl``.

        It answers how large a delta is next to a snapshot on real feeds: the changes since
        the previous full read, from full and recent reads alike, encoded per stream as one
        delta each, and the snapshot of every stream of the source as it stands now. Nothing
        reads the file back; a failure here is logged and collection goes on.
        """
        started = time.monotonic()
        name = settings.name
        identity = source_identity(name)
        added = changed = ended = delta_objects = snapshot_objects = 0
        delta, snapshot = [], []
        try:
            # Stream by stream, so that at most one shard's objects are in memory at a time.
            for shard in range(settings.shards):
                stream = Stream(name, shard, settings.shards)
                changes = self.store.changes_since(stream, previous)
                added += changes.added
                changed += changes.changed
                ended += changes.ended
                if changes.objects:
                    delta_objects += len(changes.objects)
                    delta.append(measure(stream.name, [identity, *changes.objects]))
                del changes
                objects = self.store.snapshot_objects(stream)
                snapshot_objects += len(objects)
                snapshot.append(measure(stream.name, [identity, *objects]))
                del objects
            entry = {
                "at": stix_time(now),
                "source": name,
                "shards": settings.shards,
                "previous_full_read": None if previous is None else stix_time(previous),
                "interval_seconds": None
                if previous is None
                else round((now - previous).total_seconds()),
                "indicators_read": indicators,
                "skipped": skipped,
                "active": self.store.active_count(name),
                "added": added,
                "changed": changed,
                "ended": ended,
                "missing": self.store.missing(name),
                "expire_after_missing": self.config.expire_after_missing,
                "delta": {
                    "objects": delta_objects,
                    "transfers": len(delta),
                    "bytes": sum(size for size, _ in delta),
                    "decoded_bytes": sum(size for _, size in delta),
                },
                "snapshot": {
                    "objects": snapshot_objects,
                    "transfers": len(snapshot),
                    "bytes": sum(size for size, _ in snapshot),
                    "decoded_bytes": sum(size for _, size in snapshot),
                },
            }
            line = json.dumps(entry, sort_keys=True) + "\n"
            append_bounded(self.config.state_dir / DELTA_LOG, line.encode(), MAX_DELTA_LOG_BYTES)
        except (OSError, sqlite3.Error, CrossfeedError) as error:
            log.warning("delta log for %s not written: %s", name, error)
            return
        log.info(
            "delta log %s: %d added, %d changed, %d ended; delta %d bytes, snapshot %d bytes "
            "(measured in %.1f s)",
            name,
            added,
            changed,
            ended,
            entry["delta"]["bytes"],
            entry["snapshot"]["bytes"],
            time.monotonic() - started,
        )

    def plan(self) -> list[tuple[Stream, bool]]:
        """The streams to package this cycle, in sending order, each with a closing flag."""
        wanted = self.streams()
        known = {record.stream.name: record for record in self.store.streams()}
        names = {stream.name for stream in wanted}
        opening = [stream for stream in wanted if stream.name not in known]
        staying = [stream for stream in wanted if stream.name in known]
        closing = [
            record.stream
            for record in known.values()
            if record.open and record.stream.name not in names
        ]
        return [(stream, False) for stream in opening + staying] + [
            (stream, True) for stream in closing
        ]

    def snapshot_due(
        self, stream: Stream, record: StreamRecord | None, state: ProducerState, now: datetime
    ) -> bool:
        if record is None or not record.open or record.stream.shards != stream.shards:
            # New, reopened, or its source was resharded: its content is not what the
            # receiver holds for it.
            return True
        last = self.store.last_snapshot(stream.name, state.epoch)
        if state.sequence == 0 or last is None:
            return True
        # Each stream snapshots once per interval at a phase of its own, so the streams'
        # snapshots spread over the interval instead of all landing in one cycle. After a
        # snapshot off its phase (the first one, or one forced by a change), the stream waits
        # half an interval and then for its next phase: at most one and a half intervals.
        every = self.config.snapshot_every_seconds
        wanted = self.streams()
        phase = every * wanted.index(stream) / len(wanted) if stream in wanted else 0

        settled = (last + timedelta(seconds=every / 2)).timestamp()
        due = phase + math.ceil((settled - phase) / every) * every
        return now.timestamp() >= due

    def package(self, stream: Stream, now: datetime, closing: bool = False) -> Transfer | None:
        config = self.config
        packager = self.packager(stream.name)
        state = ProducerState.load(packager.state_path)
        latest = self.store.latest_sent(stream.name)
        if latest is not None and latest > (state.epoch, state.sequence):
            # The state file was lost or restored from an old copy; reusing its numbers
            # would hand out a sequence twice.
            raise StoreError(
                f"producer state {state.epoch}/{state.sequence} of {stream.name} is behind the "
                f"last transfer {latest[0]}/{latest[1]}; raise the epoch in {packager.state_path}"
            )
        if closing:
            kind, objects, bundle = Kind.SNAPSHOT, [], []
        else:
            records = {record.stream.name: record for record in self.store.streams()}
            snapshot = self.snapshot_due(stream, records.get(stream.name), state, now)
            kind = Kind.SNAPSHOT if snapshot else Kind.DELTA
            objects = (
                self.store.snapshot_objects(stream)
                if snapshot
                else self.store.pending_objects(stream)
            )
            if not objects and not snapshot:
                return None
            bundle = [source_identity(stream.source), *objects]
        try:
            transfer, decoded = packager.build_measured(
                bundle, kind, config.max_payload_bytes, config.max_decoded_bytes
            )
        except TransferTooLarge as error:
            if kind is Kind.SNAPSHOT:
                self.store.record_snapshot_size(stream, error.decoded_bytes)
            raise
        if decoded > NEAR_LIMIT * config.max_decoded_bytes:
            log.warning(
                "%s %s decodes to %d bytes, over %d %% of the %d byte limit; raise shards for %s",
                stream.name,
                kind,
                decoded,
                NEAR_LIMIT * 100,
                config.max_decoded_bytes,
                stream.source,
            )
        manifest = transfer.manifest
        write_outbox(self.outbox, transfer, config.outbox_keep)
        self.store.mark_sent(
            stream,
            manifest.epoch,
            manifest.sequence,
            str(kind),
            manifest.created,
            [obj["id"] for obj in objects],
            closing=closing,
            decoded_bytes=decoded,
        )
        log.info(
            "transfer %s/%d/%d %s%s: %d objects, %d bytes, %d decoded",
            manifest.stream,
            manifest.epoch,
            manifest.sequence,
            kind,
            " (closing the stream)" if closing else "",
            len(objects),
            manifest.payload.size,
            decoded,
        )
        return transfer

    def carousel(self, streams: Iterable[Stream]) -> dict[str, list[tuple[int, int]]]:
        """Per stream, the (epoch, sequence) of the deltas to repeat this cycle."""
        if self.repeat is None:
            return {}
        chosen = {}
        for stream in streams:
            deltas = self.store.deltas_since_snapshot(stream.name, self.config.send.carousel)
            if deltas:
                chosen[stream.name] = deltas
        return chosen

    def send_carousel(self, carousel: dict[str, list[tuple[int, int]]], cycle: LinkCounts) -> None:
        """Send each chosen delta once more, from the copy in the outbox.

        The receiver drops a copy of a transfer it already has before verifying it again, and
        applies one it lost, which lets every later delta of the stream that was waiting for
        it through as well. Snapshots are never repeated: they are large, and the next one is
        at most an interval away.
        """
        if self.repeat is None:
            return
        for stream, positions in carousel.items():
            for epoch, sequence in positions:
                stem = f"{stream}-{epoch:06d}-{sequence:012d}"
                try:
                    envelope = (self.outbox / f"{stem}.envelope.json").read_bytes()
                    payload = (self.outbox / f"{stem}.payload").read_bytes()
                except OSError as error:
                    log.warning("cannot repeat %s: %s", stem, error)
                    continue
                try:
                    cycle.carousel_bytes += self.repeat(envelope, payload) or 0
                    cycle.carousel_transfers += 1
                except OSError as error:
                    log.error("repeating %s failed: %s", stem, error)
        if cycle.carousel_transfers:
            log.info(
                "carousel: %d deltas repeated, %d bytes",
                cycle.carousel_transfers,
                cycle.carousel_bytes,
            )

    def write_metrics(self, now: datetime) -> None:
        """A small status file for monitoring; nothing reads it back."""
        limit = NEAR_LIMIT * self.config.max_decoded_bytes
        streams = {}
        for record in self.store.streams():
            name = record.stream.name
            near = record.snapshot_bytes is not None and record.snapshot_bytes > limit
            latest = self.store.latest_sent(name)
            streams[name] = {
                "open": record.open,
                "shards": record.stream.shards,
                "epoch": latest[0] if latest else None,
                "sequence": latest[1] if latest else None,
                "snapshot_bytes": record.snapshot_bytes,
                "near_limit": near,
            }
        report = {
            "updated": stix_time(now),
            "objects": self.store.counts(),
            "peak_rss_bytes": peak_rss_bytes(),
            "near_limit": sorted(n for n, s in streams.items() if s["near_limit"]),
            "streams": streams,
            "link": {
                "since": stix_time(self.started),
                "total": dataclasses.asdict(self.link),
                "last_cycle": dataclasses.asdict(self.last_cycle),
            },
        }
        text = json.dumps(report, indent=2, sort_keys=True) + "\n"
        write_atomic(self.config.state_dir / "metrics.json", text.encode(), durable=False)

    def run_once(self) -> list[Transfer]:
        now = self.clock()
        self.collect(now)
        aged = self.store.expire_aged(now, self.config.expire_after_days)
        if aged:
            log.info("%d indicators expired by age", aged)
        sent = []
        cycle = LinkCounts()
        plan = self.plan()
        # Chosen before this cycle's transfers are recorded, so that a delta goes out new in
        # one cycle and as a repeat only from the next one on.
        carousel = self.carousel(stream for stream, closing in plan if not closing)
        for stream, closing in plan:
            try:
                transfer = self.package(stream, now, closing)
            except CrossfeedError as error:
                log.error("packaging %s failed: %s", stream.name, error)
                continue
            if transfer is None:
                continue
            sent.append(transfer)
            if transfer.manifest.kind is Kind.SNAPSHOT:
                # Everything the stream's earlier deltas carried is in the snapshot.
                carousel.pop(stream.name, None)
            try:
                cycle.transfers += 1
                cycle.transfer_bytes += self.send(transfer) or 0
            except OSError as error:
                # The transfer stays in the outbox; the next snapshot covers it anyway.
                log.error("sending %s failed: %s", outbox_stem(transfer), error)
        if not sent:
            log.info("no changes on any stream; nothing to send")
        self.send_carousel(carousel, cycle)
        self.last_cycle = cycle
        self.link.add(cycle)
        pruned = self.store.prune(now, self.config.prune_inactive_after_days, self.streams())
        if pruned:
            log.info("%d inactive indicators pruned from the store", pruned)
        self.write_metrics(now)
        return sent

    def run_forever(self, stop: threading.Event) -> None:
        log.info("low side running, cycle every %d seconds", self.config.cycle_seconds)
        while not stop.is_set():
            self.run_once()
            stop.wait(self.config.cycle_seconds)
        log.info("low side stopped; %s", self.store.counts())
