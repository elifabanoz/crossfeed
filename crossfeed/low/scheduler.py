"""The low side loop: collect from due sources, store, package one transfer, send it.

One cycle sends at most one transfer. A snapshot goes out as the first transfer of an epoch
and whenever the last one is older than the snapshot interval; otherwise a delta carries the
objects that changed since the previous transfer, and nothing is sent when nothing changed.

A source that fails is logged and skipped; the others still run and the cycle still sends.
A failed read is not recorded as a run, so it is retried in the next cycle. Every transfer
is also written to the outbox directory for diodes that carry files rather than datagrams.
"""

import logging
import threading
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

from crossfeed.contract import Kind, Transfer
from crossfeed.errors import CrossfeedError
from crossfeed.low.config import ConfigError, LowConfig, SourceConfig
from crossfeed.low.packager import Packager, ProducerState
from crossfeed.low.sources.base import Mode, Source
from crossfeed.low.store import Store, StoreError
from crossfeed.stix import producer_identity

log = logging.getLogger(__name__)

Sender = Callable[[Transfer], None]


def outbox_stem(transfer: Transfer) -> str:
    manifest = transfer.manifest
    return f"{manifest.stream}-{manifest.epoch:06d}-{manifest.sequence:012d}"


def write_outbox(outbox: Path, transfer: Transfer, keep: int) -> None:
    outbox.mkdir(parents=True, exist_ok=True)
    stem = outbox_stem(transfer)
    (outbox / f"{stem}.envelope.json").write_bytes(transfer.envelope)
    (outbox / f"{stem}.payload").write_bytes(transfer.payload)
    # Names sort by epoch and sequence; keep only the newest transfers.
    for old in sorted(outbox.glob("*.envelope.json"))[:-keep]:
        old.unlink()
        old.with_name(old.name.removesuffix(".envelope.json") + ".payload").unlink(missing_ok=True)


class LowRunner:
    def __init__(
        self,
        config: LowConfig,
        sources: Sequence[tuple[SourceConfig, Source]],
        store: Store,
        packager: Packager,
        send: Sender,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        for settings, source in sources:
            if settings.full_every_seconds and Mode.FULL not in source.modes:
                raise ConfigError(f"{settings.name} cannot be read in full mode")
            if settings.recent_every_seconds and Mode.RECENT not in source.modes:
                raise ConfigError(f"{settings.name} cannot be read in recent mode")
        self.config = config
        self.sources = list(sources)
        self.store = store
        self.packager = packager
        self.send = send
        self.clock = clock
        self.outbox = config.state_dir / "outbox"

    def due(self, settings: SourceConfig, mode: Mode, now: datetime) -> bool:
        every = settings.full_every_seconds if mode is Mode.FULL else settings.recent_every_seconds
        if every <= 0:
            return False
        last = self.store.last_run(settings.name, mode)
        return last is None or now - last >= timedelta(seconds=every)

    def collect(self, now: datetime) -> None:
        for settings, source in self.sources:
            for mode in (Mode.FULL, Mode.RECENT):
                if not self.due(settings, mode, now):
                    continue
                try:
                    source.skipped = 0
                    indicators = list(source.parse(source.fetch(mode), mode))
                    result = self.store.apply(
                        settings.name,
                        mode,
                        indicators,
                        now,
                        self.config.producer,
                        self.config.revoke_after_missing,
                    )
                except CrossfeedError as error:
                    log.error("collect %s %s failed: %s", settings.name, mode, error)
                    continue
                except Exception:
                    log.exception("collect %s %s failed", settings.name, mode)
                    continue
                log.info(
                    "collect %s %s: %d indicators, %d skipped, %d added, %d updated, "
                    "%d revoked, %d refused at the object limit, %d seen after revocation",
                    settings.name,
                    mode,
                    len(indicators),
                    source.skipped,
                    result.added,
                    result.updated,
                    result.revoked,
                    result.refused,
                    result.seen_after_revocation,
                )
                if result.refused:
                    log.warning("store is full (%d objects)", self.config.max_objects)
                # A full read settles one choice; a recent read right after it adds nothing.
                break

    def package(self, now: datetime) -> Transfer | None:
        config = self.config
        state = ProducerState.load(self.packager.state_path)
        latest = self.store.latest_sent(config.stream)
        if latest is not None and latest > (state.epoch, state.sequence):
            # The state file was lost or restored from an old copy; reusing its numbers
            # would hand out a sequence twice.
            raise StoreError(
                f"producer state {state.epoch}/{state.sequence} is behind the last transfer "
                f"{latest[0]}/{latest[1]}; raise the epoch in {self.packager.state_path}"
            )
        last = self.store.last_snapshot(config.stream, state.epoch)
        snapshot = (
            state.sequence == 0
            or last is None
            or now - last >= timedelta(seconds=config.snapshot_every_seconds)
        )
        kind = Kind.SNAPSHOT if snapshot else Kind.DELTA
        objects = self.store.active_objects() if snapshot else self.store.pending_objects()
        if not objects and not snapshot:
            log.info("no changes since the last transfer; nothing to send")
            return None
        identity = producer_identity(config.producer, now)
        transfer = self.packager.build([identity, *objects], kind, config.max_payload_bytes)
        manifest = transfer.manifest
        write_outbox(self.outbox, transfer, config.outbox_keep)
        self.store.mark_sent(
            manifest.stream,
            manifest.epoch,
            manifest.sequence,
            str(kind),
            manifest.created,
            [obj["id"] for obj in objects],
        )
        log.info(
            "transfer %s/%d/%d %s: %d objects, %d bytes",
            manifest.stream,
            manifest.epoch,
            manifest.sequence,
            kind,
            len(objects),
            manifest.payload.size,
        )
        return transfer

    def run_once(self) -> Transfer | None:
        now = self.clock()
        self.collect(now)
        try:
            transfer = self.package(now)
        except CrossfeedError as error:
            log.error("packaging failed: %s", error)
            return None
        if transfer is not None:
            try:
                self.send(transfer)
            except OSError as error:
                # The transfer stays in the outbox; the next snapshot covers it anyway.
                log.error("sending %s failed: %s", outbox_stem(transfer), error)
        return transfer

    def run_forever(self, stop: threading.Event) -> None:
        log.info("low side running, cycle every %d seconds", self.config.cycle_seconds)
        while not stop.is_set():
            self.run_once()
            stop.wait(self.config.cycle_seconds)
        log.info("low side stopped; %s", self.store.counts())
