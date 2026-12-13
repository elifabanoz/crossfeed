"""High side: verify assembled transfers and apply them in stream order."""

import logging
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from crossfeed.contract import (
    Kind,
    Manifest,
    Position,
    TrustStore,
    Verdict,
    classify,
    decode_payload,
    open_envelope,
)
from crossfeed.errors import ContractError
from crossfeed.high.allowlist import AllowList
from crossfeed.high.pending import PendingSpool
from crossfeed.high.sinks import Sink
from crossfeed.statefile import read_state, write_state
from crossfeed.stix.normalize import stix_time
from crossfeed.transport import Assembled

log = logging.getLogger(__name__)


@dataclass
class Outcome:
    transfer_id: str
    verdict: Verdict | None
    manifest: Manifest | None = None
    rejected: str | None = None
    applied: list[Manifest] = field(default_factory=list)


@dataclass
class StreamStatus:
    """What the receiver knows of a stream besides its position, by its own clock."""

    applied_at: str | None = None
    # False after an empty snapshot: the producer closed the stream and sends no more.
    open: bool = True


class Intake:
    def __init__(
        self,
        trust: TrustStore,
        state_path: Path,
        sinks: Sequence[Sink],
        max_pending_per_stream: int = 256,
        max_decoded_bytes: int = 256 * 1024 * 1024,
        allow_list: AllowList | None = None,
        pending_dir: Path | None = None,
        max_pending_bytes: int = 1024 * 1024 * 1024,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.clock = clock
        # Transfers by outcome since start: rejected, and each verdict; "applied" also
        # counts deltas applied from the spool.
        self.counts: Counter[str] = Counter()
        self.status: dict[str, StreamStatus] = {}
        self.trust = trust
        self.allow_list = allow_list
        self.state_path = state_path
        self.sinks = list(sinks)
        self.max_decoded_bytes = max_decoded_bytes
        self.positions = self._load_positions()
        self.pending = PendingSpool(
            pending_dir or state_path.parent / "pending", max_pending_per_stream, max_pending_bytes
        )

    def resume(self) -> list[Manifest]:
        """Apply what the spool kept across a restart and is now next in line."""
        applied = []
        for stream in self.pending.streams():
            if stream in self.positions:
                self.pending.discard_up_to(stream, self.positions[stream])
                applied.extend(self._drain(stream))
        return applied

    def refresh_allow_list(self, force: bool = False) -> None:
        """Read the allow list again if it changed (or if forced, as on SIGHUP), and have
        the sinks republish their views if its entries changed."""
        if self.allow_list is not None and self.allow_list.refresh(force):
            for sink in self.sinks:
                republish = getattr(sink, "republish", None)
                if republish is not None:
                    republish()

    def handle(self, assembled: Assembled) -> Outcome:
        identifier = assembled.transfer_id.hex()
        self.refresh_allow_list()
        try:
            manifest = open_envelope(assembled.envelope, self.trust)
            bundle = decode_payload(manifest, assembled.payload, self.max_decoded_bytes)
        except ContractError as error:
            log.warning("transfer %s rejected: %s", identifier, error)
            self.counts["rejected"] += 1
            return Outcome(identifier, None, rejected=str(error))

        verdict = classify(self.positions.get(manifest.stream), manifest)
        self.counts[str(verdict)] += 1
        outcome = Outcome(identifier, verdict, manifest)
        if verdict is Verdict.APPLY:
            self._apply(manifest, bundle)
            outcome.applied.append(manifest)
            outcome.applied.extend(self._drain(manifest.stream))
        elif verdict is Verdict.GAP and manifest.kind is Kind.DELTA:
            # Kept as received; a snapshot never waits, the next one supersedes it anyway.
            self.pending.put(manifest, assembled.envelope, assembled.payload)
        log.info(
            "transfer %s %s/%d/%d %s -> %s",
            identifier,
            manifest.stream,
            manifest.epoch,
            manifest.sequence,
            manifest.kind,
            verdict,
        )
        return outcome

    def _apply(self, manifest: Manifest, bundle: dict[str, Any]) -> None:
        for sink in self.sinks:
            sink.apply(manifest, bundle)
        position = Position(manifest.epoch, manifest.sequence)
        self.positions[manifest.stream] = position
        status = self.status.setdefault(manifest.stream, StreamStatus())
        status.applied_at = stix_time(self.clock())
        if manifest.kind is Kind.SNAPSHOT:
            status.open = manifest.payload.object_count > 0
        self.counts["applied"] += 1
        self._save_positions()
        self.pending.discard_up_to(manifest.stream, position)

    def _drain(self, stream: str) -> list[Manifest]:
        applied = []
        while True:
            current = self.positions[stream]
            expected = Position(current.epoch, current.sequence + 1)
            entry = self.pending.take(stream, expected)
            if entry is None:
                return applied
            # Verified again: the spool is only a file on disk.
            try:
                manifest = open_envelope(entry.envelope, self.trust)
                bundle = decode_payload(manifest, entry.payload, self.max_decoded_bytes)
                if (manifest.stream, Position(manifest.epoch, manifest.sequence)) != (
                    stream,
                    expected,
                ):
                    raise ContractError("spooled transfer is not the one its name says")
            except ContractError as error:
                log.warning("pending %s %s dropped: %s", stream, expected, error)
                return applied
            self._apply(manifest, bundle)
            applied.append(manifest)
            log.info("pending %s/%d/%d applied", stream, expected.epoch, expected.sequence)

    def _load_positions(self) -> dict[str, Position]:
        data = read_state(self.state_path, {"streams": {}})
        positions = {}
        for name, value in data.get("streams", {}).items():
            positions[name] = Position(int(value["epoch"]), int(value["sequence"]))
            self.status[name] = StreamStatus(value.get("applied_at"), bool(value.get("open", True)))
        return positions

    def _save_positions(self) -> None:
        streams = {}
        for name, position in sorted(self.positions.items()):
            status = self.status.get(name, StreamStatus())
            streams[name] = {
                "epoch": position.epoch,
                "sequence": position.sequence,
                "applied_at": status.applied_at,
                "open": status.open,
            }
        write_state(self.state_path, {"streams": streams})
