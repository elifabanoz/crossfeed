"""High side: verify assembled transfers and apply them in stream order."""

import logging
from collections.abc import Sequence
from dataclasses import dataclass, field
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
from crossfeed.high.sinks import Sink
from crossfeed.statefile import read_state, write_state
from crossfeed.transport import Assembled

log = logging.getLogger(__name__)


@dataclass
class Outcome:
    transfer_id: str
    verdict: Verdict | None
    manifest: Manifest | None = None
    rejected: str | None = None
    applied: list[Manifest] = field(default_factory=list)


class Intake:
    def __init__(
        self,
        trust: TrustStore,
        state_path: Path,
        sinks: Sequence[Sink],
        max_pending_per_stream: int = 256,
        max_decoded_bytes: int = 256 * 1024 * 1024,
        allow_list: AllowList | None = None,
    ) -> None:
        self.trust = trust
        self.allow_list = allow_list
        self.state_path = state_path
        self.sinks = list(sinks)
        self.max_pending = max_pending_per_stream
        self.max_decoded_bytes = max_decoded_bytes
        self.positions = self._load_positions()
        self.pending: dict[str, dict[Position, tuple[Manifest, dict[str, Any]]]] = {}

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
            return Outcome(identifier, None, rejected=str(error))

        verdict = classify(self.positions.get(manifest.stream), manifest)
        outcome = Outcome(identifier, verdict, manifest)
        if verdict is Verdict.APPLY:
            self._apply(manifest, bundle)
            outcome.applied.append(manifest)
            outcome.applied.extend(self._drain(manifest.stream))
        elif verdict is Verdict.GAP:
            self._buffer(manifest, bundle)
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
        self._save_positions()
        waiting = self.pending.get(manifest.stream, {})
        for stale in [p for p in waiting if p <= position or p.epoch < position.epoch]:
            del waiting[stale]

    def _drain(self, stream: str) -> list[Manifest]:
        applied = []
        waiting = self.pending.get(stream, {})
        while True:
            current = self.positions[stream]
            following = waiting.pop(Position(current.epoch, current.sequence + 1), None)
            if following is None:
                return applied
            manifest, bundle = following
            self._apply(manifest, bundle)
            applied.append(manifest)

    def _buffer(self, manifest: Manifest, bundle: dict[str, Any]) -> None:
        if manifest.kind is Kind.SNAPSHOT:
            return
        waiting = self.pending.setdefault(manifest.stream, {})
        waiting[Position(manifest.epoch, manifest.sequence)] = (manifest, bundle)
        while len(waiting) > self.max_pending:
            # Keep the oldest positions: they are the ones that unblock progress.
            del waiting[max(waiting)]

    def _load_positions(self) -> dict[str, Position]:
        data = read_state(self.state_path, {"streams": {}})
        return {
            name: Position(int(value["epoch"]), int(value["sequence"]))
            for name, value in data.get("streams", {}).items()
        }

    def _save_positions(self) -> None:
        streams = {
            name: {"epoch": position.epoch, "sequence": position.sequence}
            for name, position in sorted(self.positions.items())
        }
        write_state(self.state_path, {"streams": streams})
