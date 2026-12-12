"""Low side: turn STIX objects into signed, numbered transfers."""

import hashlib
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from crossfeed import __version__
from crossfeed.contract import Encoding, Kind, Manifest, Payload, Transfer, seal
from crossfeed.contract.canonical import canonical_json
from crossfeed.contract.envelope import encode_canonical
from crossfeed.contract.manifest import format_time
from crossfeed.errors import CrossfeedError
from crossfeed.statefile import read_state, write_state
from crossfeed.stix.normalize import NAMESPACE


class TransferTooLarge(CrossfeedError):
    """The encoded payload exceeds the configured size limit."""


@dataclass
class ProducerState:
    epoch: int = 1
    sequence: int = 0

    @classmethod
    def load(cls, path: Path) -> "ProducerState":
        data = read_state(path, {})
        return cls(epoch=int(data.get("epoch", 1)), sequence=int(data.get("sequence", 0)))

    def save(self, path: Path) -> None:
        write_state(path, {"epoch": self.epoch, "sequence": self.sequence})


class Packager:
    """Numbers, encodes and signs transfers for one stream.

    The sequence counter is persisted before a transfer is returned, so a number is never
    issued twice even if the process dies right after. If the state file is lost, start a
    new epoch (raise it by hand) and send a snapshot first; receivers ignore deltas from an
    epoch they have not seen a snapshot for.
    """

    def __init__(
        self,
        stream: str,
        producer_id: str,
        private_key: Ed25519PrivateKey,
        state_path: Path,
        encoding: Encoding = Encoding.GZIP,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.stream = stream
        self.producer_id = producer_id
        self.private_key = private_key
        self.state_path = state_path
        self.encoding = encoding
        self.clock = clock

    def build(
        self,
        objects: Sequence[dict[str, Any]],
        kind: Kind,
        max_payload_bytes: int | None = None,
        max_decoded_bytes: int | None = None,
    ) -> Transfer:
        state = ProducerState.load(self.state_path)
        if kind is Kind.DELTA and state.sequence == 0:
            raise ValueError("the first transfer of an epoch must be a snapshot")
        sequence = state.sequence + 1
        bundle = {
            "type": "bundle",
            "id": f"bundle--{uuid.uuid5(NAMESPACE, f'{self.stream}:{state.epoch}:{sequence}')}",
            "objects": list(objects),
        }
        raw = canonical_json(bundle)
        # Checked before the sequence is persisted: a number that is issued but never sent
        # would leave the receiver waiting on a gap until the next snapshot. The decoded size
        # matters as much as the encoded one: a receiver refuses a payload that expands past
        # its own limit, and it cannot tell the producer.
        if max_decoded_bytes is not None and len(raw) > max_decoded_bytes:
            raise TransferTooLarge(
                f"{kind} decodes to {len(raw)} bytes, limit is {max_decoded_bytes}"
            )
        payload = encode_canonical(raw, self.encoding)
        if max_payload_bytes is not None and len(payload) > max_payload_bytes:
            raise TransferTooLarge(
                f"{kind} payload is {len(payload)} bytes, limit is {max_payload_bytes}"
            )
        manifest = Manifest(
            stream=self.stream,
            epoch=state.epoch,
            sequence=sequence,
            kind=kind,
            created=format_time(self.clock()),
            producer_id=self.producer_id,
            producer_version=__version__,
            payload=Payload(
                encoding=self.encoding,
                size=len(payload),
                sha256=hashlib.sha256(payload).hexdigest(),
                object_count=len(bundle["objects"]),
            ),
        )
        envelope = seal(manifest, self.private_key)
        state.sequence = sequence
        state.save(self.state_path)
        return Transfer(manifest=manifest, envelope=envelope, payload=payload)
