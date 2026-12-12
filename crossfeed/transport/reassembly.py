"""Rebuild transfers from frames that may arrive lost, duplicated or out of order.

The reassembler is bounded in every dimension an untrusted sender could inflate: number of
transfers in flight, bytes per transfer, and time a partial transfer may linger. It knows
nothing about manifests or signatures; it only hands complete (envelope, payload) pairs to
the layer above, which verifies them.
"""

import hashlib
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field

from crossfeed.errors import FrameError
from crossfeed.transport import fec
from crossfeed.transport.frame import Frame, FrameType, decode


@dataclass(frozen=True)
class Assembled:
    transfer_id: bytes
    envelope: bytes
    payload: bytes
    recovered_blocks: int


@dataclass
class ReassemblyStats:
    frames: int = 0
    malformed: int = 0
    inconsistent: int = 0
    rejected_oversize: int = 0
    already_completed: int = 0
    evicted: int = 0
    recovered_blocks: int = 0
    completed: int = 0


@dataclass
class _Partial:
    geometry: tuple[int, int, int, int]
    touched: float
    envelope: bytes | None = None
    blocks: dict[int, bytes] = field(default_factory=dict)
    parity: dict[int, bytes] = field(default_factory=dict)
    recovered: int = 0


def _geometry(frame: Frame) -> tuple[int, int, int, int]:
    return (frame.payload_length, frame.block_count, frame.block_size, frame.group_size)


class Reassembler:
    def __init__(
        self,
        max_in_flight: int = 32,
        max_transfer_bytes: int = 64 * 1024 * 1024,
        partial_ttl_seconds: float = 900.0,
        completed_memory: int = 4096,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_in_flight = max_in_flight
        self.max_transfer_bytes = max_transfer_bytes
        self.partial_ttl = partial_ttl_seconds
        self.completed_memory = completed_memory
        self.clock = clock
        self.stats = ReassemblyStats()
        self._partials: OrderedDict[bytes, _Partial] = OrderedDict()
        self._completed: OrderedDict[bytes, None] = OrderedDict()

    @property
    def in_flight(self) -> int:
        return len(self._partials)

    def feed(self, datagram: bytes) -> Assembled | None:
        self.stats.frames += 1
        try:
            frame = decode(datagram)
        except FrameError:
            self.stats.malformed += 1
            return None
        return self.feed_frame(frame)

    def feed_frame(self, frame: Frame) -> Assembled | None:
        self._expire()
        key = frame.transfer_id
        if key in self._completed:
            self.stats.already_completed += 1
            return None
        if frame.payload_length > self.max_transfer_bytes:
            self.stats.rejected_oversize += 1
            return None

        partial = self._partials.get(key)
        if partial is None:
            partial = self._admit(key, frame)
        elif partial.geometry != _geometry(frame):
            self.stats.inconsistent += 1
            return None
        partial.touched = self.clock()
        self._partials.move_to_end(key)

        if not self._store(partial, frame):
            self.stats.inconsistent += 1
            return None
        self._try_recover(partial, frame)
        return self._complete(key, partial)

    def _admit(self, key: bytes, frame: Frame) -> _Partial:
        while len(self._partials) >= self.max_in_flight:
            self._partials.popitem(last=False)
            self.stats.evicted += 1
        partial = _Partial(geometry=_geometry(frame), touched=self.clock())
        self._partials[key] = partial
        return partial

    @staticmethod
    def _store(partial: _Partial, frame: Frame) -> bool:
        count, size = frame.block_count, frame.block_size
        if frame.type is FrameType.MANIFEST:
            # The transfer id is derived from the envelope, so a forged envelope is cheap to spot.
            if hashlib.sha256(frame.body).digest()[:16] != frame.transfer_id:
                return False
            partial.envelope = partial.envelope or frame.body
            return True
        if frame.type is FrameType.DATA:
            last = count - 1
            expected = frame.payload_length - last * size if frame.index == last else size
            if frame.index > last or len(frame.body) != expected:
                return False
            partial.blocks.setdefault(frame.index, frame.body)
            return True
        groups = fec.group_count(frame.group_size, count)
        if frame.index >= groups or len(frame.body) != size:
            return False
        partial.parity.setdefault(frame.index, frame.body)
        return True

    def _try_recover(self, partial: _Partial, frame: Frame) -> None:
        if not frame.group_size or frame.type is FrameType.MANIFEST:
            return
        group = frame.index if frame.type is FrameType.PARITY else frame.index // frame.group_size
        parity = partial.parity.get(group)
        if parity is None:
            return
        members = fec.group_range(group, frame.group_size, frame.block_count)
        missing = [index for index in members if index not in partial.blocks]
        if len(missing) != 1:
            return
        index = missing[0]
        present = [partial.blocks[i] for i in members if i != index]
        block = fec.recover(parity, present, frame.block_size)
        if index == frame.block_count - 1:
            block = block[: frame.payload_length - index * frame.block_size]
        partial.blocks[index] = block
        partial.recovered += 1
        self.stats.recovered_blocks += 1

    def _complete(self, key: bytes, partial: _Partial) -> Assembled | None:
        payload_length, block_count, _, _ = partial.geometry
        if partial.envelope is None or len(partial.blocks) < block_count:
            return None
        payload = b"".join(partial.blocks[index] for index in range(block_count))
        del self._partials[key]
        if len(payload) != payload_length:
            self.stats.inconsistent += 1
            return None
        self._completed[key] = None
        while len(self._completed) > self.completed_memory:
            self._completed.popitem(last=False)
        self.stats.completed += 1
        return Assembled(key, partial.envelope, payload, partial.recovered)

    def forget_completed(self, key: bytes) -> None:
        """Allow a transfer to be reassembled again, e.g. after it failed verification."""
        self._completed.pop(key, None)

    def _expire(self) -> None:
        deadline = self.clock() - self.partial_ttl
        while self._partials:
            key, oldest = next(iter(self._partials.items()))
            if oldest.touched >= deadline:
                break
            del self._partials[key]
            self.stats.evicted += 1
