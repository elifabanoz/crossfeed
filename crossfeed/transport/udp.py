"""UDP sender and receiver.

The sender never reads from its socket: a data diode has no return path, so nothing on the
low side may depend on an answer. Reliability comes from parity frames and from sending
each transfer in several rounds; pacing keeps the sender below the diode's line rate, which
is the most common cause of loss on real hardware. ``RoundScheduler`` sends the rounds of small
transfers minutes apart, so that one outage does not take them all (ADR 8).

The receiver reads the socket on a thread of its own and hands datagrams to the processing
thread through a bounded queue. Most loss on commodity one-way links happens at the receiver,
when it does not read its socket fast enough and the kernel buffer overflows; verifying and
applying a large snapshot takes seconds, and the next transfer's datagrams must not wait
for it in the kernel. What the queue cannot hold is dropped and counted.
"""

import heapq
import itertools
import logging
import queue
import socket
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field

from crossfeed.transport.frame import HEADER_SIZE
from crossfeed.transport.reassembly import Assembled, Reassembler

log = logging.getLogger(__name__)


class Pacer:
    """Token bucket limiting bytes per second; rate 0 disables pacing."""

    def __init__(
        self,
        bytes_per_second: int,
        burst_bytes: int = 64 * 1024,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.rate = bytes_per_second
        self.burst = burst_bytes
        self.clock = clock
        self.sleep = sleep
        self.tokens = float(burst_bytes)
        self.last = clock()

    def wait(self, size: int) -> None:
        if self.rate <= 0:
            return
        while True:
            now = self.clock()
            self.tokens = min(self.burst, self.tokens + (now - self.last) * self.rate)
            self.last = now
            if self.tokens >= size:
                self.tokens -= size
                return
            self.sleep((size - self.tokens) / self.rate)


@dataclass(frozen=True)
class SendOptions:
    host: str
    port: int
    rounds: int = 3
    bytes_per_second: int = 10 * 1024 * 1024
    round_gap_seconds: float = 0.5


def send_frames(frames: list[bytes], options: SendOptions) -> int:
    pacer = Pacer(options.bytes_per_second)
    sent = 0
    family, _, _, _, address = socket.getaddrinfo(
        options.host, options.port, type=socket.SOCK_DGRAM
    )[0]
    # Deliberately not connect()ed: a connected UDP socket reports ICMP errors from the far
    # side (port unreachable) on the next send, which would make the sender react to a
    # return channel. An unconnected socket with sendto() never sees them.
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        for round_number in range(options.rounds):
            for frame in frames:
                pacer.wait(len(frame))
                sock.sendto(frame, address)
                sent += 1
            log.debug("round %d/%d sent %d frames", round_number + 1, options.rounds, len(frames))
            if round_number + 1 < options.rounds:
                time.sleep(options.round_gap_seconds)
    return sent


@dataclass(order=True)
class _Job:
    due: float
    order: int
    frames: list[bytes] = field(compare=False)
    rounds: int = field(compare=False, default=1)


@dataclass
class SenderStats:
    """Counted by the sending thread; read by anyone, as plain integers."""

    datagrams: int = 0
    bytes: int = 0
    failed_rounds: int = 0


class RoundScheduler:
    """Sends the rounds of transfers now or later, from one thread with one pacer.

    A large transfer goes out in ``options.rounds`` rounds back to back, half a second apart,
    as ``send_frames`` does. A transfer smaller than ``spread_below_bytes`` is sent once at
    each of ``spread_offsets`` seconds instead: a delta is a few datagrams, and rounds half a
    second apart are lost together to any outage longer than that, of the link or of the
    receiver. Rounds minutes apart are not. ``repeat`` sends one round now, for transfers
    sent again later.

    All rounds share one socket and one pacer, so rounds that come due while a snapshot is
    going out wait for it instead of pushing the sender over the line rate.
    """

    def __init__(
        self,
        options: SendOptions,
        spread_below_bytes: int = 0,
        spread_offsets: Sequence[float] = (0.0,),
        *,
        clock: Callable[[], float] = time.monotonic,
        transmit: Callable[[bytes], None] | None = None,
    ) -> None:
        if not spread_offsets or spread_offsets[0] != 0:
            raise ValueError("spread offsets must start at 0")
        self.options = options
        self.spread_below_bytes = spread_below_bytes
        self.spread_offsets = tuple(spread_offsets)
        self.clock = clock
        self.stats = SenderStats()
        self._pacer = Pacer(options.bytes_per_second)
        self._jobs: list[_Job] = []
        self._order = itertools.count()
        self._ready = threading.Condition()
        self._closing = False
        self._hurry = False
        self._socket: socket.socket | None = None
        if transmit is None:
            family, _, _, _, address = socket.getaddrinfo(
                options.host, options.port, type=socket.SOCK_DGRAM
            )[0]
            # Not connect()ed, for the reason given in send_frames.
            self._socket = socket.socket(family, socket.SOCK_DGRAM)
            sock = self._socket

            def transmit(frame: bytes) -> None:
                sock.sendto(frame, address)

        self._transmit = transmit
        self._thread = threading.Thread(target=self._run, name="crossfeed-send", daemon=True)
        self._thread.start()

    def send(self, frames: list[bytes], payload_size: int) -> int:
        """Schedule every round of a new transfer; returns the datagram bytes they carry."""
        size = sum(len(frame) for frame in frames)
        if payload_size < self.spread_below_bytes:
            now = self.clock()
            for offset in self.spread_offsets:
                self._put(_Job(now + offset, next(self._order), frames))
            return size * len(self.spread_offsets)
        self._put(_Job(self.clock(), next(self._order), frames, self.options.rounds))
        return size * self.options.rounds

    def repeat(self, frames: list[bytes]) -> int:
        """Schedule one more round of a transfer sent before; returns its datagram bytes."""
        self._put(_Job(self.clock(), next(self._order), frames))
        return sum(len(frame) for frame in frames)

    @property
    def waiting(self) -> int:
        """Rounds scheduled and not yet sent."""
        with self._ready:
            return len(self._jobs)

    def last_due_in(self) -> float | None:
        """Seconds until the last scheduled round is due, or None if none is waiting."""
        with self._ready:
            if not self._jobs:
                return None
            return max(0.0, max(job.due for job in self._jobs) - self.clock())

    def close(self, wait: bool = True) -> None:
        """Stop after the scheduled rounds: at their times, or all at once with ``wait=False``."""
        with self._ready:
            self._closing = True
            self._hurry = self._hurry or not wait
            self._ready.notify_all()
        self._thread.join()
        if self._socket is not None:
            self._socket.close()

    def _put(self, job: _Job) -> None:
        with self._ready:
            if self._closing:
                raise RuntimeError("the sender is closed")
            heapq.heappush(self._jobs, job)
            self._ready.notify_all()

    def _run(self) -> None:
        while True:
            with self._ready:
                while True:
                    if not self._jobs:
                        if self._closing:
                            return
                        self._ready.wait()
                        continue
                    delay = self._jobs[0].due - self.clock()
                    if delay > 0 and not self._hurry:
                        self._ready.wait(delay)
                        continue
                    job = heapq.heappop(self._jobs)
                    break
            self._send(job)

    def _send(self, job: _Job) -> None:
        for number in range(job.rounds):
            if number:
                time.sleep(self.options.round_gap_seconds)
            try:
                for frame in job.frames:
                    self._pacer.wait(len(frame))
                    self._transmit(frame)
                    self.stats.datagrams += 1
                    self.stats.bytes += len(frame)
            except OSError as error:
                self.stats.failed_rounds += 1
                log.error("sending a round of %d frames failed: %s", len(job.frames), error)


# No frame is larger: blocks are at most 8192 bytes (ChunkingOptions), and so is the envelope.
LARGEST_FRAME = HEADER_SIZE + 8192


@dataclass
class SocketStats:
    """Counted by the reading thread; read by anyone, as plain integers."""

    datagrams: int = 0
    # Larger than any frame: dropped before they take room in the queue.
    oversize: int = 0
    # Dropped because the processing thread fell behind and the queue was full.
    queue_full: int = 0
    queue_peak: int = 0


def read_socket(
    sock: socket.socket,
    frames: queue.Queue,
    stats: SocketStats,
    stopping: threading.Event,
    errors: list[BaseException],
) -> None:
    overflowing = False
    try:
        while not stopping.is_set():
            try:
                datagram = sock.recv(65535)
            except TimeoutError:
                continue
            stats.datagrams += 1
            if len(datagram) > LARGEST_FRAME:
                stats.oversize += 1
                continue
            try:
                frames.put_nowait(datagram)
            except queue.Full:
                stats.queue_full += 1
                if not overflowing:
                    log.warning("receive queue full: datagrams are dropped until it drains")
                    overflowing = True
                continue
            size = frames.qsize()
            stats.queue_peak = max(stats.queue_peak, size)
            if overflowing and size < frames.maxsize // 2:
                overflowing = False
    except BaseException as error:  # handed to the processing thread, which raises it
        errors.append(error)


def receive_forever(
    bind: str,
    port: int,
    reassembler: Reassembler,
    on_transfer: Callable[[Assembled], None],
    receive_buffer_bytes: int = 8 * 1024 * 1024,
    should_stop: Callable[[], bool] = lambda: False,
    between: Callable[[], None] = lambda: None,
    queue_frames: int = 32768,
    stats: SocketStats | None = None,
) -> None:
    """Receive until ``should_stop`` returns true.

    A reading thread moves datagrams from the socket into a queue of at most
    ``queue_frames``; this thread reassembles them and calls ``on_transfer``. ``between``
    runs on this thread before every datagram and at least twice a second, for work that
    must not interleave with ``on_transfer``.
    """
    stats = SocketStats() if stats is None else stats
    frames: queue.Queue[bytes] = queue.Queue(queue_frames)
    stopping = threading.Event()
    errors: list[BaseException] = []
    family = socket.AF_INET6 if ":" in bind else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, receive_buffer_bytes)
        sock.bind((bind, port))
        # Short, so that the reading thread notices a stop quickly; it only costs idle wakeups.
        sock.settimeout(0.1)
        reader = threading.Thread(
            target=read_socket,
            args=(sock, frames, stats, stopping, errors),
            name="crossfeed-reader",
            daemon=True,
        )
        reader.start()
        log.info("listening on %s:%d", bind, port)
        try:
            while not should_stop():
                if errors:
                    raise errors[0]
                between()
                try:
                    datagram = frames.get(timeout=0.5)
                except queue.Empty:
                    continue
                assembled = reassembler.feed(datagram)
                if assembled is not None:
                    on_transfer(assembled)
        finally:
            stopping.set()
            reader.join()


def feed_all(reassembler: Reassembler, datagrams: Iterable[bytes]) -> list[Assembled]:
    """Feed datagrams without a socket; used by tests and by file-based transports."""
    results = []
    for datagram in datagrams:
        assembled = reassembler.feed(datagram)
        if assembled is not None:
            results.append(assembled)
    return results
