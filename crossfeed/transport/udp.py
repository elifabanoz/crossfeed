"""UDP sender and receiver.

The sender never reads from its socket: a data diode has no return path, so nothing on the
low side may depend on an answer. Reliability comes from parity frames and from sending
each transfer in several rounds; pacing keeps the sender below the diode's line rate, which
is the most common cause of loss on real hardware.

The receiver reads the socket on a thread of its own and hands datagrams to the processing
thread through a bounded queue. Most loss on commodity one-way links happens at the receiver,
when it does not read its socket fast enough and the kernel buffer overflows; verifying and
applying a large snapshot takes seconds, and the next transfer's datagrams must not wait
for it in the kernel. What the queue cannot hold is dropped and counted.
"""

import logging
import queue
import socket
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass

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
