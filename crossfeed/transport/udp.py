"""UDP sender and receiver.

The sender never reads from its socket: a data diode has no return path, so nothing on the
low side may depend on an answer. Reliability comes from parity frames and from sending
each transfer in several rounds; pacing keeps the sender below the diode's line rate, which
is the most common cause of loss on real hardware.
"""

import logging
import socket
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass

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


def receive_forever(
    bind: str,
    port: int,
    reassembler: Reassembler,
    on_transfer: Callable[[Assembled], None],
    receive_buffer_bytes: int = 8 * 1024 * 1024,
    should_stop: Callable[[], bool] = lambda: False,
    between: Callable[[], None] = lambda: None,
) -> None:
    """Receive until ``should_stop`` returns true. ``between`` runs before every datagram and
    at least twice a second, on this thread, for work that must not interleave with
    ``on_transfer``."""
    family = socket.AF_INET6 if ":" in bind else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, receive_buffer_bytes)
        sock.bind((bind, port))
        sock.settimeout(0.5)
        log.info("listening on %s:%d", bind, port)
        while not should_stop():
            between()
            try:
                datagram = sock.recv(65535)
            except TimeoutError:
                continue
            assembled = reassembler.feed(datagram)
            if assembled is not None:
                on_transfer(assembled)


def feed_all(reassembler: Reassembler, datagrams: Iterable[bytes]) -> list[Assembled]:
    """Feed datagrams without a socket; used by tests and by file-based transports."""
    results = []
    for datagram in datagrams:
        assembled = reassembler.feed(datagram)
        if assembled is not None:
            results.append(assembled)
    return results
