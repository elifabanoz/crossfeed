import socket
import time

from crossfeed.transport import Reassembler
from crossfeed.transport.udp import (
    LARGEST_FRAME,
    SendOptions,
    SocketStats,
    receive_forever,
    send_frames,
)


def closed_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_sender_ignores_errors_coming_back_from_the_far_side():
    # Nothing listens on the port, so the host answers with ICMP port unreachable. A sender
    # behind a diode must not react to anything that comes back, including that.
    options = SendOptions(
        "127.0.0.1", closed_udp_port(), rounds=3, bytes_per_second=0, round_gap_seconds=0
    )
    assert send_frames([b"frame"] * 5, options) == 15


def run_receiver(between, stop_after, **options):
    """Run receive_forever on a free port until ``stop_after(stats, reassembler)``; returns
    both. ``between`` gets the port and runs on the processing thread."""
    port = closed_udp_port()
    stats, reassembler = SocketStats(), Reassembler()
    receive_forever(
        "127.0.0.1",
        port,
        reassembler,
        lambda assembled: None,
        should_stop=lambda: stop_after(stats, reassembler),
        between=lambda: between(port),
        stats=stats,
        **options,
    )
    return stats, reassembler


def send(port, *datagrams):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for datagram in datagrams:
            sock.sendto(datagram, ("127.0.0.1", port))


def test_a_slow_consumer_drops_into_a_counter_not_the_kernel():
    sent = []

    def between(port):
        if not sent:
            sent.append(20)
            send(port, *[b"not a frame %d" % n for n in range(20)])
            # Processing is busy; meanwhile the reading thread keeps emptying the socket.
            deadline = time.monotonic() + 2
            while stats_seen[0].datagrams < 20 and time.monotonic() < deadline:
                time.sleep(0.01)

    stats_seen = []

    def stop_after(stats, reassembler):
        stats_seen[:] = [stats]
        return stats.datagrams == 20 and reassembler.stats.malformed + stats.queue_full == 20

    stats, reassembler = run_receiver(between, stop_after, queue_frames=4)
    assert stats.queue_full == 16
    assert stats.queue_peak == 4
    assert reassembler.stats.malformed == 4


def test_datagrams_larger_than_any_frame_never_reach_the_queue():
    def between(port):
        if not seen:
            seen.append(1)
            send(port, b"x" * (LARGEST_FRAME + 1), b"y" * 100)

    seen = []
    stats, reassembler = run_receiver(
        between, lambda stats, reassembler: reassembler.stats.malformed == 1
    )
    assert (stats.datagrams, stats.oversize, reassembler.stats.frames) == (2, 1, 1)
