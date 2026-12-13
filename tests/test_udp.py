import socket
import time

from crossfeed.transport import Reassembler
from crossfeed.transport.udp import (
    LARGEST_FRAME,
    RoundScheduler,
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


class Recorder:
    """Stands in for the socket: when each frame went out, by the scheduler's clock."""

    def __init__(self):
        self.sent = []
        self.start = time.monotonic()

    def __call__(self, frame):
        self.sent.append((time.monotonic() - self.start, frame))

    def times(self, prefix):
        return [at for at, frame in self.sent if frame.startswith(prefix)]


def scheduler(recorder, **options):
    send = SendOptions("127.0.0.1", 9, rounds=3, bytes_per_second=0, round_gap_seconds=0.01)
    return RoundScheduler(send, transmit=recorder, **options)


def test_small_transfers_are_spread_and_large_ones_go_back_to_back():
    recorder = Recorder()
    sender = scheduler(recorder, spread_below_bytes=1000, spread_offsets=(0, 0.15, 0.3))
    assert sender.send([b"small-1", b"small-2"], payload_size=999) == 3 * 14
    assert sender.send([b"large"], payload_size=1000) == 3 * 5
    sender.close()
    small = recorder.times(b"small-1")
    large = recorder.times(b"large")
    assert len(small) == len(large) == 3
    # The large transfer's rounds all go out before the small one's second round is due.
    assert max(large) < 0.15 <= small[1] and 0.3 <= small[2] < 0.6
    assert sender.stats.datagrams == 9 and sender.stats.bytes == 3 * 14 + 3 * 5


def test_repeat_sends_one_round_now():
    recorder = Recorder()
    sender = scheduler(recorder, spread_below_bytes=1000, spread_offsets=(0, 5, 10))
    assert sender.repeat([b"again"]) == 5
    sender.close(wait=False)
    assert len(recorder.times(b"again")) == 1


def test_closing_in_a_hurry_sends_what_is_left_at_once():
    recorder = Recorder()
    sender = scheduler(recorder, spread_below_bytes=1000, spread_offsets=(0, 30, 300))
    sender.send([b"delta"], payload_size=10)
    # The first round may already be on its way; the other two wait.
    assert sender.waiting >= 2 and 299 < sender.last_due_in() <= 300
    started = time.monotonic()
    sender.close(wait=False)
    assert time.monotonic() - started < 1
    assert len(recorder.times(b"delta")) == 3
    assert sender.waiting == 0


def test_a_failed_round_is_counted_and_the_rest_still_go_out():
    calls = []

    def flaky(frame):
        calls.append(frame)
        if len(calls) == 1:
            raise OSError("network is unreachable")

    sender = scheduler(flaky, spread_below_bytes=1000, spread_offsets=(0, 0.01))
    sender.send([b"x"], payload_size=1)
    sender.close()
    assert sender.stats.failed_rounds == 1 and sender.stats.datagrams == 1


def test_scheduler_sends_over_a_real_socket():
    options = SendOptions("127.0.0.1", closed_udp_port(), rounds=2, bytes_per_second=0)
    sender = RoundScheduler(options, spread_below_bytes=100, spread_offsets=(0, 0.01))
    sender.send([b"frame"] * 3, payload_size=10)
    sender.close()
    assert sender.stats.datagrams == 6 and sender.stats.failed_rounds == 0
