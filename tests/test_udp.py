import socket

from crossfeed.transport.udp import SendOptions, send_frames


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
