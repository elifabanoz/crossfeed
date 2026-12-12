import pytest

from crossfeed.errors import FrameError
from crossfeed.transport.frame import HEADER_SIZE, Frame, FrameType, decode


def sample(**changes):
    fields = {
        "type": FrameType.DATA,
        "transfer_id": bytes(range(16)),
        "group_size": 8,
        "payload_length": 3000,
        "index": 2,
        "block_count": 3,
        "block_size": 1400,
        "body": b"x" * 200,
    }
    fields.update(changes)
    return Frame(**fields)


def test_header_is_44_bytes():
    assert HEADER_SIZE == 44


def test_round_trip():
    frame = sample()
    assert decode(frame.encode()) == frame


def test_any_flipped_bit_is_detected():
    datagram = sample().encode()
    for position in range(len(datagram)):
        corrupted = bytearray(datagram)
        corrupted[position] ^= 0x01
        with pytest.raises(FrameError):
            decode(bytes(corrupted))


@pytest.mark.parametrize("cut", [0, 10, HEADER_SIZE - 1, HEADER_SIZE + 5])
def test_truncation_is_detected(cut):
    with pytest.raises(FrameError):
        decode(sample().encode()[:cut])


def test_inconsistent_geometry_is_rejected():
    with pytest.raises(FrameError, match="block count"):
        decode(sample(block_count=5).encode())
