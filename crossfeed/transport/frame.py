"""Binary frame format carried in one UDP datagram.

Every frame repeats the full geometry of its transfer, so a receiver can start reassembly
from whichever frame happens to arrive first and can reject frames that disagree.

    offset size  field
    0      4     magic          b"CXFR"
    4      1     version        1
    5      1     frame type     1 manifest, 2 data, 3 parity
    6      2     group size     data blocks per parity block, 0 when parity is off
    8      16    transfer id    first 16 bytes of SHA-256(envelope)
    24     4     payload length total payload bytes in the transfer
    28     4     index          data: block index, parity: group index, manifest: 0
    32     4     block count    number of data blocks in the transfer
    36     2     block size     nominal data block size for the transfer
    38     2     body length    bytes of body that follow the header
    40     4     crc32          over header (with this field zeroed) and body
    44     ...   body

All integers are big-endian. The CRC detects corruption only; authenticity comes from the
envelope signature and the payload digest it covers.
"""

import struct
import zlib
from dataclasses import dataclass
from enum import IntEnum

from crossfeed.errors import FrameError

MAGIC = b"CXFR"
VERSION = 1
HEADER = struct.Struct(">4sBBH16sIIIHHI")
HEADER_SIZE = HEADER.size
MAX_DATAGRAM = 65507


class FrameType(IntEnum):
    MANIFEST = 1
    DATA = 2
    PARITY = 3


@dataclass(frozen=True)
class Frame:
    type: FrameType
    transfer_id: bytes
    group_size: int
    payload_length: int
    index: int
    block_count: int
    block_size: int
    body: bytes

    def encode(self) -> bytes:
        if len(self.transfer_id) != 16:
            raise FrameError("transfer id must be 16 bytes")
        if len(self.body) > 0xFFFF or HEADER_SIZE + len(self.body) > MAX_DATAGRAM:
            raise FrameError("frame body too large")
        fields = (
            MAGIC,
            VERSION,
            int(self.type),
            self.group_size,
            self.transfer_id,
            self.payload_length,
            self.index,
            self.block_count,
            self.block_size,
            len(self.body),
        )
        unsigned = HEADER.pack(*fields, 0)
        crc = zlib.crc32(self.body, zlib.crc32(unsigned))
        return HEADER.pack(*fields, crc) + self.body


def decode(datagram: bytes) -> Frame:
    if len(datagram) < HEADER_SIZE:
        raise FrameError("datagram shorter than the frame header")
    (
        magic,
        version,
        frame_type,
        group_size,
        transfer_id,
        payload_length,
        index,
        block_count,
        block_size,
        body_length,
        crc,
    ) = HEADER.unpack_from(datagram)
    if magic != MAGIC:
        raise FrameError("bad magic")
    if version != VERSION:
        raise FrameError(f"unsupported frame version {version}")
    body = datagram[HEADER_SIZE:]
    if len(body) != body_length:
        raise FrameError("body length does not match the header")
    unsigned = datagram[: HEADER_SIZE - 4] + b"\x00\x00\x00\x00"
    if zlib.crc32(body, zlib.crc32(unsigned)) != crc:
        raise FrameError("crc mismatch")
    try:
        kind = FrameType(frame_type)
    except ValueError:
        raise FrameError(f"unknown frame type {frame_type}") from None
    if block_size == 0 or block_count == 0 or payload_length == 0:
        raise FrameError("empty transfer geometry")
    if (
        block_count - 1
    ) * block_size >= payload_length or block_count * block_size < payload_length:
        raise FrameError("block count does not match payload length and block size")
    return Frame(
        type=kind,
        transfer_id=transfer_id,
        group_size=group_size,
        payload_length=payload_length,
        index=index,
        block_count=block_count,
        block_size=block_size,
        body=body,
    )
