"""Turn a signed transfer into an ordered list of datagrams.

By default the groups are interleaved: the first block of every group, then the second of
every group, and so on, with the parity blocks last. A burst of lost datagrams then takes
one block from each of many groups, which parity repairs, instead of several blocks from one
group, which it cannot. Losses on commodity one-way links come in bursts of up to about a
hundred datagrams. The order is not part of the wire format: every frame names its block.
"""

import hashlib
from dataclasses import dataclass

from crossfeed.errors import FrameError
from crossfeed.transport import fec
from crossfeed.transport.frame import Frame, FrameType

# 1400 + 44 header bytes stays under the 1472-byte UDP payload of a 1500-byte Ethernet MTU.
DEFAULT_BLOCK_SIZE = 1400
DEFAULT_GROUP_SIZE = 8


@dataclass(frozen=True)
class ChunkingOptions:
    block_size: int = DEFAULT_BLOCK_SIZE
    group_size: int = DEFAULT_GROUP_SIZE
    manifest_copies: int = 3
    interleave: bool = True

    def __post_init__(self) -> None:
        if not 256 <= self.block_size <= 8192:
            raise ValueError("block_size must be between 256 and 8192")
        if not 0 <= self.group_size <= 255:
            raise ValueError("group_size must be between 0 and 255")
        if self.manifest_copies < 1:
            raise ValueError("manifest_copies must be at least 1")


def transfer_id(envelope: bytes) -> bytes:
    return hashlib.sha256(envelope).digest()[:16]


def chunk_transfer(envelope: bytes, payload: bytes, options: ChunkingOptions) -> list[bytes]:
    if not payload:
        raise FrameError("payload must not be empty")
    if len(envelope) > options.block_size:
        raise FrameError("envelope does not fit in one frame; raise block_size")
    size = options.block_size
    blocks = [payload[offset : offset + size] for offset in range(0, len(payload), size)]
    common = {
        "transfer_id": transfer_id(envelope),
        "group_size": options.group_size,
        "payload_length": len(payload),
        "block_count": len(blocks),
        "block_size": size,
    }

    def manifest_frame() -> bytes:
        return Frame(type=FrameType.MANIFEST, index=0, body=envelope, **common).encode()

    groups: list[list[bytes]] = []
    parities: list[bytes] = []
    for group in range(max(fec.group_count(options.group_size, len(blocks)), 1)):
        members = (
            fec.group_range(group, options.group_size, len(blocks))
            if options.group_size
            else range(len(blocks))
        )
        groups.append(
            [
                Frame(type=FrameType.DATA, index=index, body=blocks[index], **common).encode()
                for index in members
            ]
        )
        if options.group_size:
            parity = fec.xor_blocks([blocks[index] for index in members], size)
            parities.append(
                Frame(type=FrameType.PARITY, index=group, body=parity, **common).encode()
            )
    if options.interleave:
        # Slot by slot across the groups (a short last group runs out early), parity last.
        data_frames = [
            group[slot]
            for slot in range(max(len(group) for group in groups))
            for group in groups
            if slot < len(group)
        ] + parities
    else:
        data_frames = []
        for group, members in enumerate(groups):
            data_frames += members + parities[group : group + 1]

    # Spread manifest copies over the transfer so a burst loss cannot take all of them.
    frames: list[bytes] = []
    copies = options.manifest_copies
    stride = max(len(data_frames) // copies, 1)
    for position, frame in enumerate(data_frames):
        if position % stride == 0 and position // stride < copies:
            frames.append(manifest_frame())
        frames.append(frame)
    emitted = min(copies, (len(data_frames) + stride - 1) // stride)
    frames.extend(manifest_frame() for _ in range(copies - emitted))
    return frames
