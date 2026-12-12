"""Single-erasure XOR parity over fixed groups of data blocks.

With group size k, every k data blocks get one parity block, and any one lost block per group
can be rebuilt without a retransmission. Losses beyond that are covered by sending the whole
transfer again (carousel rounds). The interface is kept narrow so that a stronger erasure
code (Reed-Solomon, RaptorQ) can replace this module without touching the frame format.
"""

from collections.abc import Sequence


def xor_blocks(blocks: Sequence[bytes], block_size: int) -> bytes:
    accumulator = 0
    for block in blocks:
        accumulator ^= int.from_bytes(block.ljust(block_size, b"\x00"), "big")
    return accumulator.to_bytes(block_size, "big")


def group_range(group: int, group_size: int, block_count: int) -> range:
    start = group * group_size
    return range(start, min(start + group_size, block_count))


def group_count(group_size: int, block_count: int) -> int:
    if group_size <= 0:
        return 0
    return (block_count + group_size - 1) // group_size


def recover(parity: bytes, present: Sequence[bytes], block_size: int) -> bytes:
    """Rebuild the single missing block of a group, padded to block_size."""
    return xor_blocks([parity, *present], block_size)
