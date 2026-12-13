import os
import random

import pytest

from crossfeed.transport import ChunkingOptions, Reassembler, chunk_transfer
from crossfeed.transport.frame import Frame, FrameType, decode
from crossfeed.transport.udp import feed_all

ENVELOPE = b'{"schema":"crossfeed.envelope/1","stand-in":true}'


def frames_for(payload, **options):
    return chunk_transfer(ENVELOPE, payload, ChunkingOptions(**options))


def assemble(datagrams):
    return feed_all(Reassembler(), datagrams)


@pytest.mark.parametrize("size", [1, 1399, 1400, 1401, 20_000, 100_003])
def test_in_order_delivery(size):
    payload = os.urandom(size)
    (result,) = assemble(frames_for(payload))
    assert result.payload == payload
    assert result.envelope == ENVELOPE


def test_shuffled_and_duplicated_delivery():
    payload = os.urandom(50_000)
    datagrams = frames_for(payload) * 3
    random.Random(7).shuffle(datagrams)
    results = assemble(datagrams)
    assert len(results) == 1
    assert results[0].payload == payload


@pytest.mark.parametrize("size", [5_000, 11_200, 11_201, 30_017])
def test_every_single_loss_per_group_is_recovered(size):
    payload = os.urandom(size)
    datagrams = frames_for(payload, group_size=4)
    data_positions = [i for i, d in enumerate(datagrams) if decode(d).type is FrameType.DATA]
    for dropped in data_positions:
        survivors = datagrams[:dropped] + datagrams[dropped + 1 :]
        (result,) = assemble(survivors)
        assert result.payload == payload
        assert result.recovered_blocks == 1


def test_two_losses_in_one_group_need_another_round():
    payload = os.urandom(5_600)
    datagrams = frames_for(payload, group_size=4)
    first_group = [
        i
        for i, d in enumerate(datagrams)
        if decode(d).type is FrameType.DATA and decode(d).index < 4
    ]
    lossy = [d for i, d in enumerate(datagrams) if i not in first_group[:2]]
    reassembler = Reassembler()
    assert feed_all(reassembler, lossy) == []
    assert reassembler.in_flight == 1
    (result,) = feed_all(reassembler, datagrams)
    assert result.payload == payload


def test_random_loss_converges_over_rounds():
    rng = random.Random(2026)
    payload = os.urandom(300_000)
    datagrams = frames_for(payload)
    reassembler = Reassembler()
    results = []
    for _ in range(4):
        results += feed_all(reassembler, [d for d in datagrams if rng.random() > 0.08])
    assert [r.payload for r in results] == [payload]


def test_forged_envelope_frame_is_ignored():
    payload = os.urandom(3_000)
    datagrams = frames_for(payload)
    genuine = decode(datagrams[0])
    forged = Frame(
        type=FrameType.MANIFEST,
        transfer_id=genuine.transfer_id,
        group_size=genuine.group_size,
        payload_length=genuine.payload_length,
        index=0,
        block_count=genuine.block_count,
        block_size=genuine.block_size,
        body=b'{"forged":true}',
    ).encode()
    reassembler = Reassembler()
    (result,) = feed_all(reassembler, [forged, *datagrams])
    assert result.envelope == ENVELOPE
    assert reassembler.stats.inconsistent == 1


def test_frames_disagreeing_on_geometry_are_dropped():
    payload = os.urandom(3_000)
    first = frames_for(payload)
    other = frames_for(payload + b"tail")  # same envelope, so same transfer id
    reassembler = Reassembler()
    feed_all(reassembler, first[:2])
    feed_all(reassembler, other)
    assert reassembler.stats.inconsistent > 0


def test_in_flight_transfers_are_bounded():
    reassembler = Reassembler(max_in_flight=4)
    for number in range(10):
        envelope = b"envelope-%d" % number
        datagrams = chunk_transfer(envelope, os.urandom(5_000), ChunkingOptions())
        reassembler.feed(datagrams[1])
    assert reassembler.in_flight == 4
    assert reassembler.stats.evicted == 6


def test_stale_partials_expire():
    now = [0.0]
    reassembler = Reassembler(partial_ttl_seconds=10, clock=lambda: now[0])
    datagrams = frames_for(os.urandom(5_000))
    reassembler.feed(datagrams[1])
    now[0] = 11.0
    reassembler.feed(chunk_transfer(b"other", os.urandom(10), ChunkingOptions())[1])
    assert reassembler.stats.evicted == 1


def test_oversized_transfers_are_refused():
    reassembler = Reassembler(max_transfer_bytes=1_000)
    assert feed_all(reassembler, frames_for(os.urandom(5_000))) == []
    assert reassembler.stats.rejected_oversize > 0


def test_groups_are_interleaved_with_parity_last():
    datagrams = frames_for(os.urandom(11 * 1400), group_size=4)  # groups of 4, 4 and 3
    order = [
        (frame.type, frame.index)
        for frame in map(decode, datagrams)
        if frame.type is not FrameType.MANIFEST
    ]
    data = [index for kind, index in order if kind is FrameType.DATA]
    assert data == [0, 4, 8, 1, 5, 9, 2, 6, 10, 3, 7]
    assert order[-3:] == [(FrameType.PARITY, 0), (FrameType.PARITY, 1), (FrameType.PARITY, 2)]


@pytest.mark.parametrize("interleave", [True, False])
def test_a_burst_as_long_as_the_group_count_is_repaired_when_interleaved(interleave):
    payload = os.urandom(40 * 1400)  # ten groups of four
    datagrams = frames_for(payload, group_size=4, interleave=interleave)
    repaired = 0
    for start in range(len(datagrams) - 10):
        survivors = datagrams[:start] + datagrams[start + 10 :]
        repaired += len(assemble(survivors)) == 1
    bursts = len(datagrams) - 10
    if interleave:
        assert repaired == bursts
    else:
        assert repaired < bursts / 10
