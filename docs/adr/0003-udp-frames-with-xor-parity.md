# 3. UDP frames with XOR parity and repeated rounds

Status: accepted

## Context

Hardware diodes typically pass UDP or a proprietary protocol that behaves like it: no
handshake, no acknowledgement. Loss happens in bursts when the sender exceeds the link rate.

## Decision

Each datagram is a self-describing frame (fixed 44-byte header with CRC32). Every group of
`k` data blocks gets one XOR parity block. Transfers are sent in several rounds, paced by a
token bucket. Manifest frames are repeated within each round.

## Alternatives

- Reed-Solomon or RaptorQ fountain codes recover more losses per overhead, at the cost of a
  dependency and more CPU. The FEC module has a narrow interface so it can be replaced; the
  frame header already carries the group size and would gain a code identifier.
- File-based transfer (the diode vendor moves files) is supported later by writing frames
  or whole transfers to a directory instead of a socket; reassembly stays the same.

## Consequences

- Single losses per group are free; heavier loss costs extra rounds.
- Loss comes in bursts on real links. Sending the groups interleaved spreads a burst over
  many groups, one block each, which parity repairs; the frame format needed no change for
  it ([benchmarks](../../benchmarks/README.md)).
- Overhead at k=8 is 12.5 % plus the repeated manifests.
