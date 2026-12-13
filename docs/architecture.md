# Architecture

## Problem

Networks behind a data diode (defense, energy, industrial control, banking back offices)
are cut off from the outside on purpose. Their security tools still need fresh indicators.
Moving them by USB stick is slow and manual and is itself an attack path. TAXII, the usual way
to share threat intelligence, assumes that the client can make requests, which a protected
network behind a diode cannot do.

## Constraints that shape everything

1. **No return path.** The low side never learns whether anything arrived. No ACK, no NACK,
   no retransmission request, no clock sync, no key exchange.
2. **Loss is normal.** Diodes drop packets when the sender exceeds the line rate, when
   buffers overflow, or when the receiver restarts.
3. **The high side trusts nothing from the low side by default.** The connected network is
   the more exposed one; whatever crosses the diode is input from a less trusted zone.
4. **Operations happen on both sides separately.** Either side can restart, be upgraded, or
   lose state without the other side knowing.

## Components

```
LOW SIDE (connected)                              HIGH SIDE (protected)

 ┌──────────┐   ┌────────────┐   ┌──────────┐      ┌────────────┐   ┌─────────┐
 │ sources  │──►│ normalizer │──►│ packager │      │ reassembler│──►│ intake  │
 └──────────┘   └────────────┘   └────┬─────┘      └─────▲──────┘   └────┬────┘
   abuse.ch      Indicator →          │ envelope          │ frames        │ verify
   JSONL, ...    STIX 2.1             │ + payload         │               │ classify
                 deterministic ids    ▼                   │               │ apply
                                 ┌──────────┐  UDP   ┌────┴─────┐     ┌───▼──────────┐
                                 │ chunker  │═══════►│  socket  │     │ sinks        │
                                 │ + sender │ diode  └──────────┘     │  archive     │
                                 └──────────┘                         │  hash list   │
                                 parity, rounds,                      │  TAXII index │
                                 pacing                               └──────────────┘
```

| module                | side | responsibility                                                  |
|-----------------------|------|-----------------------------------------------------------------|
| `crossfeed.contract`  | both | schemas, canonical JSON, signing, ordering rules; no I/O        |
| `crossfeed.stix`      | both | indicator model, normalization, STIX mapping                    |
| `crossfeed.transport` | both | frames, parity, chunking, reassembly, UDP                       |
| `crossfeed.low`       | low  | sources, packager (owns the sequence counter and signing key)   |
| `crossfeed.high`      | high | intake (owns the stream position and trust store), sinks        |

Dependencies point one way: `low` and `high` depend on `contract`, `stix` and `transport`;
those three never depend on `low` or `high`, and `contract` depends on nothing else in the
project. The two sides share code but never share state.

## Reliability without feedback

Four mechanisms, from cheapest to most expensive:

1. **Parity per group.** One lost datagram in every group of eight is repaired on arrival.
2. **Rounds.** Each transfer is sent several times. Frames already received are ignored;
   missing ones fill in. A completed transfer is remembered so later rounds cost nothing.
   A small transfer's rounds go out minutes apart, so one outage does not take them all.
3. **Delta carousel.** Every cycle, each stream repeats its last deltas since its snapshot.
   A receiver that lost one of them catches up within a cycle (ADR 8).
4. **Snapshots.** If deltas were missed entirely (the receiver was down), the next snapshot
   resets the stream. The low side sends one periodically; the high side converges without
   anyone intervening.

Pacing on the sender (token bucket, default 10 MiB/s) prevents bursts above the diode's
rate. On the receiver, a thread of its own reads the socket into a bounded queue
(`receive --queue-frames`, 32768 datagrams), so that verifying and applying a large transfer
never leaves the kernel's socket buffer unread: on commodity one-way links most loss is a
receiver that did not read in time. What the queue cannot hold is dropped and counted.

What the link loses can only be seen on the high side. The receiver writes `metrics.json`
every few seconds and after every transfer: socket counters (datagrams read, dropped because
the queue was full, the queue's peak), frame counts from reassembly (received,
malformed, recovered blocks, completed), transfers by outcome (applied, gap, duplicate,
stale, rejected), the spool, and per stream its position and when it last applied
something. Every stream gets a snapshot once per interval even when nothing changed, so a
stream silent for twice that interval is starving: logged as a WARNING and flagged in the
file. The low side writes its own `metrics.json` ([configuration.md](configuration.md)).

## Ordering and state

Each side owns exactly one piece of durable state per stream:

- low side: `(epoch, last issued sequence)`, written before a transfer is returned
- high side: `(epoch, last applied sequence)`, written after every sink succeeded

Both are tiny JSON files replaced atomically. The rules that relate them are in
`crossfeed/contract/sequencing.py` and tabulated in [protocol.md](protocol.md#7-ordering).

Deltas that arrive ahead of a gap wait in `pending/<stream>/` next to the high side's state,
as the envelope and payload bytes received, and survive a restart. They are verified again
when their turn comes. The spool keeps at most 256 transfers per stream (the oldest, which
unblock progress) and 1 GiB in total (taking from the stream that holds the most); losing it
costs only the wait for the next snapshot.

## Integration points

- **SIEM / TIP on the high side:** a read-only TAXII 2.1 server ([taxii.md](taxii.md)). The
  receiver keeps its index as a sink: the union of all streams, latest version per object,
  endings kept visible for a while, the allow list applied. The index can be rebuilt from
  the archive at any time.
- **File scanners on the high side:** `HashListSink` writes one SHA-256 per line, the format
  EASS reads for its local hash reputation layer. It keeps one set per stream next to the list
  (`hashes.d/<stream>.txt`) and publishes their union, so a snapshot on one stream never
  drops what another stream reported.
- **Local exceptions on the high side:** `receive --allow-list FILE` names values the site
  has cleared, one per line with `#` comments; each value's type is recognized from its form
  and it is normalized like feed values. A listed value is never published as active, by any
  source. The streams' sets and the archive still hold what arrived; only the published views
  leave the value out, so taking it off the list restores it at once. The file is read again
  when it changes, checked before every transfer, and on SIGHUP.
- **Analysis tools on the low side:** anything that emits STIX 2.1 can become a source; an
  EASS exporter that turns scan results into indicators is planned.

## Out of scope

- Moving files or arbitrary data: only STIX bundles cross.
- Anything flowing from high to low.
- Replacing the diode: crossfeed assumes one exists, or a firewall configuration that
  enforces the same one-way property.
