# 8. Spread the rounds of small transfers, and repeat recent deltas

Status: accepted. Changes how transfers are sent, not what is sent (ADR 3, ADR 4).

## Context

Each transfer went out in three rounds, half a second apart. That suits a snapshot: a few
thousand datagrams, with interleaved parity groups that absorb a burst of losses inside a
round. A delta is different. On real feeds, a stream sends a delta of 0.5 to 1.1 KB after
most hourly reads, which is one data block, its parity and three manifest copies: five
datagrams per round. Any outage longer than half a second, of the link or of a receiver that
stalls, takes all three rounds. Under a Gilbert-Elliott channel at 1 % loss in bursts of 10,
a delta is then lost about 5000 times more often than if its rounds met the channel
independently (`benchmarks/snapshot_tradeoff.py`).

A lost delta cannot be asked for again. The receiver keeps the deltas behind it in its spool
and its stream stays behind until the next snapshot, up to a snapshot interval (6 hours by
default) later. Snapshots are the bulk of the link's traffic. Making them more frequent to
shorten that wait multiplies the traffic.

## Decision

- **Spread rounds.** A transfer smaller than `spread_below_bytes` (64 KiB) is sent once at each
  of `spread_offsets_seconds` after it is built (0, 30 s and 5 min by default). Larger transfers
  keep their back-to-back rounds. Consecutive offsets stay under the 15 minutes for which the
  receiver keeps a partial transfer, so that rounds can still complete each other's groups.
  One sending thread with one pacer carries every round, so rounds that come due during a
  snapshot wait for it rather than push the sender over the line rate.
- **Delta carousel.** Every cycle, each stream sends its last `carousel` deltas (8 by
  default) since its latest snapshot once more, as one round each, from the outbox. A copy
  of a delta the receiver lost is applied, and releases the deltas waiting behind it. A copy
  of one it has is dropped by transfer id before any verification, or at the latest
  classified `duplicate` or `stale`. Snapshots are not repeated: they are large, and the
  carousel's purpose is to avoid waiting for them. Deltas from before the latest snapshot are
  not repeated either: a receiver that missed the snapshot cannot use them.
- The low side's `metrics.json` reports the bytes the carousel adds, next to those of new
  transfers.

## Consequences

- No change to the manifest, the envelope, the frames or the ordering rules. Any receiver
  that follows the protocol already accepts both: frames arrive in any order and at any time,
  and a transfer may arrive more than once.
- A lost delta now costs one cycle (15 minutes) instead of up to a snapshot interval, as long
  as one copy arrives. This holds for losses of up to `carousel` consecutive deltas of a
  stream. A receiver that was down across one of the stream's snapshots still waits for the
  next.
- The carousel costs one round per repeated delta and cycle: a few kilobytes per stream and
  cycle, tens of megabytes a day for the default feeds, against hundreds of megabytes of
  snapshots. A site with a tight link can turn it off (`carousel = 0`) or shorten it.
- A delta's last round leaves five minutes after its first. `run-low --once` waits for it,
  and a stop signal sends what is left at once, so no round is dropped silently.
- The receiver sees more duplicates. They stop at the reassembler, which remembers the last
  4096 completed transfers: at the default rates, days of deltas.
