# 4. Ordering by (epoch, sequence) with snapshots

Status: accepted

## Context

Without feedback the producer cannot know what the receiver has. Either side may lose its
state. Replayed transfers must not roll the receiver back.

## Decision

Each stream has a contiguous sequence inside an epoch. Snapshots replace state and may open a
new epoch; deltas only apply on top of the immediately preceding position. The producer sends
snapshots periodically. If the producer loses its counter, the operator raises the epoch.

## Consequences

- The receiver converges after any outage within one snapshot interval.
- Replays and stale transfers are rejected with a pure comparison, no timestamps involved.
- Deltas must be computed against the exact previous transfer, which makes the low-side
  store responsible for delta computation.
