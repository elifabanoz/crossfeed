# Benchmarks

## Parity and rounds: `fec_sim.py`

How likely one transfer is to be reassembled on the high side, for a given datagram loss
rate, parity group size and number of rounds, and what that costs in frames. The model is a
closed form that follows the reassembler (a group of k data blocks and its parity is lost
only when two or more of its k + 1 frames never arrive, in any round; one of three manifest
copies per round must arrive) and assumes independent losses. `--trials` checks it against
the real chunker and reassembler with random drops.

```bash
python benchmarks/fec_sim.py --out benchmarks/results
python benchmarks/fec_sim.py --size 16800 --trials 1500 --out /tmp/check   # model vs code
```

[`results/fec.csv`](results/fec.csv) holds every point and
[`results/fec.svg`](results/fec.svg) plots the failure probability. Both are for a 3 MiB
payload, the size of one compressed shard snapshot in December 2026 (2247 blocks of 1400
bytes).

![Chance that a transfer is not delivered](results/fec.svg)

Failure probability of one 3 MiB transfer, groups of 8 (the default):

| loss  | 1 round | 2 rounds | 3 rounds | 4 rounds | 5 rounds |
|-------|--------:|---------:|---------:|---------:|---------:|
| 0.1 % | 1.0e-2  | 1.0e-8   | 1.0e-14  | 1.0e-20  | 1.0e-26  |
| 1 %   | 0.62    | 1.0e-4   | 1.0e-8   | 1.0e-12  | 1.0e-16  |
| 2 %   | 0.98    | 1.6e-3   | 6.5e-7   | 2.6e-10  | 1.0e-13  |
| 5 %   | 1.0     | 6.1e-2   | 1.6e-4   | 3.9e-7   | 9.9e-10  |
| 10 %  | 1.0     | 0.62     | 1.0e-2   | 1.0e-4   | 1.0e-6   |

Frames sent per data block and round: 1.251 for groups of 4, 1.126 for 8, 1.064 for 16.

What it shows:

- **Rounds buy far more than parity.** At 1 % loss, a third round costs half again the
  bandwidth of two and makes a failure ten thousand times rarer. Halving the group size from
  8 to 4 costs 11 % more frames and gains less than a factor of two.
- **One round is not enough** for a transfer of this size at any realistic loss: even 0.1 %
  loses one transfer in a hundred. The default of three rounds keeps failures near 1e-8 at 1 %
  loss; above about 2 % sustained loss, raise the rounds or lower the rate.
- **A failed transfer is not lost data.** The next delta waits in the spool, and the stream's
  next snapshot replaces everything; the cost is delay, at most one snapshot interval.

Real links lose packets in bursts, and two losses in one group are then far likelier than
independent losses suggest. The next section measures that, and what sending the groups
interleaved does about it.

## Bursty loss and interleaving: `fec_bursts.py`

The same question under a Gilbert–Elliott channel: a two-state Markov chain that loses
nothing in its good state and everything in its bad state. The mean time in the bad state is
the mean burst length (10, 40 and 80 datagrams), and the chance of entering it keeps the
long-run loss rate equal to the independent case. The chain runs on across rounds. Each point
is 20 000 simulated 3 MiB transfers in groups of 8, sent with the groups interleaved (the
default) or one group after another. The simulator decides every pattern the way the
reassembler does, and a test checks it against the real reassembler pattern by pattern.

```bash
python benchmarks/fec_bursts.py --out benchmarks/results    # about two minutes
```

[`results/fec_bursts.csv`](results/fec_bursts.csv) holds every point, with the failure count,
a 95 % upper bound where none was seen, and the independent model for comparison.

![Bursty loss, with and without interleaving](results/fec_bursts.svg)

Failure rate, 3 rounds (the default), out of 20 000 transfers:

| mean loss | bursts of | one group after another | interleaved | independent (model) |
|-----------|----------:|------------------------:|------------:|--------------------:|
| 1 %       | 10        | 6.5e-4                  | none seen   | 1.0e-8              |
| 1 %       | 80        | 1.0e-4                  | none seen   | 1.0e-8              |
| 2 %       | 10        | 4.0e-3                  | none seen   | 6.5e-7              |
| 5 %       | 10        | 5.9e-2                  | 2.0e-4      | 1.6e-4              |
| 5 %       | 40        | 2.1e-2                  | none seen   | 1.6e-4              |
| 5 %       | 80        | 9.6e-3                  | none seen   | 1.6e-4              |

What it shows:

- **Without interleaving, bursts break the independent model.** A burst wipes out several
  blocks of one group, which parity cannot repair, so a group survives only if another round
  happens to deliver those blocks. At 1 % loss in bursts of 10, three rounds fail 65 000
  times more often than the independent model predicts.
- **Interleaving gives it back.** A burst shorter than the number of groups (281 here)
  takes one block from each group it touches, and parity repairs each of them. With three
  rounds, no failure was seen in 20 000 transfers at any loss rate up to 5 % with bursts of
  40 or 80, and up to 2 % with bursts of 10. With two rounds, none was seen at 1 % loss.
- **One round is still not enough.** Interleaving cuts the failure rate of a single round by
  a factor of 6 to 24 at 1 % loss or less (less at higher loss), but at 1 % loss in bursts of
  10 it is still 15 %.
- **The same mean loss in longer bursts hurts less without interleaving**, because the losses
  come in fewer events. With interleaving the burst length barely matters until a burst
  approaches the number of groups; a small transfer has few groups and gains less.

## Snapshot interval: `snapshot_tradeoff.py`

A lost delta cannot be asked for again. Without help, its stream stops at the gap, and it is
correct again only when its next snapshot arrives. The snapshot interval sets both how long
that takes and how many bytes the link carries. The delta carousel
([ADR 8](../docs/adr/0008-spread-rounds-and-delta-carousel.md)) repeats recent deltas every
cycle to shorten the wait, at a cost of its own. The script measures all of it from how fast
real feeds change: snapshot intervals of 1, 6, 12 and 24 hours without the carousel, and
carousels of 0, 4 and 8 deltas with intervals of 6, 12 and 24 hours.

- **Change rate.** Every full read appends a line to the low side's `delta-log.jsonl`
  ([configuration](../docs/configuration.md#loop-and-limits)). The script pools all of them:
  objects changed per hour, gzip bytes per changed object, and snapshot size per stream.
- **Bytes on the link.** Each stream sends a snapshot once per interval, plus a delta after
  every read that changed it. Every transfer goes through the real chunker in three rounds,
  so frames, parity and manifest copies are all counted.
- **Delta loss.** Deltas use the Gilbert–Elliott channels of `fec_bursts.py`, but at their
  own size, since a delta is a block or two rather than 3 MiB.
  - The chance of loss is computed exactly: every loss pattern of a round is enumerated,
    and the result is checked against simulation.
  - Two models: *independent* rounds, as a delta's rounds go out 0, 30 and 300 seconds
    apart, far longer than these bursts; and bursts that *span* rounds, as they did when
    every round followed the last after 0.5 s.
  - Snapshot loss is read from `fec_bursts.csv`.

```bash
python benchmarks/snapshot_tradeoff.py --out benchmarks/results          # the sample log
python benchmarks/snapshot_tradeoff.py --log delta-log.jsonl --out benchmarks/results
```

[`data/delta-log.jsonl`](data/delta-log.jsonl) is the sample: the log lines `run-low` writes
for two full reads of each export, 9.6 hours apart (12 December 2026). It holds counts and
sizes only. [`results/snapshot_tradeoff.csv`](results/snapshot_tradeoff.csv) has every point
without the carousel, and [`results/snapshot_carousel.csv`](results/snapshot_carousel.csv)
every point with it.

![Snapshot interval against bytes and recovery](results/snapshot_tradeoff.svg)

**Measured change rate.** ThreatFox changed 45.6 objects an hour, at 80 bytes each after
gzip; URLhaus changed 41.5 an hour, at 64 bytes each. Read hourly over 12 streams, that makes
287 deltas a day of 0.5 to 1.1 KB each.

**Cost and recovery without the carousel**, 12 streams, 3 rounds:

| snapshot every | on the link per day | of which snapshots | worst-case recovery |
|---------------:|--------------------:|-------------------:|--------------------:|
| 1 h            | 2.8 GB              | 99.9 %             | 1 h 15 min          |
| 6 h            | 472 MB              | 99.2 %             | 6 h 15 min          |
| 12 h           | 238 MB              | 98.4 %             | 12 h 15 min         |
| 24 h           | 121 MB              | 96.8 %             | 24 h 15 min         |

Worst-case recovery is the interval, plus one 15-minute cycle, plus about a second to send
the snapshot. Each lost snapshot adds a further interval. In every channel modeled here a
snapshot is lost with a chance of at most 2e-4.

**Lost deltas** with a 6-hour snapshot interval:

| mean loss | bursts of | per delta, independent | lost a day | out of date a day | per delta, bursts span rounds | lost a day | out of date a day |
|-----------|----------:|-----------------------:|-----------:|------------------:|------------------------------:|-----------:|------------------:|
| 0.5 %     | 10        | 6.6e-8                 | 1.9e-5     | 0.004 min         | 1.4e-3                        | 0.41       | 91 min            |
| 1 %       | 10        | 5.3e-7                 | 1.5e-4     | 0.03 min          | 2.8e-3                        | 0.81       | 182 min           |
| 1 %       | 80        | 9.3e-7                 | 2.7e-4     | 0.06 min          | 8.6e-3                        | 2.5        | 547 min           |
| 5 %       | 10        | 6.7e-5                 | 0.019      | 4.3 min           | 1.4e-2                        | 4.1        | 898 min           |
| 5 %       | 80        | 1.2e-4                 | 0.033      | 7.5 min           | 4.3e-2                        | 12         | 2580 min          |

"Out of date" is summed over all streams, in stream-minutes.

What it shows:

- **Snapshots are the link's load, at every interval.** Deltas carry about 0.2 MB of payload
  a day. Frames and manifest copies make that about 4 MB on the link, 18 times the payload,
  because each tiny delta still sends a parity frame and three manifest copies per round. A
  day of snapshots every 6 hours is 470 MB. Halving the interval doubles the cost, and
  doubling it halves the worst-case wait.
- **The pause between rounds protects deltas more than parity does.** A delta has about five
  frames per round. A burst that outlasts the pause takes the same frames in all three rounds,
  and the delta is lost: at 1 % loss in bursts of 10, a delta is lost 5000 times more often
  than with independent rounds. Snapshots spread over thousands of frames and are not hit
  this way. This is why a delta's rounds now go out minutes apart.
- **The interval matters only once deltas get lost.** With independent rounds and up to 2 %
  loss, streams spend under two minutes a day out of date at any interval. The interval then
  mostly sets the worst case, which is the number an operator has to plan for.

### With the delta carousel

Every cycle (15 minutes), each stream repeats its last *N* deltas since its latest snapshot,
once each. A repeat is one round of a small transfer. The tables count the repeats in the
bytes, and assume that one copy of each repeated delta arrives.

- **One lost delta.** At worst, the stream waits until the copy in the next cycle.
- **Receiver outage.** The outage may start at any point of the snapshot interval. If a
  snapshot fell into the outage, the stream needs the next one. Otherwise it lost one delta
  per read in the outage: if there are *N* or fewer, the next cycle repeats them all;
  otherwise it waits for the snapshot as well.

| N | snapshot every | on the link per day | of which repeats | one lost delta, at worst | 15-min outage | 1-hour outage | 4-hour outage |
|--:|---------------:|--------------------:|-----------------:|-------------------------:|--------------:|--------------:|--------------:|
| 0 | 6 h            | 472 MB              | 0                | 6 h 15 min               | 56 min        | 3.0 h         | 3.0 h         |
| 0 | 12 h           | 238 MB              | 0                | 12 h 15 min              | 1.7 h         | 6.0 h         | 6.0 h         |
| 0 | 24 h           | 121 MB              | 0                | 24 h 15 min              | 3.2 h         | 12 h          | 12 h          |
| 4 | 6 h            | 484 MB              | 12 MB            | 15 min                   | 16 min        | 1.0 h         | 2.7 h         |
| 4 | 12 h           | 254 MB              | 16 MB            | 15 min                   | 17 min        | 1.1 h         | 3.4 h         |
| 4 | 24 h           | 139 MB              | 19 MB            | 15 min                   | 17 min        | 1.1 h         | 3.8 h         |
| 8 | 6 h            | 485 MB              | 13 MB            | 15 min                   | 16 min        | 1.0 h         | 2.7 h         |
| 8 | 12 h           | 264 MB              | 26 MB            | 15 min                   | 17 min        | 1.1 h         | 3.4 h         |
| 8 | 24 h           | 154 MB              | 34 MB            | 15 min                   | 17 min        | 1.1 h         | 3.8 h         |

The outage columns give the expected wait after the receiver comes back. The worst case
equals the snapshot interval for every *N*: an outage that spans a stream's snapshot
leaves the stream waiting for the next one.

What it shows:

- **The carousel removes the snapshot interval from the cost of a lost delta.** With any
  *N* ≥ 1, one lost delta costs one cycle instead of up to a whole interval. The repeats add
  3 % to a day's bytes at 6 hours, and up to 28 % at 24 hours with *N* = 8. A day of repeats
  is still smaller than a day of snapshots at any interval.
- **A long interval with a carousel is cheaper than a short one without.** Snapshots every
  24 hours with *N* = 4 cost 139 MB a day, against 472 MB for every 6 hours without the
  carousel. The worst wait after a lost delta drops from 6 hours to 15 minutes, and the
  expected wait after a 1-hour outage from 3 hours to 1.1 hours. What it does not change is
  the worst case after an outage: it still equals the interval.
- **N only needs to cover the outages worth bridging.** Streams change at most once per
  hourly read, so *N* = 4 already covers a 4-hour outage. *N* = 8 costs more at long
  intervals and helps only with outages of 5 to 8 hours that miss the snapshot.

The defaults follow from this table: a carousel of 4 and a snapshot every 12 hours, which
cost 254 MB a day and keep the worst case after an outage at 12 hours
([ADR 8](../docs/adr/0008-spread-rounds-and-delta-carousel.md)).

The sample covers one pair of reads. Once a few days of `delta-log.jsonl` have been
collected, pass the log with `--log` and rerun the script.
