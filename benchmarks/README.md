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
