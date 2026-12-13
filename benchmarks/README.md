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

Real links lose packets in bursts, which hurts XOR parity more than this model predicts:
two losses in one group are then far likelier than independent losses suggest. The sender
paces its output to avoid the bursts that come from overrunning the link; bursts from the
link itself would need interleaving across groups or a stronger code, and are what a
measurement on the hardware should look for.
