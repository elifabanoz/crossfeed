# crossfeed

crossfeed carries threat intelligence as signed STIX 2.1 one way across a data diode, into a
network that cannot ask for anything back.

```
 LOW SIDE (connected)

   feeds ────► normalize ────► store ────► delta or ────► sign ────► frames + XOR parity
   abuse.ch,   to STIX 2.1     SQLite      snapshot,      Ed25519    3 rounds, interleaved;
   JSONL                                   per stream                recent deltas repeated
                                                                        │
 ════════════════════════════ data diode: UDP, one way ═════════════════╪═════════════════
                                                                        ▼
 HIGH SIDE (protected, no route out)

   TAXII 2.1 ◄──── index ◄──────┐
   scanners ◄──── SHA-256 list ◄┼──── apply ◄────── verify ◄──────── reassemble
   archive ◄────────────────────┘     in order;       size,            bounded
                                      early deltas    signature,
                                      wait on disk    digest
```

## Results so far

| what | result | kind | where |
|---|---|---|---|
| Change between two full reads of ThreatFox and URLhaus, 9.6 hours apart (12 December 2026) | 834 indicators; delta 63 KB against a 33.6 MB snapshot (0.19 %), gzip | measured | [`benchmarks/data/delta-log.jsonl`](benchmarks/data/delta-log.jsonl) |
| Peak memory of the low side reading both full exports | 670 MiB | measured, container lab, December 2026 | [docs/configuration.md](docs/configuration.md) |
| 3 MiB transfers lost at 1 % mean loss in bursts of 10 datagrams, 3 rounds | 13 of 20 000 with the parity groups sent one after another, none with them interleaved | model: simulated channel, decoder checked against the real reassembler | [benchmarks](benchmarks/README.md), [`fec_bursts.csv`](benchmarks/results/fec_bursts.csv) |
| Default settings (snapshot every 12 h, last 4 deltas repeated), 12 streams | 254 MB a day on the link; a lost delta repaired by the next 15-minute cycle, if its repeat arrives | model, from the measured change rate | [benchmarks](benchmarks/README.md), [`snapshot_carousel.csv`](benchmarks/results/snapshot_carousel.csv) |

The link figures come from models and from a container lab that simulates the diode; crossfeed
has not yet run across diode hardware.

![Chance that a 3 MiB transfer is not delivered under bursty loss, with and without interleaving](benchmarks/results/fec_bursts.svg)

## Why

Normal TI sharing uses TAXII, which works by request and response. A protected network behind a
unidirectional gateway can't send requests, so its SIEM, sandbox and scanners keep working with
indicators that get older every day. crossfeed splits the job into two halves that never talk
back to each other:

- **Low side (connected):** collects feeds, normalizes them to STIX 2.1, packages them as
  numbered and signed transfers, and pushes them through the diode over UDP.
- **High side (protected):** reassembles the transfers, checks signature and digest, applies
  them in order, and serves the result locally: as an archive for a TAXII 2.1 server, and as
  a plain SHA-256 list for file scanners.

## Design in one paragraph

The contract between the two sides is a signed manifest plus a STIX bundle (see
[docs/protocol.md](docs/protocol.md)). The manifest carries the stream position (epoch and
sequence) and the payload's SHA-256, and the producer signs it with Ed25519. The high side
trusts only keys that were installed on it out of band. Because there are no acknowledgements,
each transfer is self-describing at the frame level, protected by XOR parity per block group,
and sent in several rounds. The receiver applies snapshots and contiguous deltas, holds deltas
that arrive early, and ignores replays. Background is in [docs/architecture.md](docs/architecture.md),
[docs/threat-model.md](docs/threat-model.md) and the decision records in [docs/adr](docs/adr).

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev,taxii]'

crossfeed keygen --out keys --name low
crossfeed pack --input examples/indicators.sample.jsonl --key keys/low.key
crossfeed inspect --trust keys var/low/outbox/*.envelope.json var/low/outbox/*.payload

# two terminals
crossfeed receive --trust keys --hash-list var/high/hashes.txt --bind 127.0.0.1
crossfeed send --host 127.0.0.1 var/low/outbox/*.envelope.json var/low/outbox/*.payload
```

Feeds from abuse.ch need an Auth-Key in `CROSSFEED_ABUSECH_AUTH_KEY`. `collect` writes the
same JSONL format that `pack` reads:

```bash
crossfeed collect --source threatfox --out var/low/collected/threatfox.jsonl
crossfeed pack --input var/low/collected/threatfox.jsonl --key keys/low.key
```

Sources are `threatfox` (IOCs first seen in the last day), `urlhaus` (URLs added in the last
three days) and `malwarebazaar` (the latest 100 samples). Rows without a confidence get a
per-source default from the configuration file, see [docs/configuration.md](docs/configuration.md).

`run-low` runs the whole low side in a loop: it reads the due sources into a SQLite store and
sends each source on its own streams, split into shards so that no snapshot grows too large
([ADR 7](docs/adr/0007-streams-per-source-and-shard.md)). Each stream gets a snapshot every
12 hours and a delta when something changed, and every transfer is written to
`var/low/outbox/` as well. A delta's rounds go out minutes apart, and each cycle repeats every
stream's latest deltas, so a lost delta is repaired within a cycle instead of at the next
snapshot ([ADR 8](docs/adr/0008-spread-rounds-and-delta-carousel.md)). Sources, schedules and limits come from a TOML file:

```bash
crossfeed run-low --config low.toml          # add --once to run a single cycle
```

On the high side, `receive --taxii-index` keeps an index of everything the streams hold, and
`serve-taxii` answers TAXII 2.1 requests from it, read-only and with credentials
([docs/taxii.md](docs/taxii.md)):

```bash
pip install -e '.[taxii]'
crossfeed receive --trust keys --taxii-index var/high/taxii.sqlite3 --bind 127.0.0.1
crossfeed taxii-credential --token siem      # add the printed line to taxii.toml
crossfeed serve-taxii --config taxii.toml
```

To simulate the diode with containers (the high side has no outbound route at all), see
[deploy/README.md](deploy/README.md).

## Layout

```
crossfeed/
  contract/    manifest and envelope schemas, canonical JSON, signing, ordering rules
  stix/        indicator model, value normalization, STIX 2.1 mapping
  transport/   frame format, XOR parity, chunking, bounded reassembly, UDP
  low/         feed sources, configuration, indicator store, packager, scheduler
  high/        intake (verify, order, apply), sinks, allow list, TAXII index and server
docs/          architecture, wire protocol, configuration, threat model, decision records
deploy/        container setup that simulates a one-way link
benchmarks/    delivery under loss and the snapshot interval trade-off, with results
tests/         unit tests and a loopback end-to-end test
```

## Status

Working, with tests:

- **Contract and transport:** signed manifest and STIX bundle, frames with XOR parity sent
  in rounds with the groups interleaved, bounded reassembly, ordering by epoch and sequence;
  small transfers sent in rounds minutes apart, and recent deltas repeated every cycle.
- **Low side:** sources for ThreatFox, URLhaus and MalwareBazaar (recent queries, plus full
  exports for ThreatFox and URLhaus) and local JSONL files; an indicator store with deltas,
  periodic snapshots, expiry and revocation ([ADR 6](docs/adr/0006-expiry-and-revocation.md));
  one stream per source and shard ([ADR 7](docs/adr/0007-streams-per-source-and-shard.md));
  a status file with stream positions, snapshot sizes and peak memory; a log of how much
  each full read changed next to the snapshot size.
- **High side:** the socket read on its own thread; early deltas spooled to disk; the
  archive, a SHA-256 list for scanners, and a read-only TAXII 2.1 server over the union of
  all streams; an allow list of values the site has cleared; a status file with a
  starvation alarm.
- **Measurements:** delivery under independent and bursty loss for parity groups, rounds and
  interleaving; the snapshot interval weighed against link bytes and recovery from a lost
  delta, from measured feed changes ([benchmarks](benchmarks/README.md)).

Next:

1. Telling TAXII clients about the site's allow list, as opinion objects in a collection of
   their own
2. Key rotation without downtime
3. A file-based transport for diodes that carry files
4. A trial with common TAXII clients and threat intelligence platforms

## Development

```bash
ruff check . && ruff format --check . && python -m pytest -q
```

## Data sources

ThreatFox, URLhaus and MalwareBazaar are run by abuse.ch; the indicators belong to abuse.ch
and the people who report them, and crossfeed fetches them with the operator's own Auth-Key.
Using the data is subject to the
[abuse.ch terms of use](https://abuse.ch/terms-of-use/): free under fair-use limits for
not-for-profit purposes, while commercial use may need a paid subscription.

## License

All rights reserved; see [LICENSE](LICENSE). The source is published for viewing only. For
permission to use, copy, modify or distribute it, contact Ayşenur Elif Abanoz through
https://elifabanoz.com.
