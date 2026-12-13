# Low side configuration

The low side reads a TOML file. Every key has a default in
[`crossfeed/low/defaults.toml`](../crossfeed/low/defaults.toml); a site file passed with
`--config` overrides single keys and leaves the rest alone. Unknown keys, wrong types and
out-of-range values are errors, so a typo never falls back to a default without notice.

```toml
[low]
key = "/etc/crossfeed/low.key"
state_dir = "/var/lib/crossfeed"

[send]
host = "192.0.2.10"

[sources.threatfox]
enabled = true

[files.curated]
path = "/etc/crossfeed/curated.jsonl"
full_every_seconds = 900
```

## Sources and read modes

A source is read in one of two modes:

- **recent**: what the feed added lately. A recent read adds and updates indicators but never
  ends one: an indicator that drops out of the window may still be served by the feed.
- **full**: everything the feed still serves. An indicator expires once the source left it
  out of `expire_after_missing` consecutive full reads.

Each source declares the modes it supports, and the configuration schedules them with
`recent_every_seconds` and `full_every_seconds` (0 turns a mode off). ThreatFox and URLhaus
support both; MalwareBazaar supports recent reads only. A local JSONL file under
`[files.<name>]` is a complete list maintained by hand and is read in full mode; a row with
`"revoked": true` marks a false positive.

The abuse.ch full exports are served only with the Auth-Key in the URL path. crossfeed builds
that URL only when the request is sent and shows the key as `<redacted>` in every log line,
error message and repr; redirects are refused. An export counts against a daily download
allowance, so full reads run at most every six hours and at most four times per UTC day, and
a failed attempt counts too. The defaults read each export twice a day. An export is parsed
in memory: a cycle that read both exports peaked at 670 MiB in December 2026.

Each source keeps its own indicators: when two feeds report the same value, each has its
own object with its own confidence, labels and lifecycle, and one feed dropping the value does
not end the other's. The high side joins them ([ADR 7](adr/0007-streams-per-source-and-shard.md)).

## Expiry, revocation and pruning

How an indicator ends is described in [ADR 6](adr/0006-expiry-and-revocation.md). Besides
full reads, `[expire_after_days]` expires indicators that their source has not reported for
that many days, per type; 0 turns ageing off. By default addresses age after 30 days, URLs after 90 and
domains after 180; hashes never age and end only through a full read or a false positive.
Expired and revoked indicators stay in the store until the first snapshot of their stream
without them is `prune_inactive_after_days` old. A false positive (a `"revoked": true` row in
a local file) ends only that source's indicator.

## Streams and shards

Each source sends on its own streams, `shards` of them, named `<source>.<shard>`
(`urlhaus.03`); an indicator's shard follows from its STIX id
([protocol.md](protocol.md#9-streams-and-sharding)). Each stream has its own numbering and
its own snapshots, so the size of a snapshot is the size of one shard, not of everything. The
packaged counts come from the December 2026 exports and keep a shard below 32 MiB decoded:

| source        | shards | decoded, all shards | per shard |
|---------------|-------:|--------------------:|----------:|
| ThreatFox     | 4      | about 88 MiB        | 22 MiB    |
| URLhaus       | 8      | about 155 MiB       | 20 MiB    |
| MalwareBazaar | 1      | small, but grows    |           |

Changing `shards` is safe at any time. The next cycle opens the new streams, sends a
snapshot on every remaining stream of the source, and closes streams that are no longer used
with an empty snapshot; a source that is turned off has its streams closed the same way.
MalwareBazaar is read in recent mode only and hashes do not age, so its stream only grows:
raise its count when the size warning below appears.

## Confidence

`default_confidence` applies only to rows that carry no confidence of their own. The packaged
values (ThreatFox 50, URLhaus 70, MalwareBazaar 80) are heuristics chosen by hand, not
measurements; set them to how much each feed is trusted at your site.

`[confidence] compromised_cap` (default 30) bounds the confidence of domains and IP
addresses that a feed marks as compromised. Those belong to legitimate hosts that were taken
over, and blocking them costs more than blocking infrastructure an attacker set up.

## Loop and limits

`run-low` wakes every `cycle_seconds`, reads the sources that are due, and sends at most one
transfer per stream: a snapshot when the stream has none in its epoch yet or its turn in the
snapshot interval has come, otherwise a delta with what changed, or nothing. Each stream
snapshots once every `snapshot_every_seconds` (12 hours) at a phase of its own, so the
snapshots of different streams fall into different cycles. A shorter interval costs more
bytes and shortens the wait of a stream that missed a snapshot, during a receiver outage for
instance; [ADR 8](adr/0008-spread-rounds-and-delta-carousel.md) has the numbers. Set the high
side's `receive --snapshot-every` to the same value, since its starvation alarm counts on it.
After a forced snapshot (a new stream, a changed shard count) the next one comes after one
half to one and a half intervals. State lives in
`state_dir`: `store.sqlite3` (indicators, streams, sent transfers), `streams/<stream>.json`
(each stream's position), `outbox/` (the newest `outbox_keep` transfers of each stream) and
`metrics.json` (a status report rewritten every cycle, with each stream's position and
snapshot size and the process's peak memory as `peak_rss_bytes`, where the platform reports
it).

After every successful full read, `run-low` appends one JSON line to `delta-log.jsonl` in
`state_dir`. It records how much the source changed since its previous full read and what
that weighs next to a snapshot, for sizing the link and the snapshot interval:

| field | meaning |
|---|---|
| `at`, `previous_full_read`, `interval_seconds` | this read, the previous successful full read of the source, and the time between them (`null` on the first) |
| `indicators_read`, `skipped` | what this read returned |
| `active`, `added`, `changed`, `ended` | active indicators now; since the previous full read: new ones, new versions of existing ones, and endings (expired or revoked), whether a full or a recent read caused them |
| `missing`, `expire_after_missing` | active indicators left out of the latest full read and not yet expired, and how many misses end one |
| `delta` | `objects`, `transfers`, `bytes` (gzip) and `decoded_bytes` of the changes, encoded as one delta per stream with the source identity |
| `snapshot` | the same for a snapshot of every stream of the source as it stands after the read |

The sizes are payload bytes, without the envelope, frames or parity. In production the changes
go out in smaller deltas cycle by cycle, so the real delta traffic is somewhat larger. Measuring
encodes every snapshot once more, which takes seconds for a source of a few hundred thousand
indicators. The file is kept under 4 MiB by dropping its oldest lines; a failure to write it is
logged and does not stop the cycle.

The store holds at most `max_objects` indicators; new ones beyond that are refused and
logged. A transfer whose encoded payload exceeds `max_payload_bytes`, or whose bundle would
decode to more than `max_decoded_bytes`, is not built, and no sequence number is spent on it.
Keep `max_decoded_bytes` at or below the receiver's own decoding limit (256 MiB by default):
the receiver drops a larger payload and has no way to say so. Both limits apply per transfer,
so per stream. A transfer that decodes to more than 75 % of `max_decoded_bytes` is logged as
a warning, and its stream is listed under `near_limit` in `metrics.json`; raise the source's
`shards` before its snapshots stop fitting. A snapshot that cannot be built is reported the
same way and retried every cycle.

## Sending

`[send]` sets where transfers go (`host`, `port`), the line rate the sender stays under
(`bytes_per_second`, 0 for no limit) and how each transfer is repeated. Nothing here is part of
the wire contract: the receiver takes frames in any order and at any time, and drops copies of
what it already has.

- **Rounds.** A transfer of `spread_below_bytes` (64 KiB) or more, typically a snapshot, goes
  out `rounds` times (3), back to back, half a second apart. A smaller one, typically a delta,
  goes out once at each of `spread_offsets_seconds` after it is built (`[0, 30, 300]`). A
  delta is a handful of datagrams. Any outage longer than half a second, of the link or of the
  receiver, would take all its rounds if they were back to back; it rarely spans rounds
  minutes apart. Consecutive offsets must be less than 900 s apart, the time the receiver
  keeps a partial transfer, so that rounds can still complete each other's parity groups. All
  rounds share one sending thread and the line rate, so a small transfer's later round waits
  while a snapshot is on the wire. On SIGINT or SIGTERM, rounds still waiting are sent at
  once. With `--once`, `run-low` waits for them, up to the last offset.
- **Carousel.** Every cycle, each stream also sends its last `carousel` deltas (4) since its
  latest snapshot once more, read back from the outbox. A receiver that lost one of them
  applies the copy, and the deltas waiting behind it go through with it. Without the copy, the
  stream would stay behind until its next snapshot. A receiver that already has a delta drops
  the copy as soon as it recognises the transfer, before verifying it again. Snapshots are
  never repeated. `carousel` may not exceed `outbox_keep`; 0 turns the carousel off. The cost
  is one round of up to `carousel` small transfers per stream and cycle; `metrics.json` reports
  it under `link`:

  | field | meaning |
  |---|---|
  | `since` | when the counts started (the process start) |
  | `total`, `last_cycle` | `transfers` and `transfer_bytes` for new transfers, `carousel_transfers` and `carousel_bytes` for repeats; bytes are datagram bytes over all rounds |

  A delta stays in the carousel for at least `carousel` delta-sending cycles. Losing a delta
  then costs one cycle (15 minutes by default) instead of up to a snapshot interval, as long
  as one copy arrives. A receiver that was down for longer, or missed a snapshot, still waits
  for the stream's next snapshot. [benchmarks/README.md](../benchmarks/README.md) weighs both
  sides.
