# 7. One stream per source and shard

Status: accepted. Amends ADR 6: expiry and revocation are per source.

## Context

All indicators went out on one stream, so a snapshot carried every active indicator of every
feed. With the ThreatFox and URLhaus full exports enabled, a snapshot decoded to about
241 MiB in December 2026, against a receiver limit of 256 MiB. The feeds only grow, and a
snapshot over the limit is dropped by the receiver without any way to tell the producer.

Raising the receiver's limit only postpones the problem and raises the memory a receiver
needs. Splitting one snapshot into parts would change the manifest and the ordering rules.
Streams already exist in the contract: each has its own position, and a snapshot replaces
the state of its own stream only.

One stream for everything also tied the feeds to each other. An indicator stayed while any
source still reported it, so the store had to track who reported what, and an object's body
followed whichever source reported the value first.

## Decision

- **Streams.** Each source sends on `shards` streams named `<source>.<shard>`, with the
  shard as two or more decimal digits (`urlhaus.03`). An indicator's shard is
  `int.from_bytes(sha256(id)[:8], "big") mod shards`, from its STIX id. `shards` is set per
  source in the configuration; the defaults keep a shard below 32 MiB decoded with room to
  grow: ThreatFox 4 (about 22 MiB each in December 2026), URLhaus 8 (about 20 MiB),
  MalwareBazaar 1.
- **Each stream on its own.** Every stream has its own epoch, sequence and producer state
  file. Snapshots are spread over the snapshot interval: a stream snapshots at a phase of its
  own, so that the streams do not all send a snapshot in the same cycle.
- **Ids and lifecycle per source.** An indicator's id includes its source:
  `uuid5(namespace, "<source>:<type>:<value>")`, with `:<generation>` appended after a false
  positive. A source's indicator expires when that source stops reporting it, by the rules
  of ADR 6, regardless of other sources; a false positive from a source revokes only that
  source's indicator. The receiver joins the sources: the hash list holds one set per stream
  and publishes their union.
- **Changing the shard count.** Streams that did not exist before open with a snapshot. Every
  remaining stream of the source sends a snapshot in the same cycle, since its content
  changed. Streams no longer configured, because the count went down or the source was turned
  off, are closed with an empty snapshot (`object_count` 0). New streams are sent first and
  closing ones last, so a value that moves reaches its new stream before it leaves the old
  one.
- **Early warning.** A transfer that decodes to more than 75 % of `max_decoded_bytes` is
  logged as a warning, and the stream is flagged in the low side's `metrics.json`, so the
  shard count can be raised before snapshots stop fitting.
- The receiver's 256 MiB decoding limit stays as it is.

## Consequences

- No change to the manifest, the envelope or the frames: this is not a protocol version
  change. Receivers already track positions per stream and know nothing of sources or
  shards.
- A receiver that keeps one view per value, like the hash list, has to keep a set per stream
  and take their union; replacing a single global set on every snapshot would let one
  stream's snapshot remove what the others reported.
- The same value from two feeds is now two indicators with different ids, each with its own
  confidence and labels, created by its own source's identity object. A TAXII collection
  shows both.
- A false positive reported by one source no longer removes a value that another source still
  reports. A value that should not be acted on at a site, whoever reports it, goes on the high
  side's allow list (`receive --allow-list`), which every published view applies.
- Ids issued before this decision change once. Receivers converge with the first snapshot of
  each new stream. The old single stream sends nothing further; on a receiver its set stays
  in the hash list until `hashes.d/<stream>.txt` is removed by hand.
- The low side's store is rebuilt: schema 2 keeps objects per source and has no table of who
  reported what.
- A stream's size depends on its shard count, not on the other feeds; MalwareBazaar, read in
  recent mode only and with hashes that never age, grows until its shard count is raised.
