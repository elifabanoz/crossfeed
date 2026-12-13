# Wire protocol, version 1

This is the contract between the low side and the high side. Both sides must agree on it byte
for byte; anything not described here is not part of the protocol.

## 1. Transfer

A transfer is two byte strings:

| part     | content                                                              |
|----------|----------------------------------------------------------------------|
| envelope | canonical JSON: the manifest plus a detached Ed25519 signature       |
| payload  | a STIX 2.1 bundle in canonical JSON, optionally gzip-encoded         |

The manifest binds the payload by its exact length and SHA-256, so the signature covers the
whole transfer.

## 2. Canonical JSON

Used for everything that is hashed or signed. Object keys sorted by code point, no whitespace
between tokens, UTF-8 without escaping non-ASCII, `allow_nan` off. Only integers in the range
±(2^53 − 1) are allowed as numbers; floats are rejected. This is a strict subset of RFC 8785.

## 3. Manifest (`crossfeed.manifest/1`)

Schema: [`crossfeed/contract/schemas/manifest-v1.schema.json`](../crossfeed/contract/schemas/manifest-v1.schema.json)

```json
{
  "schema": "crossfeed.manifest/1",
  "stream": "ti",
  "epoch": 1,
  "sequence": 42,
  "kind": "delta",
  "created": "2026-12-12T09:00:00Z",
  "producer": {"id": "crossfeed-low", "version": "0.1.0"},
  "payload": {
    "media_type": "application/stix+json;version=2.1",
    "encoding": "gzip",
    "size": 18304,
    "sha256": "<64 lowercase hex>",
    "object_count": 120
  }
}
```

| field            | meaning                                                                    |
|------------------|----------------------------------------------------------------------------|
| `stream`         | independent channel; ordering is tracked per stream                        |
| `epoch`          | producer generation; raised when the producer's counter is reset           |
| `sequence`       | 1, 2, 3, … inside an epoch, with no gaps                                   |
| `kind`           | `snapshot` replaces the stream's state, `delta` is applied on top of it    |
| `payload.size`   | length of the payload bytes as transferred (after encoding)                |
| `payload.sha256` | digest of the payload bytes as transferred                                 |

## 4. Envelope (`crossfeed.envelope/1`)

Schema: [`crossfeed/contract/schemas/envelope-v1.schema.json`](../crossfeed/contract/schemas/envelope-v1.schema.json)

```json
{
  "schema": "crossfeed.envelope/1",
  "manifest": { ... },
  "signature": {"alg": "ed25519", "key_id": "<32 hex>", "value": "<base64>"}
}
```

- Signed message: `"crossfeed.manifest/1" || 0x00 || canonical_json(manifest)`. The prefix
  separates this signature domain from any other use of the key.
- `key_id`: first 16 bytes of SHA-256 over the raw 32-byte public key.
- Maximum envelope size: 4096 bytes. It must also fit in one frame body.

Receiver checks, in this order, and stops at the first failure:

1. envelope size, JSON parse, envelope schema
2. `key_id` is in the local trust store
3. signature verifies over the canonical manifest
4. manifest schema (after the signature; nothing in the manifest is trusted before)
5. payload length and SHA-256 equal the manifest
6. bounded decode (default limit 256 MiB), bundle type, object count

## 5. Frames

One frame per UDP datagram. Integers are big-endian.

| offset | size | field          | notes                                                  |
|-------:|-----:|----------------|--------------------------------------------------------|
| 0      | 4    | magic          | `CXFR`                                                 |
| 4      | 1    | version        | `1`                                                    |
| 5      | 1    | type           | 1 manifest, 2 data, 3 parity                           |
| 6      | 2    | group size     | data blocks per parity block; 0 disables parity        |
| 8      | 16   | transfer id    | first 16 bytes of SHA-256(envelope)                    |
| 24     | 4    | payload length | total payload bytes                                    |
| 28     | 4    | index          | data: block index; parity: group index; manifest: 0    |
| 32     | 4    | block count    | `ceil(payload length / block size)`                    |
| 36     | 2    | block size     | nominal data block size                                |
| 38     | 2    | body length    |                                                        |
| 40     | 4    | crc32          | over header with this field zeroed, then body          |
| 44     |      | body           | envelope, data block, or parity block                  |

Every frame repeats the transfer geometry. A receiver starts reassembly from any frame and
drops frames whose geometry disagrees with the first one it saw for that transfer id. A
manifest frame whose body does not hash to the transfer id is dropped.

Defaults: block size 1400 (1444-byte datagrams, below the 1472-byte UDP payload of a 1500 MTU
link), group size 8, three manifest copies spread through the transfer, three rounds.

When and how often a transfer is sent is up to the producer and not part of the protocol. A
receiver must accept a transfer's frames spread over minutes, and copies of a whole transfer
it already has. The reference producer sends small transfers in rounds minutes apart and
repeats each stream's recent deltas every cycle ([ADR 8](adr/0008-spread-rounds-and-delta-carousel.md)).
A copy of a completed transfer is dropped by its transfer id before verification; one that
reaches verification anyway is classified `duplicate` or `stale` (§7).

## 6. Parity

Data blocks are grouped by index: group `g` holds blocks `g·k … min(g·k+k, n)−1`. The parity
block of a group is the XOR of its data blocks, each zero-padded to the block size. One lost
block per group is rebuilt from the others; a rebuilt last block is trimmed using the payload
length. Losses beyond that are covered by the next round.

The order of frames within a round is not part of the protocol. The producer interleaves the
groups (block 0 of every group, then block 1 of every group, …, parity blocks last), so that
a burst of consecutive losses takes at most one block from each group as long as it is no
longer than the number of groups.

## 7. Ordering

The receiver stores, per stream, the `(epoch, sequence)` of the last applied transfer and
classifies each verified transfer:

| incoming | condition                                   | verdict   |
|----------|---------------------------------------------|-----------|
| snapshot | newer than current, or no state             | apply     |
| snapshot | equal to current                            | duplicate |
| snapshot | older than current                          | stale     |
| delta    | no state, or newer epoch                    | gap       |
| delta    | same epoch, `sequence = current + 1`        | apply     |
| delta    | same epoch, `sequence = current`            | duplicate |
| delta    | same epoch, `sequence < current`, or older epoch | stale |
| delta    | same epoch, `sequence > current + 1`        | gap       |

Gap deltas are held (bounded, on disk, verified again before use) and applied once the
missing ones arrive. A new epoch is entered
only through a snapshot. The position is written after all sinks have applied the transfer, so
sinks must be idempotent.

## 8. Indicator lifecycle

The payload is a STIX 2.1 bundle. Receivers decide whether an indicator is in force from the
object alone, never from their own clock:

- **passive** if `revoked` is `true`, or if `valid_until` is present and not later than the
  object's own `modified`;
- **active** otherwise.

Each source issues its own indicator for a value, with the id
`uuid5(namespace, "<source>:<type>:<value>")` ([ADR 7](adr/0007-streams-per-source-and-shard.md)).
Its `created_by_ref` names the source's identity object, `uuid5(namespace, "source:<source>")`
with the source name as `name`, `identity_class` `system` and a fixed timestamp, so the object
is the same in every transfer. Every non-empty bundle of a stream carries the identity of its
source as its first object.
The producer ends a source's indicator in one of two ways
([ADR 6](adr/0006-expiry-and-revocation.md)):

- **Expiry** (the source stopped listing it, or has not reported it for longer than the age
  limit of its type): a new version with `valid_until` equal to its `modified`. If the
  indicator comes back, a later version without `valid_until` makes it active again under the
  same id.
- **Revocation** (a definite false positive): a new version with `revoked: true`. STIX forbids
  later versions of a revoked object, so if the value comes back it is issued under a new id,
  `uuid5(namespace, "<source>:<type>:<value>:<generation>")` with the generation counted
  from 1. Generation 0 has no suffix.

One bundle may carry the same value twice: the passive last version of an old id and an
active new generation. Receivers that keep a per-value view, such as the hash list, treat the
value as active. A snapshot carries the active indicators of its stream, plus the passive
last version of any indicator that ended since the stream's previous transfer, so that every
ending crosses the link once even when a snapshot comes first. It replaces the receiver's view
of its stream; an indicator that a snapshot does not carry is no longer asserted by it.

## 9. Streams and sharding

A producer spreads its indicators over several streams, one per source and shard
([ADR 7](adr/0007-streams-per-source-and-shard.md)). This uses the stream field as it is; it
is not a version change, and a receiver needs no knowledge of sources or shards to order and
apply transfers.

- **Name:** `<source>.<shard>`, the shard in decimal with at least two digits, for example
  `urlhaus.03`. Source names are lowercase letters, digits, `-` and `_`.
- **Shard of an indicator:** the first eight bytes of SHA-256 over its STIX id (UTF-8), read
  as a big-endian unsigned integer, modulo the source's shard count. A new generation of a
  value may therefore land on a different stream than the revoked one.
- **Independence:** each stream has its own epoch and sequence (§7) and its own snapshots.
  A snapshot replaces the state of its own stream only. A receiver that keeps one view per
  value takes the union over all streams: a value is listed while any stream holds it as
  active.
- **Closing:** a stream that is no longer used is closed with a snapshot that carries no
  objects (`object_count` 0). The receiver then holds nothing for it. A closed stream may be
  opened again later by its next snapshot.
- **Changing the shard count:** the producer opens the new streams with a snapshot, sends a
  snapshot on every remaining stream of the source in the same cycle, and closes the streams
  that are no longer used, in that order. Once all of them are applied, every value is held
  by exactly the stream its id maps to.
- **Snapshot timing:** each stream snapshots once per interval at a phase of its own; after
  a snapshot off its phase, the next one comes after one half to one and a half intervals.
  Receivers do not depend on this.

## 10. Versioning

Any change to the frame layout raises the frame version. Any change to the manifest or envelope
that a version 1 receiver would misread raises the schema name (`crossfeed.manifest/2`).
Receivers reject versions they do not know; they never guess.
