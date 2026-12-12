# 5. Revocation only from full reads

Status: accepted; the revocation part is replaced by [ADR 6](0006-expiry-and-revocation.md).

## Context

Most feeds offer a query for recent additions. Such a query says nothing about what was
withdrawn: an indicator that drops out of a three-day window may still be listed by the feed.
Revoking indicators that were simply not seen for a while would remove valid indicators from
the protected network and would make the result depend on how often the collector runs.

A feed that publishes a complete list (a full export, or a list maintained by hand) does show
withdrawals, but a single missing entry may be a partial or failed export.

## Decision

Every source declares the read modes it supports: recent, full, or both. The store keeps one
sighting per source and indicator.

- A recent read adds, updates and refreshes sightings. It never removes anything.
- A full read counts a miss for every sighting of that source that is not in the export.
  After `revoke_after_missing` consecutive misses the sighting is dropped.
- An indicator is revoked when its last sighting is dropped. A source without a full mode
  never drops a sighting, so it never causes a revocation.

Revocation is permanent, as STIX 2.1 requires for revoked objects. An indicator that shows up
again later is counted in the logs and not re-issued under the same id.

## Consequences

- The abuse.ch sources only offer recent reads without putting the Auth-Key in the URL, so
  their indicators are never revoked and the store only grows. `max_objects` and
  `max_payload_bytes` bound it; a snapshot that no longer fits is an error, not a silent cut.
- A feed outage delays revocations instead of causing them, because failed reads are not
  counted.
- Withdrawn indicators that later return stay revoked. Re-issuing them would need a
  different representation (for example `valid_until` instead of `revoked`), which changes
  what the high side sinks do and is left for a later decision.
