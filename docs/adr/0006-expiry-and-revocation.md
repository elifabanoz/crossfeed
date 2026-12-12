# 6. Expiry and revocation are different things

Status: accepted. Replaces the revocation part of ADR 5. Amended by ADR 7: an
indicator belongs to one source, so "every full-mode source that reported it" is now
that one source, and the id includes the source.

## Context

ADR 5 revoked an indicator once every full-mode source had stopped listing it. That mixed two
different events. A feed dropping an indicator, or an indicator nobody has reported for
months, means "no longer known to be in use"; it may well come back. A false positive means
"this was wrong". STIX 2.1 makes revocation final for an id, so treating the first case as a
revocation meant a returning indicator could never be issued again under its id.

Recent-only sources also made the store grow without bound: nothing they reported ever ended.

## Decision

- **Expiry.** An indicator expires when it was missing from `expire_after_missing` consecutive
  full reads of every full-mode source that reported it, or when nobody reported it for longer
  than the age limit of its type (`[expire_after_days]`: ipv4 30, url 90, domain 180, hashes
  never). The producer issues a new version with `valid_until = modified`. When the indicator
  is reported again, a new version without `valid_until` makes it active under the same id.
- **Revocation** is used only for a definite false-positive signal from a source. The new
  version carries `revoked: true`, and the store moves the value's generation counter on at
  once. If the value is reported again, it is issued as a new object whose id includes the
  generation (`uuid5(namespace, "<type>:<value>:<generation>")`; generation 0 keeps the old
  name). The store keeps the counter per value.
- **Receivers** treat an indicator as passive when it is revoked, or when its `valid_until` is
  not later than its own `modified`. They do not consult their own clock. When one bundle holds
  a passive old id and an active new id for the same value, the active one wins.
- **Snapshots** carry only active indicators. Expired and revoked objects are pruned from the
  store once the first snapshot sent after they became inactive is
  `prune_inactive_after_days` old; generation counters are kept.

## Consequences

- The receiver's view converges without clock agreement between the two sides: everything it
  needs is in the signed objects.
- A returning indicator is active again within one cycle and keeps its id unless it was a false
  positive.
- The store is bounded by the age limits, except for hashes from recent-only sources, which
  never age; `max_objects` still caps it.
- Receivers built before this decision ignore `valid_until` and keep expired indicators until
  the next snapshot replaces their view.
- `valid_until = modified` is always later than `valid_from`, as STIX requires, because a new
  version's `modified` is placed after both the old `modified` and `valid_from`.
