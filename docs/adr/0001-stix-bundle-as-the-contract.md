# 1. STIX 2.1 bundles are the only payload

Status: accepted; partly changed by [ADR 7](0007-streams-per-source-and-shard.md)

## Context

The high side feeds several consumers (SIEM, TIP, sandbox, file scanners) that already speak
STIX/TAXII or can be adapted to it. A custom indicator format would need converters on both
sides and would drift.

## Decision

Payloads are STIX 2.1 bundles. Feed-specific data is mapped to a small internal `Indicator`
model first and from there to STIX, with deterministic ids (UUIDv5 over type and normalized
value) so that the same observable from two feeds is one object.

## Consequences

- Any STIX producer can become a source, including in-house analysis tools.
- Deduplication and revocation work by id across feeds and transfers.

## Changed by ADR 7

Ids are no longer shared between feeds. Each source asserts its own indicator for a value,
with the id `uuid5("<source>:<type>:<value>")`, and its own identity object as the creator
(`created_by_ref`). The same observable from two feeds is now two objects; deduplication by
value is left to the receiver, and revocation by id ends only that source's indicator. The
payload is still a STIX 2.1 bundle, and the rest of this decision stands.
- Only indicators are mapped for now; malware, threat actor and relationship objects pass
  through unchanged if a source provides them.
