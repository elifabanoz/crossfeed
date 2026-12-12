# 1. STIX 2.1 bundles are the only payload

Status: accepted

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
- Only indicators are mapped for now; malware, threat actor and relationship objects pass
  through unchanged if a source provides them.
