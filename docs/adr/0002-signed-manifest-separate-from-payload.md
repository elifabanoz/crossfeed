# 2. A small signed manifest binds the payload by digest

Status: accepted

## Context

The receiver must reject forged or modified transfers before doing anything expensive. The
payload can be tens of megabytes; signatures in the frame layer would need a key per frame or
a hash chain.

## Decision

The producer signs a small manifest (canonical JSON, Ed25519, domain-separated) that contains
the payload's length and SHA-256. The transport carries the envelope and the payload
separately. Ed25519 was chosen for small keys and signatures, deterministic signing (no nonce
to get wrong) and wide library support.

## Consequences

- Verification costs one signature check and one hash, independent of how the payload was
  split into frames.
- The manifest can be inspected and logged on its own.
- Canonical JSON must be reproduced exactly; floats are excluded to avoid formatting
  differences between implementations.
