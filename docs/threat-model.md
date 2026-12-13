# Threat model

## Assets

- Integrity of the indicator set on the high side: a forged "benign" verdict or a removed
  indicator lets malware through; a forged malicious one causes false blocks.
- Availability of the high side receiver and the tools that depend on it.
- The producer signing key.

## Trust boundaries

1. Internet feeds → low side collector
2. Low side → diode → high side receiver (the main boundary)
3. High side receiver → consumers (TAXII clients, scanners)

## Adversaries and mitigations

| adversary / event                                   | mitigation                                                                                      |
|-----------------------------------------------------|-------------------------------------------------------------------------------------------------|
| Host on the low network injects datagrams           | Ed25519 signature over the manifest; payload bound by SHA-256; trust store only on high side   |
| Injected frames poison reassembly of a real transfer | transfer id = hash of envelope; geometry must match; failed verification resets the transfer  |
| Replay of an old, validly signed transfer           | per-stream `(epoch, sequence)`; older or equal positions are not applied                       |
| Forced rollback to an old epoch                     | epochs only move forward; a lower epoch is stale                                               |
| Memory or disk exhaustion on the high side          | caps on transfers in flight, transfer size, partial lifetime, decoded size; waiting deltas are spooled to disk with a count per stream and a byte total |
| Compression bomb                                    | gzip decoded in chunks against a hard limit                                                     |
| Malformed JSON or STIX causing parser issues        | schema validation of envelope and manifest; payload parsed only after its digest matched       |
| Packet loss and reordering                          | parity, rounds (minutes apart for small transfers), a carousel of recent deltas, snapshots, gap buffering |
| Feed endpoint or network path serves hostile responses | HTTPS to an allow-listed host per source, no redirects, timeouts and a download deadline, caps on received and decompressed bytes, rows that fail validation are skipped and counted |
| Feed credential leaks                               | Auth-Key read from the environment; query APIs get it as a header. Export downloads need it in the URL path: the URL is built only when the request is sent, shown as `<redacted>` in logs, errors and reprs, redirects are refused, and over HTTPS the path is not visible to proxies that do not intercept TLS |
| Snapshot outgrows what the receiver will decode   | one stream per source and shard keeps each snapshot small (ADR 7); the low side refuses to build a transfer over the limit, spends no sequence on it, and warns at 75 % |
| Expired indicator lingers or a false positive returns | expiry and revocation are written into the signed objects (ADR 6); receivers decide from the object, not from their clock; a revoked value comes back only under a new id |
| Compromised feed publishes bad data                 | not solved by transport; source allow list, per-source confidence, revocation in deltas; on the high side, an allow list of values that are never published as active, whoever reports them |
| TAXII server misused on the protected network       | read-only, GET only; credentials required (scrypt-hashed passwords or hashed bearer tokens); refuses wildcard addresses so it never listens on the diode interface; TLS required off loopback; filter lists and page sizes are capped |
| Stolen producer key                                 | key stays on the low side with file mode 0600; rotation by installing a new public key and removing the old one on the high side |

## Residual risks

- **The low side is a single point of trust.** Whoever controls it and its key controls what
  the high side believes. Two-person signing (two keys, both required) is a possible extension.
- **No confidentiality.** Transfers are signed, not encrypted. Indicators are usually not
  secret; if they are, add payload encryption with a key provisioned on the high side.
- **Silent starvation.** An attacker on the low network can drop or flood traffic so that
  nothing new arrives. This cannot be prevented from the high side, only noticed: a stream
  that applied nothing for twice the snapshot interval (`receive --snapshot-every`) is logged
  as a WARNING and listed under `starving` in the high side's `metrics.json`.
- **Timestamps are informational.** The high side does not trust `created` for any decision.
