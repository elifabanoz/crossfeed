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
- **full**: everything the feed still serves. An indicator expires once it was missing from
  `expire_after_missing` consecutive full reads of every full-mode source that reported it.

Each source declares the modes it supports, and the configuration schedules them with
`recent_every_seconds` and `full_every_seconds` (0 turns a mode off). ThreatFox and URLhaus
support both; MalwareBazaar supports recent reads only. A local JSONL file under
`[files.<name>]` is a complete list maintained by hand and is read in full mode; a row with
`"revoked": true` marks a false positive.

The abuse.ch full exports are served only with the Auth-Key in the URL path. crossfeed builds
that URL only when the request is sent and shows the key as `<redacted>` in every log line,
error message and repr; redirects are refused. An export counts against a daily download
allowance, so full reads run at most every six hours and at most four times per UTC day, and
a failed attempt counts too. The defaults read each export twice a day. Parsing an export
needs about four times its unzipped size in memory (about 650 MB for URLhaus in late 2026).

## Expiry, revocation and pruning

How an indicator ends is described in [ADR 6](adr/0006-expiry-and-revocation.md). Besides
full reads, `[expire_after_days]` expires indicators that nobody reported for that many days,
per type; 0 turns ageing off. By default addresses age after 30 days, URLs after 90 and
domains after 180; hashes never age and end only through a full read or a false positive.
Expired and revoked indicators stay in the store until the first snapshot without them is
`prune_inactive_after_days` old.

## Confidence

`default_confidence` applies only to rows that carry no confidence of their own. The packaged
values (ThreatFox 50, URLhaus 70, MalwareBazaar 80) are heuristics chosen by hand, not
measurements; set them to how much each feed is trusted at your site.

`[confidence] compromised_cap` (default 30) bounds the confidence of domains and IP
addresses that a feed marks as compromised. Those belong to legitimate hosts that were taken
over, and blocking them costs more than blocking infrastructure an attacker set up.

## Loop and limits

`run-low` wakes every `cycle_seconds`, reads the sources that are due, and sends at most one
transfer: a snapshot when the epoch has none yet or the last one is older than
`snapshot_every_seconds`, otherwise a delta with what changed, or nothing. State lives in
`state_dir`: `store.sqlite3` (indicators, sightings, sent transfers), `state.json` (stream
position) and `outbox/` (the newest `outbox_keep` transfers).

The store holds at most `max_objects` indicators; new ones beyond that are refused and
logged. A transfer whose encoded payload exceeds `max_payload_bytes`, or whose bundle would
decode to more than `max_decoded_bytes`, is not built, and no sequence number is spent on it.
Keep `max_decoded_bytes` at or below the receiver's own decoding limit (256 MiB by default):
the receiver drops a larger payload and has no way to say so. With both abuse.ch full exports
enabled, a snapshot decoded to about 241 MiB in December 2026.
