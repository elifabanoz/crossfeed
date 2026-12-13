# Feed fixtures

Synthetic data generated from the structure of real responses. The files follow the
ThreatFox, URLhaus and MalwareBazaar responses field by field (the same keys, nesting, value
types, nulls, status words and row order), but every value that names something real was
replaced:

- addresses are in the documentation ranges 192.0.2.0/24, 198.51.100.0/24 and
  203.0.113.0/24, and domains end in `.test` or `.example`;
- hashes, fuzzy hashes and ids are random but well-formed;
- malware families, aliases and campaign tags are made-up generic names (`AlphaBot`,
  `CharlieRAT`, `CAMPAIGN-A`), while placeholder names such as `Unknown Loader` and
  `Unknown RAT`, and plain tags such as `elf` or `exe`, are kept as the feeds write them.

The oddities of real data are kept on purpose, because the parsers have to cope with them:
ThreatFox reporting one value under several ids and one address on several ports,
placeholder family names, hosts marked as compromised, `ip:port` values, long tag lists,
tags that are addresses or domains, a tag with a trailing space, and in the full exports a
few rows no indicator can come from (an IPv6 address, a domain with an underscore, a URL
with a space).
