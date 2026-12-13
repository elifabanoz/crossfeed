# TAXII 2.1 on the high side

The high side serves what it received over a read-only TAXII 2.1 server, so that a SIEM or a
threat intelligence platform on the protected network can poll it like any other feed. It
needs the `taxii` extra:

```bash
pip install 'crossfeed[taxii]'
```

Two processes share one SQLite index. The receiver updates it as a sink, transfer by
transfer; the server only reads it.

```bash
crossfeed receive --trust trust --hash-list var/high/hashes.txt \
    --allow-list /etc/crossfeed/allow.txt --taxii-index var/high/taxii.sqlite3
crossfeed serve-taxii --config taxii.toml
```

## What is served

One API root, `/<api_root>/` (`/crossfeed/` by default), with one collection,
`0df4223e-86b5-5386-aa2f-266711e1b99c`, the same in every deployment. The collection is the
union of all streams ([ADR 7](adr/0007-streams-per-source-and-shard.md)): an object is in it
while at least one stream holds it, that is, while its stream's last snapshot or a delta after
it carried it. Two feeds that report the same value are two indicators with their own ids, and
each names its source's identity object in `created_by_ref`; both identity objects are in the
collection too.

- **One version per object.** Only the latest version is kept. `match[version]` accepts
  `last`, `first`, `all` or a timestamp, and the `versions` endpoint lists that one version.
- **Endings stay visible.** A revoked or expired version is served while a stream holds it and
  for `--keep-ended-days` (30) after it arrived, so a client that fetched the indicator before
  learns that it ended. An active object that no stream holds any more leaves at once.
- **The allow list applies.** An indicator for a value on the high side's allow list is not
  served at all: not in `objects`, not in `manifest`, and `objects/<id>/` answers 404. Give
  the server the same file as the receiver (`allow_list` below). It is read again when it
  changes. A client that fetched such an indicator before it was listed keeps its copy; tell
  the client's operators, or expire it there.
- **`date_added`** is when a version entered the index, by the receiver's clock, and strictly
  increasing. It is the order of every answer and the key of pagination; it plays no part in
  deciding whether an indicator is in force.

## Endpoints

All answers use `application/taxii+json;version=2.1`. A request whose `Accept` header allows
neither that nor `*/*` gets 406. Only GET is answered; anything else gets 405.

| path                                                     | answers                          |
|----------------------------------------------------------|----------------------------------|
| `/taxii2/`                                               | discovery                        |
| `/<root>/`                                               | API root                         |
| `/<root>/collections/`                                   | the collection                   |
| `/<root>/collections/<id>/`                              | the collection                   |
| `/<root>/collections/<id>/objects/`                      | envelope of objects              |
| `/<root>/collections/<id>/objects/<object id>/`          | envelope with that object        |
| `/<root>/collections/<id>/objects/<object id>/versions/` | its version                      |
| `/<root>/collections/<id>/manifest/`                     | id, date_added, version per item |

Filters: `added_after`, `limit`, `next`, `match[id]`, `match[type]`, `match[version]` and
`match[spec_version]`; a `match[...]` filter takes a comma-separated list of at most 100
values. `limit` is capped at `max_page_size`. When more items follow, the answer has
`"more": true` and a `next` token, and `X-TAXII-Date-Added-First` and `-Last` give the range
of the page.

## Configuration

```toml
[taxii]
index = "/var/lib/crossfeed/taxii.sqlite3"
allow_list = "/etc/crossfeed/allow.txt"
bind = "127.0.0.1"        # never a wildcard; other than loopback only with TLS
port = 9443
# tls_cert = "/etc/crossfeed/taxii.crt"
# tls_key = "/etc/crossfeed/taxii.key"
# api_root = "crossfeed", title, description
# page_size = 100, max_page_size = 1000

[taxii.users]             # HTTP Basic
analyst = "scrypt$16384$8$1$..."

[taxii.tokens]            # Authorization: Bearer <token>, or Token <token>
siem = "3f9a..."
```

The server must never answer on the diode interface, so `bind` may not be `0.0.0.0` or `::`:
name the address of the interface the consumers reach. An address other than loopback needs
`tls_cert` and `tls_key`. At least one user or token is required; there is no anonymous
access. The file stores hashes only, which `taxii-credential` prints:

```bash
crossfeed taxii-credential --user analyst   # asks for the password; prints an scrypt hash
crossfeed taxii-credential --token siem     # prints a new token once, and its SHA-256
```

## Rebuilding the index

The index can always be rebuilt from the archive: for every stream, the last snapshot of its
last epoch and the deltas after it. The receiver does this by itself when `--taxii-index`
names a file that does not exist; by hand:

```bash
crossfeed rebuild-index --archive var/high/archive --index var/high/taxii.sqlite3
```

A rebuilt index starts from those snapshots, so endings that arrived before them are not
served again. A rebuilt version's `date_added` is about when its transfer was archived, so
clients polling with `added_after` do not fetch what they already have once more.
