# Lab setup: simulated diode

Two containers on an internal Docker network. The `high` container starts as root only to
install iptables rules (accept UDP 9500 in, drop all output), then drops to an unprivileged
user and runs the receiver. The containers reach each other by service name; no subnet is
pinned, so the lab does not clash with other Docker networks on the host. The `low`
container is also on a normal network so that it can reach the feeds; `high` is not.

## Keys

Keys are created on the host with a local install (`pip install -e .`); only the public key
goes to the high side. Run from the repository root.

```bash
crossfeed keygen --out deploy/keys --name low
mkdir -p deploy/trust
cp deploy/keys/low.pub deploy/trust/
```

```powershell
crossfeed keygen --out deploy/keys --name low
New-Item -ItemType Directory -Force deploy/trust | Out-Null
Copy-Item deploy/keys/low.pub deploy/trust/
```

On a Linux host the private key is created with mode 0600 and the `low` container runs as
uid 10001, so give that uid read access: `sudo chown 10001 deploy/keys/low.key`. Docker
Desktop does not need this.

## Run

The commands below work unchanged in bash and PowerShell. In Git Bash on Windows, run
`export MSYS_NO_PATHCONV=1` first, otherwise container paths such as `/app/...` are rewritten
to Windows paths.

```bash
cd deploy
docker compose up -d --build

docker compose exec low crossfeed pack --input /app/examples/indicators.sample.jsonl --key /app/keys/low.key
docker compose exec low sh -c 'f=$(ls var/low/outbox/*.envelope.json | tail -n 1); crossfeed send --host high $f ${f%.envelope.json}.payload'

docker compose logs high
docker compose exec high cat /app/var/high/hashes.txt
```

`pack` prints the transfer name and `send` the frame count; the `high` log then shows
`ti/1/1 snapshot -> apply`, and `hashes.txt` lists the SHA-256 of the sample file. Each
`pack` takes the next sequence number, and the `send` line always sends the newest transfer.

## Checks

The receiver runs as `crossfeed` (uid 10001). `docker compose exec` opens a root shell
because the service starts as root, so look at the process instead:

```bash
docker compose top high
docker compose exec high iptables -S
```

The high side cannot send anything, not even as root:

```bash
docker compose exec high python -c "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b'x', ('low', 9))"
# PermissionError: [Errno 1] Operation not permitted
```

## Feeds

[`low.toml`](low.toml) configures the loop for the lab: ThreatFox (4 shards), URLhaus (8) and
MalwareBazaar (1), which need `CROSSFEED_ABUSECH_AUTH_KEY` set in the shell that runs
`docker compose up`, plus the sample file, 14 streams in all. One cycle:

```bash
docker compose exec low crossfeed run-low --config /app/low.toml --once
```

[`check-streams.py`](check-streams.py) compares the low side's `metrics.json` with the high
side's `state.json` and prints one line per stream.

## Clean up

```bash
docker compose down -v
```

`-v` removes the state volumes, so the next run starts again at epoch 1, sequence 1.

A real deployment replaces the internal network and the iptables rules with the diode
hardware; the two processes and their configuration stay the same.
