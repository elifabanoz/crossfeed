# Lab setup: simulated diode

Two containers on an internal Docker network. The `high` container starts as root only to
install iptables rules (accept UDP 9500 in, drop all output), then drops to an unprivileged
user and runs the receiver.

```bash
# keys are created on the host; only the public key goes to the high side
crossfeed keygen --out deploy/keys --name low
mkdir -p deploy/trust && cp deploy/keys/low.pub deploy/trust/

cd deploy

docker compose up -d --build
docker compose exec low crossfeed pack \
  --input /app/examples/indicators.sample.jsonl --key /app/keys/low.key
docker compose exec low sh -c \
  'crossfeed send --host 172.30.0.10 var/low/outbox/*.envelope.json var/low/outbox/*.payload'

docker compose logs high
docker compose exec high cat /app/var/high/hashes.txt
```

Checking the one-way property:

```bash
docker compose exec high python -c \
  "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b'x', ('172.30.0.2', 9))"
# fails with "Operation not permitted"
```

A real deployment replaces the internal network and the iptables rules with the diode
hardware; the two processes and their configuration stay the same.
