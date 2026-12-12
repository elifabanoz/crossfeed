#!/bin/sh
# Make the receiver container one-way before the receiver starts: it may accept UDP on the
# diode port and nothing else, and it may not send a single packet out of its interfaces.
set -eu

PORT="${CROSSFEED_PORT:-9500}"

iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT DROP
iptables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A INPUT -p udp --dport "$PORT" -j ACCEPT

exec setpriv --reuid=crossfeed --regid=crossfeed --init-groups crossfeed "$@"
