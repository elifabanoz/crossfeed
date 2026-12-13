"""The high side's status file and its starvation alarm.

Without a return channel, the high side is the only place where a broken link shows: the
low side keeps sending whether anything arrives or not. A stream that has applied nothing
for twice its snapshot interval is starving, because the producer sends every stream a
snapshot once per interval even when nothing changed. That covers a cut cable, a sender that
stopped, and an attacker on the low network who keeps transfers from completing with forged
frames (docs/threat-model.md). A closed stream, whose last snapshot was empty, is not
expected to send and is left out.

The alarm is a WARNING when a stream starts starving and an INFO when it recovers, plus a
flag in the status file for whatever watches it. It uses the receiver's own clock, which
decides nothing about the data.
"""

import dataclasses
import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from crossfeed.high.intake import Intake
from crossfeed.statefile import write_atomic
from crossfeed.stix.normalize import parse_stix_time, stix_time
from crossfeed.transport import Reassembler
from crossfeed.transport.udp import SocketStats

log = logging.getLogger(__name__)


class Monitor:
    def __init__(
        self,
        path: Path,
        intake: Intake,
        reassembler: Reassembler,
        snapshot_every: timedelta = timedelta(hours=6),
        write_every: timedelta = timedelta(seconds=10),
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        socket_stats: SocketStats | None = None,
    ) -> None:
        self.socket_stats = socket_stats
        self.path = path
        self.intake = intake
        self.reassembler = reassembler
        self.starve_after = 2 * snapshot_every
        self.write_every = write_every
        self.clock = clock
        self.started = clock()
        self.written: datetime | None = None
        self.starving: set[str] = set()

    def tick(self, force: bool = False) -> None:
        """Check and write the status file if it is due, or now if forced."""
        now = self.clock()
        if force or self.written is None or now - self.written >= self.write_every:
            self.write(now)

    def check(self, now: datetime) -> set[str]:
        """The starving streams; "*" stands for a receiver that has applied nothing yet."""
        cutoff = now - self.starve_after
        starving = set()
        for name, status in self.intake.status.items():
            if not status.open:
                continue
            # A stream from a state file written before applied_at was kept counts from
            # this start.
            since = parse_stix_time(status.applied_at) if status.applied_at else self.started
            if since < cutoff:
                starving.add(name)
        if not self.intake.status and self.started < cutoff:
            starving.add("*")
        for name in sorted(starving - self.starving):
            if name == "*":
                log.warning("nothing applied since the start %s ago", now - self.started)
            else:
                log.warning(
                    "stream %s has applied nothing since %s; the link or the sender may be down",
                    name,
                    self.intake.status[name].applied_at,
                )
        for name in sorted(self.starving - starving):
            log.info("stream %s is receiving again", name)
        self.starving = starving
        return starving

    def write(self, now: datetime) -> None:
        starving = self.check(now)
        intake = self.intake
        streams = {}
        for name, position in sorted(intake.positions.items()):
            status = intake.status.get(name)
            streams[name] = {
                "epoch": position.epoch,
                "sequence": position.sequence,
                "applied_at": status.applied_at if status else None,
                "open": status.open if status else True,
                "pending": len(intake.pending.positions(name)),
                "starving": name in starving,
            }
        applied = [s["applied_at"] for s in streams.values() if s["applied_at"]]
        report = {
            "updated": stix_time(now),
            "started": stix_time(self.started),
            "socket": None if self.socket_stats is None else dataclasses.asdict(self.socket_stats),
            "frames": dataclasses.asdict(self.reassembler.stats),
            "transfers": dict(sorted(intake.counts.items())),
            "pending": {"transfers": intake.pending.count, "bytes": intake.pending.total},
            "last_applied_at": max(applied, key=parse_stix_time) if applied else None,
            "starving": sorted(starving),
            "streams": streams,
        }
        text = json.dumps(report, indent=2, sort_keys=True) + "\n"
        write_atomic(self.path, text.encode(), durable=False)
        self.written = now
