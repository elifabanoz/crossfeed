"""Local JSON Lines source, one indicator per line.

    {"type": "sha256", "value": "...", "first_seen": "2026-12-01T10:00:00Z"}

Useful for demos, tests, and for analysts who want to push a curated list.
"""

import json
import logging
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

from crossfeed.errors import IndicatorError
from crossfeed.stix.indicator import Indicator

log = logging.getLogger(__name__)


class JsonlSource:
    def __init__(self, path: Path, name: str = "local") -> None:
        self.path = path
        self.name = name
        self.skipped = 0

    def fetch(self) -> bytes:
        return self.path.read_bytes()

    def parse(self, raw: bytes) -> Iterator[Indicator]:
        for number, line in enumerate(raw.decode("utf-8").splitlines(), start=1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            try:
                row = json.loads(line)
                first_seen = row.get("first_seen")
                yield Indicator.create(
                    row["type"],
                    row["value"],
                    source=row.get("source", self.name),
                    first_seen=datetime.fromisoformat(first_seen) if first_seen else None,
                    malware_family=row.get("malware_family"),
                    confidence=row.get("confidence"),
                    labels=row.get("labels", ()),
                    revoked=row.get("revoked", False),
                )
            except (IndicatorError, KeyError, ValueError, TypeError) as error:
                self.skipped += 1
                log.warning("%s:%d skipped: %s", self.path, number, error)
