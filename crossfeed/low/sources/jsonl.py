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
from crossfeed.low.sources.base import Mode
from crossfeed.stix.indicator import Indicator

log = logging.getLogger(__name__)


class JsonlSource:
    """A local file is a complete list: whatever is not in it any more was taken out."""

    modes = frozenset({Mode.FULL})

    def __init__(
        self, path: Path, name: str = "local", default_confidence: int | None = None
    ) -> None:
        self.path = path
        self.name = name
        self.default_confidence = default_confidence
        self.skipped = 0

    def fetch(self, mode: Mode = Mode.FULL) -> bytes:
        return self.path.read_bytes()

    def parse(self, raw: bytes, mode: Mode = Mode.FULL) -> Iterator[Indicator]:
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
                    confidence=row.get("confidence", self.default_confidence),
                    labels=row.get("labels", ()),
                    revoked=row.get("revoked", False),
                )
            except (IndicatorError, KeyError, ValueError, TypeError) as error:
                self.skipped += 1
                log.warning("%s:%d skipped: %s", self.path, number, error)


def to_jsonl_line(indicator: Indicator) -> bytes:
    """Serialize an indicator in the format JsonlSource reads back."""
    row = {"type": str(indicator.type), "value": indicator.value, "source": indicator.source}
    if indicator.first_seen is not None:
        row["first_seen"] = indicator.first_seen.isoformat()
    if indicator.malware_family is not None:
        row["malware_family"] = indicator.malware_family
    if indicator.confidence is not None:
        row["confidence"] = indicator.confidence
    if indicator.labels:
        row["labels"] = list(indicator.labels)
    if indicator.revoked:
        row["revoked"] = True
    return json.dumps(row, ensure_ascii=False, sort_keys=True).encode("utf-8") + b"\n"
