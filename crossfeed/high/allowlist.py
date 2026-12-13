"""Values a site has cleared, kept out of every view the high side publishes.

A feed can be wrong about a value that matters locally: a partner's address, an in-house
tool's hash. The allow list is a file the high side's operators maintain, one value per line;
``#`` at the start of a line or after a space starts a comment. The type of each value is
recognized from its form (a hex digest by its length, a URL by its scheme, an IPv4 address,
otherwise a domain) and the value is normalized the same way the low side normalizes feed
values, so ``EXAMPLE.org.`` clears ``example.org``.

An indicator whose pattern matches a listed value is never counted as active, whatever its
source says. Nothing that arrived is changed: the archive keeps every bundle as signed, and
each view applies the list when it publishes. A value taken off the list is therefore active
again as soon as the list is read again, without waiting for a snapshot.
"""

import logging
import re
from pathlib import Path
from typing import Any

from crossfeed.errors import IndicatorError
from crossfeed.stix import IndicatorType, observable_from_pattern
from crossfeed.stix.indicator import HEX_LENGTH, normalize_value

log = logging.getLogger(__name__)

# The file is written by hand; anything far larger is a mistake, not a list.
MAX_FILE_BYTES = 16 * 1024 * 1024

DIGEST_TYPE = {length: kind for kind, length in HEX_LENGTH.items()}
# A comment starts a line or follows whitespace; a '#' inside a URL is its fragment.
COMMENT = re.compile(r"(?:^|\s)#")


def recognize(raw: str) -> tuple[IndicatorType, str]:
    """The type and normalized value of one allow-list entry; IndicatorError if it is none."""
    if len(raw) in DIGEST_TYPE and all(c in "0123456789abcdefABCDEF" for c in raw):
        kind = DIGEST_TYPE[len(raw)]
    elif "://" in raw:
        kind = IndicatorType.URL
    elif all(c in "0123456789." for c in raw):
        # Digits and dots are meant as an address; a bad one is a typo, not a domain.
        kind = IndicatorType.IPV4
    else:
        kind = IndicatorType.DOMAIN
    return kind, normalize_value(kind, raw)


def parse(text: str, origin: str = "allow list") -> set[tuple[IndicatorType, str]]:
    entries = set()
    for number, line in enumerate(text.splitlines(), 1):
        value = COMMENT.split(line, maxsplit=1)[0].strip()
        if not value:
            continue
        try:
            entries.add(recognize(value))
        except IndicatorError as error:
            log.warning("%s line %d skipped: %s", origin, number, error)
    return entries


class AllowList:
    """The parsed list, read again when the file changes."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.entries: frozenset[tuple[IndicatorType, str]] = frozenset()
        self._stamp: tuple[int, int, int] | None = None
        self.refresh(force=True)

    def _current_stamp(self) -> tuple[int, int, int] | None:
        try:
            status = self.path.stat()
        except FileNotFoundError:
            return None
        return status.st_mtime_ns, status.st_size, status.st_ino

    def refresh(self, force: bool = False) -> bool:
        """Read the file again if it changed, or if forced; True if the entries changed.

        A missing file is an empty list, so deleting it clears everything it cleared. A file
        that cannot be read, or is too large, leaves the previous entries in place.
        """
        stamp = self._current_stamp()
        if stamp == self._stamp and not force:
            return False
        if stamp is None:
            entries = frozenset()
            if self.entries or force:
                log.warning("allow list %s not found; no values are cleared", self.path)
        else:
            try:
                if stamp[1] > MAX_FILE_BYTES:
                    raise OSError(f"larger than {MAX_FILE_BYTES} bytes")
                text = self.path.read_text("utf-8")
            except (OSError, UnicodeDecodeError) as error:
                log.error("allow list %s not read, keeping the previous one: %s", self.path, error)
                return False
            entries = frozenset(parse(text, str(self.path)))
        self._stamp = stamp
        changed = entries != self.entries
        self.entries = entries
        if changed or force:
            log.info("allow list %s: %d values", self.path, len(entries))
        return changed

    def values(self, kind: IndicatorType) -> set[str]:
        return {value for entry_kind, value in self.entries if entry_kind is kind}

    def covers(self, obj: dict[str, Any]) -> bool:
        """True if the object is an indicator for a listed value."""
        if obj.get("type") != "indicator" or not self.entries:
            return False
        pattern = obj.get("pattern")
        observable = observable_from_pattern(pattern) if isinstance(pattern, str) else None
        return observable in self.entries
