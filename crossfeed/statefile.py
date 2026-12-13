"""Small files written atomically.

Both sides keep their stream position on disk, and sinks rewrite derived files such as hash
lists. A crash between writing and renaming leaves the previous file intact, never a
truncated one.
"""

import json
import os
import tempfile
from pathlib import Path
from typing import Any


def write_atomic(path: Path, data: bytes, durable: bool = True) -> None:
    """Replace ``path`` with ``data``; ``durable=False`` skips the fsyncs for files that only
    report status and may as well be lost in a crash.

    The data is flushed before the rename, so the new name never points at missing data, and
    the directory after it, so the rename itself survives a power loss. Without the second
    flush, a stream position written just before a crash could come back as the old one, and
    the low side would hand out a sequence number twice.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            if durable:
                os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    if durable:
        sync_directory(path.parent)


def sync_directory(directory: Path) -> None:
    # Windows cannot open a directory as a file; NTFS journals the rename itself.
    if not hasattr(os, "O_DIRECTORY"):
        return
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def read_state(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text("utf-8"))
    except FileNotFoundError:
        return default


def write_state(path: Path, value: Any) -> None:
    write_atomic(path, json.dumps(value, indent=2, sort_keys=True).encode("utf-8") + b"\n")
