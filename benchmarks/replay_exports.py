"""Replay two saved full exports through the low side, as two full reads, and keep the
delta-log lines they produce.

The exports are the ``full.json.zip`` files of the ThreatFox and URLhaus export endpoints,
saved as ``threatfox.json.zip`` and ``urlhaus.json.zip`` in one directory per download. The
time of each read is the file's modification time, so copy the files with their times kept
(``cp -p`` or ``rsync -t``). Nothing is fetched and nothing is sent.

``--expect`` compares the lines with a log written before, such as ``data/delta-log.jsonl``,
which came from the December 2026 pair. On Linux the script also reports its peak memory,
the figure the low side has to stay under while it reads a full export.

Usage::

    python benchmarks/replay_exports.py OLD_DIR NEW_DIR --work /tmp/replay \\
        --expect benchmarks/data/delta-log.jsonl
"""

import argparse
import dataclasses
import logging
import sys
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from crossfeed.low.config import load_config
from crossfeed.low.scheduler import DELTA_LOG, LowRunner, peak_rss_bytes
from crossfeed.low.sources import build_source
from crossfeed.low.store import Store

SOURCES = ("threatfox", "urlhaus")


def modified(path: Path) -> datetime:
    return datetime.fromtimestamp(path.stat().st_mtime, UTC).replace(microsecond=0)


def replay(work: Path, folders: list[Path]) -> Path:
    config = dataclasses.replace(load_config(None), state_dir=work)
    pairs = []
    for name in SOURCES:
        # Read only in full; the interval floor of the export endpoints still applies.
        settings = dataclasses.replace(
            config.sources[name], enabled=True, recent_every_seconds=0, full_every_seconds=21600
        )
        pairs.append((settings, build_source(settings, config)))
    key = Ed25519PrivateKey.generate()
    with Store(work / "store.sqlite3", config.max_objects, durable=False) as store:
        for folder in folders:
            for settings, source in pairs:
                path = folder / f"{settings.name}.json.zip"
                source.fetch = lambda mode, path=path: path.read_bytes()

                def never_send(transfer) -> None:
                    raise AssertionError("a replay sends nothing")

                runner = LowRunner(config, [(settings, source)], store, key, never_send)
                runner.collect(modified(path))
    return work / DELTA_LOG


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("folders", type=Path, nargs=2, help="older and newer download")
    parser.add_argument("--work", type=Path, required=True, help="empty directory for the store")
    parser.add_argument("--expect", type=Path, help="delta log to compare with")
    args = parser.parse_args(argv)
    if args.work.exists() and any(args.work.iterdir()):
        parser.error(f"{args.work} is not empty")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    log = replay(args.work, args.folders)
    print(f"{log}: {len(log.read_text(encoding='utf-8').splitlines())} lines")
    peak = peak_rss_bytes()
    if peak is not None:
        print(f"peak memory {peak / 2**20:.0f} MiB")
    if args.expect:
        if log.read_bytes() != args.expect.read_bytes():
            print(f"differs from {args.expect}", file=sys.stderr)
            return 1
        print(f"same as {args.expect}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
