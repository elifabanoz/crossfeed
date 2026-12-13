"""Compare what the low side sent with what the high side applied.

Usage: python3 check-streams.py LOW_METRICS_JSON HIGH_STATE_JSON

Reads the low side's metrics.json and the high side's state.json and prints one line per
stream. Exits with 1 if any open stream was not applied up to its last sequence.
"""

import json
import sys


def main(low_path: str, high_path: str) -> int:
    with open(low_path, encoding="utf-8") as handle:
        low = json.load(handle)
    with open(high_path, encoding="utf-8") as handle:
        high = json.load(handle)["streams"]
    behind = 0
    for name, stream in sorted(low["streams"].items()):
        sent = (stream["epoch"], stream["sequence"])
        applied = high.get(name)
        applied = (applied["epoch"], applied["sequence"]) if applied else None
        ok = applied == sent
        behind += not ok
        size = stream["snapshot_bytes"]
        print(
            f"{name:24} sent {sent[0]}/{sent[1]:<4} "
            f"applied {'-' if applied is None else f'{applied[0]}/{applied[1]}':8} "
            f"snapshot {'-' if size is None else f'{size / 2**20:.1f} MiB':10} "
            f"{'ok' if ok else 'BEHIND'}{'  near limit' if stream['near_limit'] else ''}"
        )
    peak = low.get("peak_rss_bytes")
    print(f"{len(low['streams'])} streams, {behind} behind")
    print(f"low side peak memory: {'unknown' if peak is None else f'{peak / 2**20:.0f} MiB'}")
    return 1 if behind else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2]))
