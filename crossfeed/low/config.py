"""Low side configuration.

The packaged ``defaults.toml`` holds every default, including the per-source confidence
values, so that they are visible and tunable in one place instead of buried in code. A site
file overrides individual keys. Both are validated strictly: unknown keys, wrong types and
out-of-range values are errors.
"""

import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

from crossfeed.errors import CrossfeedError
from crossfeed.low.streams import MAX_SHARDS, SOURCE_NAME
from crossfeed.stix.indicator import IndicatorType

INDICATOR_TYPES = [str(kind) for kind in IndicatorType]


class ConfigError(CrossfeedError):
    """The configuration file is missing, malformed or contains an invalid value."""


@dataclass(frozen=True)
class SendConfig:
    host: str
    port: int
    rounds: int
    bytes_per_second: int
    spread_below_bytes: int = 0
    spread_offsets_seconds: tuple[int, ...] = (0,)
    carousel: int = 0


@dataclass(frozen=True)
class SourceConfig:
    name: str
    kind: str
    enabled: bool
    default_confidence: int | None
    recent_every_seconds: int
    full_every_seconds: int
    shards: int = 1
    options: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class LowConfig:
    producer: str
    key: Path
    state_dir: Path
    cycle_seconds: int
    snapshot_every_seconds: int
    expire_after_missing: int
    prune_inactive_after_days: int
    expire_after_days: dict[str, int]
    max_objects: int
    max_payload_bytes: int
    max_decoded_bytes: int
    outbox_keep: int
    compromised_cap: int
    send: SendConfig
    sources: dict[str, SourceConfig]


# Deltas of a stream repeated in every cycle, at most.
MAX_CAROUSEL = 64
# How long the receiver's reassembler keeps a partial transfer after its last frame.
RECEIVER_PARTIAL_SECONDS = 900

# Remote source name -> its source-specific option keys and their types.
REMOTE_OPTIONS = {
    "threatfox": {"days": int},
    "urlhaus": {"limit": int},
    "malwarebazaar": {"selector": str},
}
TYPE_NAMES = {
    dict: "a table",
    str: "a string",
    int: "an integer",
    bool: "true or false",
    list: "a list",
}
SOURCE_KEYS = {
    "enabled": bool,
    "default_confidence": int,
    "recent_every_seconds": int,
    "full_every_seconds": int,
    "shards": int,
}


def read_toml(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except OSError as error:
        raise ConfigError(f"cannot read {path}: {error.strerror or error}") from None
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"{path}: {error}") from None


def defaults() -> dict[str, Any]:
    text = resources.files("crossfeed.low").joinpath("defaults.toml").read_text("utf-8")
    return tomllib.loads(text)


def merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = dict(base)
    for key, value in override.items():
        if isinstance(result.get(key), dict) and isinstance(value, dict):
            result[key] = merge(result[key], value)
        else:
            result[key] = value
    return result


def take(
    table: Any, where: str, types: dict[str, type], optional: frozenset[str] = frozenset()
) -> dict[str, Any]:
    if not isinstance(table, dict):
        raise ConfigError(f"{where} must be a table")
    unknown = sorted(set(table) - set(types))
    if unknown:
        raise ConfigError(f"unknown key {where}.{unknown[0]}")
    values = {}
    for key, expected in types.items():
        if key not in table:
            if key in optional:
                continue
            raise ConfigError(f"missing key {where}.{key}")
        value = table[key]
        # bool is a subclass of int; a "true" where a number belongs is a mistake.
        if not isinstance(value, expected) or (expected is int and isinstance(value, bool)):
            raise ConfigError(f"{where}.{key} must be {TYPE_NAMES[expected]}")
        values[key] = value
    return values


def check_range(where: str, value: int, low: int, high: int | None = None) -> int:
    if value < low or (high is not None and value > high):
        bound = f"{low} to {high}" if high is not None else f"at least {low}"
        raise ConfigError(f"{where} must be {bound}")
    return value


def spread_offsets(value: list[Any]) -> tuple[int, ...]:
    """Check the send times of a small transfer's rounds, in seconds after the first."""
    where = "send.spread_offsets_seconds"
    if not 1 <= len(value) <= 100:
        raise ConfigError(f"{where} must list 1 to 100 rounds")
    if any(not isinstance(v, int) or isinstance(v, bool) for v in value):
        raise ConfigError(f"{where} must hold integers")
    if value[0] != 0 or any(b < a for a, b in zip(value, value[1:], strict=False)):
        raise ConfigError(f"{where} must start at 0 and never go down")
    # The receiver keeps a partial transfer for 15 minutes after its last frame; rounds
    # further apart could not complete each other's groups.
    if any(b - a >= RECEIVER_PARTIAL_SECONDS for a, b in zip(value, value[1:], strict=False)):
        raise ConfigError(f"{where}: rounds must be less than {RECEIVER_PARTIAL_SECONDS} s apart")
    return tuple(value)


def source_config(
    where: str, name: str, kind: str, table: Any, options: dict[str, type]
) -> SourceConfig:
    values = take(table, where, SOURCE_KEYS | options, frozenset({"default_confidence"}))
    confidence = values.pop("default_confidence", None)
    if confidence is not None:
        check_range(f"{where}.default_confidence", confidence, 0, 100)
    for key in ("recent_every_seconds", "full_every_seconds"):
        check_range(f"{where}.{key}", values[key], 0)
    check_range(f"{where}.shards", values["shards"], 1, MAX_SHARDS)
    if values["enabled"] and not (values["recent_every_seconds"] or values["full_every_seconds"]):
        raise ConfigError(f"{where} is enabled but neither recent nor full runs are scheduled")
    return SourceConfig(
        name=name,
        kind=kind,
        enabled=values.pop("enabled"),
        default_confidence=confidence,
        recent_every_seconds=values.pop("recent_every_seconds"),
        full_every_seconds=values.pop("full_every_seconds"),
        shards=values.pop("shards"),
        options=values,
    )


def load_config(path: Path | None = None) -> LowConfig:
    raw = defaults() if path is None else merge(defaults(), read_toml(path))
    top = take(
        {"files": {}, **raw},
        "config",
        {
            "low": dict,
            "send": dict,
            "confidence": dict,
            "expire_after_days": dict,
            "sources": dict,
            "files": dict,
        },
    )
    low = take(
        top["low"],
        "low",
        {
            "producer": str,
            "key": str,
            "state_dir": str,
            "cycle_seconds": int,
            "snapshot_every_seconds": int,
            "expire_after_missing": int,
            "prune_inactive_after_days": int,
            "max_objects": int,
            "max_payload_bytes": int,
            "max_decoded_bytes": int,
            "outbox_keep": int,
        },
    )
    for key in (
        "cycle_seconds",
        "snapshot_every_seconds",
        "expire_after_missing",
        "prune_inactive_after_days",
        "max_objects",
        "max_payload_bytes",
        "max_decoded_bytes",
        "outbox_keep",
    ):
        check_range(f"low.{key}", low[key], 1)
    send = take(
        top["send"],
        "send",
        {
            "host": str,
            "port": int,
            "rounds": int,
            "bytes_per_second": int,
            "spread_below_bytes": int,
            "spread_offsets_seconds": list,
            "carousel": int,
        },
    )
    check_range("send.port", send["port"], 1, 65535)
    check_range("send.rounds", send["rounds"], 1, 100)
    check_range("send.bytes_per_second", send["bytes_per_second"], 0)
    check_range("send.spread_below_bytes", send["spread_below_bytes"], 0)
    send["spread_offsets_seconds"] = spread_offsets(send["spread_offsets_seconds"])
    check_range("send.carousel", send["carousel"], 0, MAX_CAROUSEL)
    ages = take(top["expire_after_days"], "expire_after_days", dict.fromkeys(INDICATOR_TYPES, int))
    for kind, days in ages.items():
        check_range(f"expire_after_days.{kind}", days, 0)
    confidence = take(top["confidence"], "confidence", {"compromised_cap": int})
    check_range("confidence.compromised_cap", confidence["compromised_cap"], 0, 100)

    if send["carousel"] > low["outbox_keep"]:
        # The carousel reads the transfers it repeats back from the outbox.
        raise ConfigError("send.carousel must not exceed low.outbox_keep")

    sources: dict[str, SourceConfig] = {}
    unknown = sorted(set(top["sources"]) - set(REMOTE_OPTIONS))
    if unknown:
        raise ConfigError(f"unknown source sources.{unknown[0]}")
    for name, options in REMOTE_OPTIONS.items():
        table = top["sources"].get(name, {})
        sources[name] = source_config(f"sources.{name}", name, name, table, options)
    for name, table in top["files"].items():
        if name in sources:
            raise ConfigError(f"files.{name} has the same name as a remote source")
        if not SOURCE_NAME.match(name):
            # The name becomes part of stream names and STIX ids.
            raise ConfigError(
                f"files.{name}: names are lowercase letters, digits, '-' and '_', "
                "at most 60 characters"
            )
        # A local file is a complete list maintained by hand, so it is read in full mode.
        table = (
            {"enabled": True, "recent_every_seconds": 0, "shards": 1, **table}
            if isinstance(table, dict)
            else table
        )
        sources[name] = source_config(f"files.{name}", name, "jsonl", table, {"path": str})

    return LowConfig(
        producer=low["producer"],
        key=Path(low["key"]),
        state_dir=Path(low["state_dir"]),
        cycle_seconds=low["cycle_seconds"],
        snapshot_every_seconds=low["snapshot_every_seconds"],
        expire_after_missing=low["expire_after_missing"],
        prune_inactive_after_days=low["prune_inactive_after_days"],
        expire_after_days=ages,
        max_objects=low["max_objects"],
        max_payload_bytes=low["max_payload_bytes"],
        max_decoded_bytes=low["max_decoded_bytes"],
        outbox_keep=low["outbox_keep"],
        compromised_cap=confidence["compromised_cap"],
        send=SendConfig(**send),
        sources=sources,
    )
