"""Feed sources. Each one turns a remote or local feed into normalized indicators."""

from pathlib import Path

from crossfeed.low.config import LowConfig, SourceConfig
from crossfeed.low.sources.base import Mode, Source
from crossfeed.low.sources.jsonl import JsonlSource, to_jsonl_line
from crossfeed.low.sources.malwarebazaar import MalwareBazaarSource
from crossfeed.low.sources.threatfox import ThreatFoxSource
from crossfeed.low.sources.urlhaus import UrlhausSource

REMOTE_SOURCES = {
    source.name: source for source in (ThreatFoxSource, UrlhausSource, MalwareBazaarSource)
}


def build_source(settings: SourceConfig, config: LowConfig, **overrides) -> Source:
    """Create a source from its configuration; keyword overrides win over the file."""
    options = dict(settings.options) | {"default_confidence": settings.default_confidence}
    options |= {key: value for key, value in overrides.items() if value is not None}
    if settings.kind == "jsonl":
        path = Path(options.pop("path"))
        return JsonlSource(path, settings.name, options["default_confidence"])
    if settings.kind == "threatfox":
        options["compromised_cap"] = config.compromised_cap
    return REMOTE_SOURCES[settings.kind](**options)


__all__ = [
    "REMOTE_SOURCES",
    "JsonlSource",
    "MalwareBazaarSource",
    "Mode",
    "Source",
    "ThreatFoxSource",
    "UrlhausSource",
    "build_source",
    "to_jsonl_line",
]
