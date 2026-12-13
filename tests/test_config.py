from pathlib import Path

import pytest

from crossfeed.low.config import ConfigError, load_config
from crossfeed.low.sources import JsonlSource, ThreatFoxSource, build_source


def write(tmp_path, text):
    path = tmp_path / "site.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_packaged_defaults_load():
    config = load_config()
    assert config.compromised_cap == 30
    assert {name: s.default_confidence for name, s in config.sources.items()} == {
        "threatfox": 50,
        "urlhaus": 70,
        "malwarebazaar": 80,
    }
    assert not any(s.enabled for s in config.sources.values())
    assert config.expire_after_days == {
        "sha256": 0,
        "sha1": 0,
        "md5": 0,
        "url": 90,
        "domain": 180,
        "ipv4": 30,
    }
    assert (config.expire_after_missing, config.prune_inactive_after_days) == (3, 7)
    assert config.sources["threatfox"].full_every_seconds == 43200
    assert {name: s.shards for name, s in config.sources.items()} == {
        "threatfox": 4,
        "urlhaus": 8,
        "malwarebazaar": 1,
    }


def test_site_file_overrides_single_keys(tmp_path):
    config = load_config(
        write(
            tmp_path,
            """
            [low]
            producer = "lab"
            [sources.urlhaus]
            shards = 2
            enabled = true
            default_confidence = 40
            """,
        )
    )
    assert config.producer == "lab"
    assert config.cycle_seconds == 900
    urlhaus = config.sources["urlhaus"]
    assert (urlhaus.enabled, urlhaus.default_confidence, urlhaus.shards, urlhaus.options) == (
        True,
        40,
        2,
        {"limit": 1000},
    )


def test_local_files_default_to_enabled_full_reads(tmp_path):
    config = load_config(
        write(tmp_path, '[files.curated]\npath = "lists/curated.jsonl"\nfull_every_seconds = 600\n')
    )
    curated = config.sources["curated"]
    assert (curated.kind, curated.enabled, curated.full_every_seconds) == ("jsonl", True, 600)
    assert curated.default_confidence is None
    source = build_source(curated, config)
    assert isinstance(source, JsonlSource)
    assert source.path == Path("lists/curated.jsonl")


def test_threatfox_gets_the_compromised_cap(tmp_path):
    config = load_config(write(tmp_path, "[confidence]\ncompromised_cap = 10\n"))
    source = build_source(config.sources["threatfox"], config)
    assert isinstance(source, ThreatFoxSource)
    assert (source.compromised_cap, source.default_confidence) == (10, 50)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[low]\nstreem = 'x'\n", "unknown key low.streem"),
        ("[sources.otx]\nenabled = true\n", "unknown source sources.otx"),
        ("[surprise]\n", "unknown key config.surprise"),
        ("[low]\ncycle_seconds = '900'\n", "low.cycle_seconds must be an integer"),
        ("[low]\ncycle_seconds = true\n", "low.cycle_seconds must be an integer"),
        ("[low]\ncycle_seconds = 0\n", "low.cycle_seconds must be at least 1"),
        ("[send]\nport = 70000\n", "send.port must be 1 to 65535"),
        ("[send]\ncarousel = -1\n", "send.carousel must be 0 to 64"),
        ("[send]\ncarousel = 65\n", "send.carousel must be 0 to 64"),
        ("[low]\noutbox_keep = 4\n[send]\ncarousel = 8\n", "must not exceed low.outbox_keep"),
        ("[send]\nspread_offsets_seconds = 30\n", "spread_offsets_seconds must be a list"),
        ("[send]\nspread_offsets_seconds = []\n", "must list 1 to 100 rounds"),
        ("[send]\nspread_offsets_seconds = [30, 60]\n", "must start at 0"),
        ("[send]\nspread_offsets_seconds = [0, 60, 30]\n", "never go down"),
        ("[send]\nspread_offsets_seconds = [0, 1.5]\n", "must hold integers"),
        ("[send]\nspread_offsets_seconds = [0, 900]\n", "less than 900 s apart"),
        ("[send]\nspread_below_bytes = -1\n", "spread_below_bytes must be at least 0"),
        ("[confidence]\ncompromised_cap = 101\n", "compromised_cap must be 0 to 100"),
        ("[sources.urlhaus]\ndefault_confidence = -5\n", "must be 0 to 100"),
        (
            "[sources.urlhaus]\nenabled = true\nrecent_every_seconds = 0\nfull_every_seconds = 0\n",
            "neither recent",
        ),
        ("[expire_after_days]\nipv6 = 30\n", "unknown key expire_after_days.ipv6"),
        ("[expire_after_days]\nurl = -1\n", "expire_after_days.url must be at least 0"),
        ("[low]\nprune_inactive_after_days = 0\n", "prune_inactive_after_days must be at least 1"),
        ("[sources.urlhaus]\nlimit = 'all'\n", "sources.urlhaus.limit must be an integer"),
        ("low = 3\n", "low must be a table"),
        ("[files.curated]\nfull_every_seconds = 60\n", "missing key files.curated.path"),
        ("[files.urlhaus]\npath = 'x'\nfull_every_seconds = 60\n", "same name"),
        ("[low\n", "site.toml"),
        ("[low]\nstream = 'ti'\n", "unknown key low.stream"),
        ("[sources.urlhaus]\nshards = 0\n", "sources.urlhaus.shards must be 1 to 256"),
        ("[sources.urlhaus]\nshards = 257\n", "sources.urlhaus.shards must be 1 to 256"),
        ("[files.Big]\npath = 'x'\nfull_every_seconds = 60\n", "files.Big: names are"),
        ("[files.'a.b']\npath = 'x'\nfull_every_seconds = 60\n", "names are lowercase"),
    ],
)
def test_invalid_settings_are_rejected(tmp_path, text, message):
    with pytest.raises(ConfigError, match=message):
        load_config(write(tmp_path, text))


def test_missing_file_is_reported(tmp_path):
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "absent.toml")


def test_send_defaults_spread_small_transfers_and_turn_the_carousel(tmp_path):
    send = load_config().send
    assert (send.spread_below_bytes, send.spread_offsets_seconds) == (65536, (0, 30, 300))
    assert send.carousel == 4
    assert load_config().snapshot_every_seconds == 12 * 3600
    text = "[send]\ncarousel = 0\nspread_offsets_seconds = [0, 60, 600, 1200]\n"
    send = load_config(write(tmp_path, text)).send
    assert send.carousel == 0 and send.spread_offsets_seconds == (0, 60, 600, 1200)
