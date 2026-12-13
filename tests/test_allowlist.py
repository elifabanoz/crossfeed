import logging
import os
import signal
import socket

import pytest
from conftest import FIXED_TIME, sha256_objects
from test_intake import assembled

from crossfeed.cli import reload_on_hangup
from crossfeed.contract import Kind
from crossfeed.errors import IndicatorError
from crossfeed.high import allowlist
from crossfeed.high.allowlist import AllowList, parse, recognize
from crossfeed.high.intake import Intake
from crossfeed.high.sinks import ArchiveSink, HashListSink
from crossfeed.stix import Indicator, IndicatorType, to_stix
from crossfeed.transport import Reassembler
from crossfeed.transport.udp import receive_forever

A, B, C = "a" * 64, "b" * 64, "c" * 64


def stix(kind, value, **extra):
    return to_stix(Indicator.create(kind, value, source="feed", **extra), FIXED_TIME)


@pytest.mark.parametrize(
    ("raw", "kind", "value"),
    [
        ("A" * 64, IndicatorType.SHA256, A),
        ("0" * 40, IndicatorType.SHA1, "0" * 40),
        ("F" * 32, IndicatorType.MD5, "f" * 32),
        ("HTTPS://Example.ORG/Path?q=1", IndicatorType.URL, "https://example.org/Path?q=1"),
        ("192.0.2.7", IndicatorType.IPV4, "192.0.2.7"),
        ("Example.ORG.", IndicatorType.DOMAIN, "example.org"),
        ("xn--bcher-kva.example", IndicatorType.DOMAIN, "xn--bcher-kva.example"),
        ("bücher.example", IndicatorType.DOMAIN, "xn--bcher-kva.example"),
    ],
)
def test_type_is_recognized_and_value_normalized(raw, kind, value):
    assert recognize(raw) == (kind, value)


# 63 hex digits is no digest, and not a domain either.
@pytest.mark.parametrize("raw", ["a" * 63, "ftp://example.org/x", "999.1.1.1", "no_dots", "a b"])
def test_unrecognized_values_are_errors(raw):
    with pytest.raises(IndicatorError):
        recognize(raw)


def test_comments_blank_lines_and_bad_lines(caplog):
    text = "\n".join(
        [
            "# partner infrastructure",
            "",
            "   example.org   # trailing comment",
            "http://example.net/download#part2",
            "\t# indented comment",
            "not a value",
            "192.0.2.1",
        ]
    )
    with caplog.at_level(logging.WARNING):
        entries = parse(text, "site.txt")
    assert entries == {
        (IndicatorType.DOMAIN, "example.org"),
        # A '#' inside a value is part of it: here, the URL's fragment.
        (IndicatorType.URL, "http://example.net/download#part2"),
        (IndicatorType.IPV4, "192.0.2.1"),
    }
    assert "site.txt line 6 skipped" in caplog.text


def test_matching_ignores_how_the_feed_wrote_the_value(tmp_path):
    path = tmp_path / "allow.txt"
    path.write_text("example.org\nhttp://example.net/a'b\n" + A.upper() + "\n")
    allowed = AllowList(path)
    assert allowed.covers(stix("domain", "EXAMPLE.org"))
    assert allowed.covers(stix("url", "HTTP://EXAMPLE.net/a'b"))
    assert allowed.covers(stix("sha256", A))
    assert not allowed.covers(stix("sha256", B))
    assert not allowed.covers(stix("domain", "sub.example.org"))
    assert not allowed.covers({"type": "malware", "name": "example.org"})
    assert not allowed.covers({"type": "indicator", "pattern": 5})
    assert not allowed.covers(
        {"type": "indicator", "pattern": "[domain-name:value = 'example.org' OR x:y = 'z']"}
    )
    assert allowed.values(IndicatorType.SHA256) == {A}


def write(path, text, stamp):
    path.write_text(text)
    # Some file systems keep coarse modification times; a distinct one per write makes the
    # change visible however fast the test runs.
    os.utime(path, ns=(stamp, stamp))


def test_file_is_read_again_only_when_it_changes(tmp_path):
    path = tmp_path / "allow.txt"
    write(path, "example.org\n", 1_000_000_000)
    allowed = AllowList(path)
    assert allowed.refresh() is False
    write(path, "example.org\nexample.net\n", 2_000_000_000)
    assert allowed.refresh() is True
    assert len(allowed.entries) == 2
    # Rewritten with the same entries: read, but nothing changed.
    write(path, "example.net\nexample.org\n", 3_000_000_000)
    assert allowed.refresh() is False


def test_missing_file_clears_nothing(tmp_path):
    path = tmp_path / "allow.txt"
    allowed = AllowList(path)
    assert allowed.entries == frozenset()
    write(path, "example.org\n", 1_000_000_000)
    assert allowed.refresh() is True
    path.unlink()
    assert allowed.refresh() is True
    assert allowed.entries == frozenset()


def test_unreadable_or_oversized_file_keeps_the_previous_list(tmp_path, monkeypatch, caplog):
    path = tmp_path / "allow.txt"
    write(path, "example.org\n", 1_000_000_000)
    allowed = AllowList(path)
    path.write_bytes(b"\xff\xfe not text")
    os.utime(path, ns=(2_000_000_000, 2_000_000_000))
    with caplog.at_level(logging.ERROR):
        assert allowed.refresh() is False
    assert allowed.entries == {(IndicatorType.DOMAIN, "example.org")}

    monkeypatch.setattr(allowlist, "MAX_FILE_BYTES", 20)
    write(path, "example.net\n" * 3, 3_000_000_000)
    assert allowed.refresh() is False
    assert allowed.entries == {(IndicatorType.DOMAIN, "example.org")}
    assert "larger than 20 bytes" in caplog.text


@pytest.fixture
def cleared(tmp_path, trust):
    path = tmp_path / "allow.txt"
    write(path, f"{A}\n", 1_000_000_000)
    allowed = AllowList(path)
    hashes = HashListSink(tmp_path / "high" / "hashes.txt", allowed)
    intake = Intake(
        trust,
        tmp_path / "high" / "state.json",
        [ArchiveSink(tmp_path / "high" / "archive"), hashes],
        allow_list=allowed,
    )
    return path, intake, hashes


def test_listed_values_are_not_published_but_are_kept(make_packager, cleared):
    path, intake, hashes = cleared
    packager = make_packager()
    intake.handle(assembled(packager.build(sha256_objects(A, B), Kind.SNAPSHOT)))
    assert hashes.current() == {B}
    # The stream still holds what its source reported.
    assert hashes.current("ti") == {A, B}

    # Taken off the list: back with the next transfer, without a new snapshot.
    write(path, "# nothing cleared\n", 2_000_000_000)
    intake.handle(assembled(packager.build(sha256_objects(C), Kind.DELTA)))
    assert hashes.current() == {A, B, C}

    # Put on the list again, for a value that arrives in the same transfer.
    write(path, f"{C}\n{B}\n", 3_000_000_000)
    intake.handle(assembled(packager.build(sha256_objects(C), Kind.DELTA)))
    assert hashes.current() == {A}


def test_forced_reload_republishes_without_a_transfer(make_packager, cleared):
    path, intake, hashes = cleared
    intake.handle(assembled(make_packager().build(sha256_objects(A, B), Kind.SNAPSHOT)))
    write(path, f"{B}\n", 2_000_000_000)
    intake.refresh_allow_list(force=True)
    assert hashes.current() == {A}


@pytest.mark.skipif(not hasattr(signal, "SIGHUP"), reason="no SIGHUP on this platform")
def test_sighup_reloads_in_the_receive_loop(make_packager, cleared):
    path, intake, hashes = cleared
    intake.handle(assembled(make_packager().build(sha256_objects(A, B), Kind.SNAPSHOT)))
    previous = signal.getsignal(signal.SIGHUP)
    try:
        between = reload_on_hangup(intake)
        # Same modification time and size: only the signal makes the receiver look again.
        write(path, f"{B}\n", 1_000_000_000)
        between()
        assert hashes.current() == {B}
        os.kill(os.getpid(), signal.SIGHUP)
        between()
        assert hashes.current() == {A}
    finally:
        signal.signal(signal.SIGHUP, previous)


def test_receive_loop_runs_its_hook_between_datagrams():
    calls = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    reassembler = Reassembler()

    def between():
        # Each call sends one datagram, so the loop never waits for its timeout.
        calls.append(1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.sendto(b"not a frame", ("127.0.0.1", port))

    receive_forever(
        "127.0.0.1",
        port,
        reassembler,
        lambda assembled: None,
        should_stop=lambda: len(calls) >= 3,
        between=between,
    )
    assert len(calls) == 3
    # The hook ran before each datagram was read.
    assert reassembler.stats.malformed == 3


def test_without_sighup_the_hook_does_nothing(monkeypatch, make_packager, cleared):
    path, intake, hashes = cleared
    intake.handle(assembled(make_packager().build(sha256_objects(A, B), Kind.SNAPSHOT)))
    monkeypatch.delattr(signal, "SIGHUP", raising=False)
    write(path, f"{B}\n", 1_000_000_000)
    reload_on_hangup(intake)()
    assert hashes.current() == {B}
