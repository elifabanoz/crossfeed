"""The fsync calls that the rest of the suite turns off (see conftest.no_fsync)."""

import os
import stat

import pytest
from conftest import sha256_objects
from test_intake import assembled

from crossfeed.contract import Kind, TrustStore
from crossfeed.high.intake import Intake
from crossfeed.low.packager import ProducerState
from crossfeed.statefile import write_atomic

# Taken when the module is imported, before any fixture replaces it.
REAL_FSYNC = os.fsync
POSIX = hasattr(os, "O_DIRECTORY")


@pytest.fixture
def synced(monkeypatch):
    """Runs the real fsync and records what each call flushed: "dir" or the file's
    bytes as seen through the flushed descriptor."""
    calls = []

    def fsync(descriptor):
        info = os.fstat(descriptor)
        if stat.S_ISDIR(info.st_mode):
            calls.append("dir")
        else:
            calls.append(os.pread(descriptor, info.st_size, 0) if POSIX else info.st_size)
        REAL_FSYNC(descriptor)

    monkeypatch.setattr("crossfeed.statefile.os.fsync", fsync)
    return calls


def test_data_is_flushed_before_the_rename_and_the_directory_after(tmp_path, synced, monkeypatch):
    target = tmp_path / "state.json"
    target.write_bytes(b"old")
    replaced = []
    real_replace = os.replace

    def replace(source, destination):
        replaced.append(len(synced))
        real_replace(source, destination)

    monkeypatch.setattr("crossfeed.statefile.os.replace", replace)
    write_atomic(target, b"new state")
    assert target.read_bytes() == b"new state"
    # One flush of the data before the rename, then one of the directory where possible.
    assert replaced == [1]
    if POSIX:
        assert synced == [b"new state", "dir"]
    else:
        assert synced == [len(b"new state")]


def test_status_files_skip_the_flushes(tmp_path, synced):
    write_atomic(tmp_path / "metrics.json", b"{}", durable=False)
    assert synced == []


def test_producer_flushes_its_sequence_before_returning_a_transfer(make_packager, synced):
    packager = make_packager()
    transfer = packager.build(sha256_objects("a" * 64), Kind.SNAPSHOT)
    state = ProducerState.load(packager.state_path)
    assert (state.epoch, state.sequence) == (transfer.manifest.epoch, transfer.manifest.sequence)
    assert synced
    if POSIX:
        assert synced[-2:] == [packager.state_path.read_bytes(), "dir"]


def test_receiver_flushes_its_position_after_applying(make_packager, signing_key, tmp_path, synced):
    trust = TrustStore()
    trust.add(signing_key.public_key())
    state = tmp_path / "high" / "state.json"
    intake = Intake(trust, state, [])
    intake.handle(assembled(make_packager().build(sha256_objects("a" * 64), Kind.SNAPSHOT)))
    assert synced
    if POSIX:
        assert synced[-2:] == [state.read_bytes(), "dir"]
