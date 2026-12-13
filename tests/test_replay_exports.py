"""Replaying saved exports through the low side, on the synthetic export fixtures."""

import io
import json
import os
import sys
import zipfile
from pathlib import Path

import pytest
from test_sources_full import FIXTURES, export_zip

sys.path.insert(0, str(Path(__file__).parent.parent / "benchmarks"))
import replay_exports  # noqa: E402

T1, T2 = 1_765_545_000, 1_765_545_000 + 9 * 3600


def download(folder, at, drop_threatfox=()):
    folder.mkdir()
    threatfox = json.loads((FIXTURES / "threatfox/full.json").read_bytes())
    for key in drop_threatfox:
        threatfox.pop(key)
    exports = {
        "threatfox.json.zip": export_zip_bytes(threatfox, "full.json"),
        "urlhaus.json.zip": export_zip("urlhaus/full.json", "urlhaus_full.json"),
    }
    for name, data in exports.items():
        (folder / name).write_bytes(data)
        os.utime(folder / name, (at, at))
    return folder


def export_zip_bytes(document, member):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(member, json.dumps(document))
    return buffer.getvalue()


def test_two_downloads_give_one_log_line_per_source_and_read(tmp_path, capsys):
    old = download(tmp_path / "old", T1)
    gone = sorted(json.loads((FIXTURES / "threatfox/full.json").read_bytes()))[:2]
    new = download(tmp_path / "new", T2, drop_threatfox=gone)
    assert replay_exports.main([str(old), str(new), "--work", str(tmp_path / "work")]) == 0
    lines = [
        json.loads(line)
        for line in (tmp_path / "work" / "delta-log.jsonl").read_text().splitlines()
    ]
    assert [line["source"] for line in lines] == ["threatfox", "urlhaus"] * 2
    first, second = lines[0], lines[2]
    assert first["interval_seconds"] is None and second["interval_seconds"] == 9 * 3600
    assert second["added"] == second["changed"] == 0
    assert second["missing"] >= 1  # the dropped rows, not expired after one miss
    assert lines[3]["delta"]["objects"] == 0
    assert "4 lines" in capsys.readouterr().out


def test_a_different_result_is_reported(tmp_path, capsys):
    old = download(tmp_path / "old", T1)
    new = download(tmp_path / "new", T2)
    expected = tmp_path / "expected.jsonl"
    expected.write_text("{}\n")
    args = [str(old), str(new), "--work", str(tmp_path / "work"), "--expect", str(expected)]
    assert replay_exports.main(args) == 1
    assert "differs" in capsys.readouterr().err


def test_a_used_work_directory_is_refused(tmp_path):
    (tmp_path / "work").mkdir()
    (tmp_path / "work" / "store.sqlite3").write_text("")
    with pytest.raises(SystemExit):
        replay_exports.main([str(tmp_path), str(tmp_path), "--work", str(tmp_path / "work")])
