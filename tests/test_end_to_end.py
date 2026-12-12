"""Low side to high side through the real CLI and a loopback UDP socket."""

import socket
import threading
from pathlib import Path

from crossfeed.cli import main
from crossfeed.contract import TrustStore
from crossfeed.high.intake import Intake
from crossfeed.high.sinks import ArchiveSink, HashListSink
from crossfeed.stix import Indicator
from crossfeed.transport import ChunkingOptions, Reassembler, chunk_transfer
from crossfeed.transport.udp import SendOptions, receive_forever, send_frames

SAMPLE = Path(__file__).parent.parent / "examples" / "indicators.sample.jsonl"


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_pack_send_receive(tmp_path, capsys):
    keys, outbox = tmp_path / "keys", tmp_path / "outbox"
    assert main(["keygen", "--out", str(keys), "--name", "low"]) == 0
    assert (
        main(
            [
                "pack",
                "--input",
                str(SAMPLE),
                "--key",
                str(keys / "low.key"),
                "--state",
                str(tmp_path / "low.json"),
                "--out",
                str(outbox),
            ]
        )
        == 0
    )
    envelope = next(outbox.glob("*.envelope.json"))
    payload = next(outbox.glob("*.payload"))
    assert main(["inspect", "--trust", str(keys), str(envelope), str(payload)]) == 0
    assert '"verified": true' in capsys.readouterr().out

    hash_list = tmp_path / "high" / "hashes.txt"
    intake = Intake(
        TrustStore.from_directory(keys),
        tmp_path / "high" / "state.json",
        [ArchiveSink(tmp_path / "high" / "archive"), HashListSink(hash_list)],
    )
    done = threading.Event()
    port = free_udp_port()

    def on_transfer(assembled):
        intake.handle(assembled)
        done.set()

    receiver = threading.Thread(
        target=receive_forever,
        args=("127.0.0.1", port, Reassembler(), on_transfer),
        kwargs={"should_stop": done.is_set},
        daemon=True,
    )
    receiver.start()
    frames = chunk_transfer(envelope.read_bytes(), payload.read_bytes(), ChunkingOptions())
    for _ in range(20):
        send_frames(frames, SendOptions("127.0.0.1", port, rounds=1, bytes_per_second=0))
        if done.wait(0.25):
            break
    receiver.join(timeout=2)

    eicar = Indicator.create(
        "sha256", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "t"
    )
    assert done.is_set()
    assert hash_list.read_text().split() == [eicar.value]
    assert list((tmp_path / "high" / "archive" / "ti" / "000001").glob("*-snapshot.json"))
