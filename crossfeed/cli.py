import argparse
import getpass
import json
import logging
import signal
import sys
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from crossfeed.contract import Kind, Transfer, TrustStore, decode_payload, open_envelope
from crossfeed.contract.keys import generate_key, key_id, load_private_key, write_keypair
from crossfeed.errors import CrossfeedError
from crossfeed.high.allowlist import AllowList
from crossfeed.high.intake import Intake
from crossfeed.high.monitor import Monitor
from crossfeed.high.sinks import ArchiveSink, HashListSink
from crossfeed.high.taxii.config import (
    hash_password,
    hash_token,
    load_taxii_config,
    new_token,
)
from crossfeed.high.taxii.index import TaxiiIndex, rebuild
from crossfeed.low.config import ConfigError, LowConfig, load_config
from crossfeed.low.packager import Packager
from crossfeed.low.scheduler import LowRunner
from crossfeed.low.sources import REMOTE_SOURCES, JsonlSource, Mode, build_source, to_jsonl_line
from crossfeed.low.store import Store
from crossfeed.statefile import write_atomic
from crossfeed.stix import source_identity, to_stix
from crossfeed.transport import ChunkingOptions, Reassembler, chunk_transfer
from crossfeed.transport.udp import (
    RoundScheduler,
    SendOptions,
    SocketStats,
    receive_forever,
    send_frames,
)

log = logging.getLogger("crossfeed")


def cmd_keygen(args: argparse.Namespace) -> int:
    key = generate_key()
    private_path, public_path = write_keypair(key, args.out, args.name)
    print(f"key id   {key_id(key.public_key())}")
    print(f"private  {private_path}  (stays on the low side)")
    print(f"public   {public_path}  (copy to the high side trust directory)")
    return 0


def cmd_collect(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    source = build_source(
        config.sources[args.source], config, default_confidence=args.default_confidence
    )
    lines = [to_jsonl_line(indicator) for indicator in source.parse(source.fetch(Mode.RECENT))]
    write_atomic(args.out, b"".join(lines))
    print(f"{source.name}: {len(lines)} indicators, {source.skipped} rows skipped -> {args.out}")
    return 0


def udp_sender(config: LowConfig) -> RoundScheduler:
    send = config.send
    options = SendOptions(
        send.host, send.port, rounds=send.rounds, bytes_per_second=send.bytes_per_second
    )
    return RoundScheduler(options, send.spread_below_bytes, send.spread_offsets_seconds)


def cmd_run_low(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    sources = [(s, build_source(s, config)) for s in config.sources.values() if s.enabled]
    if not sources:
        raise ConfigError("no source is enabled; enable one under [sources] or [files]")
    key = load_private_key(config.key)
    sender = udp_sender(config)

    def send(transfer: Transfer) -> int:
        frames = chunk_transfer(transfer.envelope, transfer.payload, ChunkingOptions())
        return sender.send(frames, len(transfer.payload))

    def repeat(envelope: bytes, payload: bytes) -> int:
        return sender.repeat(chunk_transfer(envelope, payload, ChunkingOptions()))

    with Store(config.state_dir / "store.sqlite3", config.max_objects) as store:
        runner = LowRunner(config, sources, store, key, send, repeat=repeat)
        if args.once:
            runner.run_once()
            later = sender.last_due_in()
            if later:
                # A small transfer's later rounds are what protects it from an outage.
                log.info("waiting %.0f s for %d scheduled rounds", later, sender.waiting)
            sender.close(wait=True)
            return 0
        stop = threading.Event()
        for number in (signal.SIGINT, signal.SIGTERM):
            signal.signal(number, lambda *_: stop.set())
        try:
            runner.run_forever(stop)
        finally:
            # Rounds still waiting go out now rather than never.
            sender.close(wait=False)
    return 0


def cmd_pack(args: argparse.Namespace) -> int:
    source = JsonlSource(args.input)
    observed = datetime.now(UTC)
    indicators, seen, sources = [], set(), set()
    for indicator in source.parse(source.fetch()):
        obj = to_stix(indicator, observed)
        if obj["id"] not in seen:
            seen.add(obj["id"])
            sources.add(indicator.source)
            indicators.append(obj)
    objects = [*(source_identity(name) for name in sorted(sources)), *indicators]
    packager = Packager(args.stream, args.producer, load_private_key(args.key), args.state)
    transfer = packager.build(objects, Kind(args.kind))
    manifest = transfer.manifest
    stem = f"{manifest.stream}-{manifest.epoch:06d}-{manifest.sequence:012d}"
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / f"{stem}.envelope.json").write_bytes(transfer.envelope)
    (args.out / f"{stem}.payload").write_bytes(transfer.payload)
    print(
        f"{stem}: {manifest.kind}, {manifest.payload.object_count} objects, "
        f"{manifest.payload.size} bytes, {source.skipped} rows skipped"
    )
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    manifest = open_envelope(args.envelope.read_bytes(), TrustStore.from_directory(args.trust))
    bundle = decode_payload(manifest, args.payload.read_bytes())
    summary = manifest.to_dict() | {"verified": True, "bundle_id": bundle["id"]}
    print(json.dumps(summary, indent=2))
    return 0


def cmd_send(args: argparse.Namespace) -> int:
    options = ChunkingOptions(block_size=args.block_size, group_size=args.group_size)
    frames = chunk_transfer(args.envelope.read_bytes(), args.payload.read_bytes(), options)
    sent = send_frames(
        frames,
        SendOptions(args.host, args.port, rounds=args.rounds, bytes_per_second=args.rate),
    )
    print(f"sent {sent} frames ({len(frames)} per round, {args.rounds} rounds)")
    return 0


def reload_on_hangup(intake: Intake) -> Callable[[], None]:
    """Install a SIGHUP handler that asks for the allow list to be read again, and return
    the check that does it in the receive loop, outside the signal handler."""
    requested = threading.Event()
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, lambda *_: requested.set())

    def between() -> None:
        if requested.is_set():
            requested.clear()
            intake.refresh_allow_list(force=True)

    return between


def cmd_receive(args: argparse.Namespace) -> int:
    allow_list = AllowList(args.allow_list) if args.allow_list else None
    sinks = [ArchiveSink(args.archive)]
    if args.hash_list:
        sinks.append(HashListSink(args.hash_list, allow_list))
    if args.taxii_index:
        if not args.taxii_index.exists():
            # Lost or never built: start from what the archive already holds.
            rebuild(args.taxii_index, args.archive, args.keep_ended_days)
        sinks.append(TaxiiIndex(args.taxii_index, args.keep_ended_days))
    intake = Intake(TrustStore.from_directory(args.trust), args.state, sinks, allow_list=allow_list)
    intake.resume()
    reassembler = Reassembler()
    socket_stats = SocketStats()
    monitor = Monitor(
        args.metrics or args.state.with_name("metrics.json"),
        intake,
        reassembler,
        snapshot_every=timedelta(seconds=args.snapshot_every),
        socket_stats=socket_stats,
    )
    reload = reload_on_hangup(intake)

    def on_transfer(assembled) -> None:
        outcome = intake.handle(assembled)
        if outcome.rejected:
            reassembler.forget_completed(assembled.transfer_id)
        monitor.tick(force=True)

    def between() -> None:
        reload()
        monitor.tick()

    try:
        receive_forever(
            args.bind,
            args.port,
            reassembler,
            on_transfer,
            between=between,
            queue_frames=args.queue_frames,
            stats=socket_stats,
        )
    except KeyboardInterrupt:
        log.info("stopped; %s", reassembler.stats)
    monitor.tick(force=True)
    return 0


def cmd_rebuild_index(args: argparse.Namespace) -> int:
    count = rebuild(args.index, args.archive, args.keep_ended_days)
    print(f"{args.index}: rebuilt from {count} archived transfers")
    return 0


def cmd_serve_taxii(args: argparse.Namespace) -> int:
    config = load_taxii_config(args.config)
    try:
        from crossfeed.high.taxii.app import serve
    except ImportError:
        print("crossfeed: the TAXII server needs the taxii extra: pip install 'crossfeed[taxii]'")
        return 1
    serve(config)
    return 0


def cmd_taxii_credential(args: argparse.Namespace) -> int:
    if args.user:
        password = getpass.getpass(f"password for {args.user}: ")
        if not password or password != getpass.getpass("again: "):
            print("crossfeed: the passwords are empty or do not match", file=sys.stderr)
            return 1
        print("[taxii.users]")
        print(f'"{args.user}" = "{hash_password(password)}"')
        return 0
    token = new_token()
    print(f"token for {args.token} (shown once; give it to the client): {token}")
    print("[taxii.tokens]")
    print(f'"{args.token}" = "{hash_token(token)}"')
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="crossfeed")
    parser.add_argument("-v", "--verbose", action="store_true")
    commands = parser.add_subparsers(dest="command", required=True)

    keygen = commands.add_parser("keygen", help="create a producer signing key pair")
    keygen.add_argument("--out", type=Path, default=Path("keys"))
    keygen.add_argument("--name", default="producer")
    keygen.set_defaults(handler=cmd_keygen)

    collect = commands.add_parser("collect", help="fetch a remote feed into a JSONL file")
    collect.add_argument("--source", choices=sorted(REMOTE_SOURCES), required=True)
    collect.add_argument("--out", type=Path, required=True)
    collect.add_argument("--config", type=Path, help="site configuration (TOML)")
    collect.add_argument(
        "--default-confidence",
        type=int,
        help="confidence for rows that carry none (default: from the configuration)",
    )
    collect.set_defaults(handler=cmd_collect)

    run_low = commands.add_parser("run-low", help="collect, store, package and send in a loop")
    run_low.add_argument("--config", type=Path, help="site configuration (TOML)")
    run_low.add_argument("--once", action="store_true", help="run a single cycle and exit")
    run_low.set_defaults(handler=cmd_run_low)

    pack = commands.add_parser("pack", help="build a signed transfer from a JSONL file")
    pack.add_argument("--input", type=Path, required=True)
    pack.add_argument("--key", type=Path, required=True)
    pack.add_argument("--state", type=Path, default=Path("var/low/state.json"))
    pack.add_argument("--stream", default="ti")
    pack.add_argument("--producer", default="crossfeed-low")
    pack.add_argument("--kind", choices=[k.value for k in Kind], default="snapshot")
    pack.add_argument("--out", type=Path, default=Path("var/low/outbox"))
    pack.set_defaults(handler=cmd_pack)

    inspect = commands.add_parser("inspect", help="verify a transfer and print its manifest")
    inspect.add_argument("--trust", type=Path, required=True)
    inspect.add_argument("envelope", type=Path)
    inspect.add_argument("payload", type=Path)
    inspect.set_defaults(handler=cmd_inspect)

    send = commands.add_parser("send", help="send a transfer over UDP")
    send.add_argument("--host", required=True)
    send.add_argument("--port", type=int, default=9500)
    send.add_argument("--rounds", type=int, default=3)
    send.add_argument("--rate", type=int, default=10 * 1024 * 1024, help="bytes per second")
    send.add_argument("--block-size", type=int, default=1400)
    send.add_argument("--group-size", type=int, default=8)
    send.add_argument("envelope", type=Path)
    send.add_argument("payload", type=Path)
    send.set_defaults(handler=cmd_send)

    receive = commands.add_parser("receive", help="receive, verify and apply transfers")
    receive.add_argument("--bind", default="0.0.0.0")  # noqa: S104 - receiver must listen on the diode interface
    receive.add_argument("--port", type=int, default=9500)
    receive.add_argument("--trust", type=Path, required=True)
    receive.add_argument("--state", type=Path, default=Path("var/high/state.json"))
    receive.add_argument("--archive", type=Path, default=Path("var/high/archive"))
    receive.add_argument("--hash-list", type=Path)
    receive.add_argument(
        "--allow-list",
        type=Path,
        help="values never published as active, one per line; read again when the file "
        "changes or on SIGHUP",
    )
    receive.add_argument(
        "--queue-frames",
        type=int,
        default=32768,
        help="datagrams held between the reading and the processing thread",
    )
    receive.add_argument(
        "--metrics", type=Path, help="status file (default: metrics.json next to --state)"
    )
    receive.add_argument(
        "--snapshot-every",
        type=int,
        default=43200,
        help="the producer's snapshot interval in seconds; a stream silent for twice as long "
        "raises the starvation alarm (default: the low side's default, 12 hours)",
    )
    receive.add_argument(
        "--taxii-index",
        type=Path,
        help="keep the TAXII server's index up to date; rebuilt from the archive if missing",
    )
    receive.add_argument(
        "--keep-ended-days",
        type=int,
        default=30,
        help="days the TAXII index keeps an ended indicator no stream holds any more",
    )
    receive.set_defaults(handler=cmd_receive)

    rebuild_index = commands.add_parser(
        "rebuild-index", help="rebuild the TAXII index from the archive"
    )
    rebuild_index.add_argument("--archive", type=Path, default=Path("var/high/archive"))
    rebuild_index.add_argument("--index", type=Path, required=True)
    rebuild_index.add_argument("--keep-ended-days", type=int, default=30)
    rebuild_index.set_defaults(handler=cmd_rebuild_index)

    serve_taxii = commands.add_parser("serve-taxii", help="serve the index over TAXII 2.1")
    serve_taxii.add_argument("--config", type=Path, required=True)
    serve_taxii.set_defaults(handler=cmd_serve_taxii)

    credential = commands.add_parser(
        "taxii-credential", help="print a password hash or a new token for the TAXII config"
    )
    who = credential.add_mutually_exclusive_group(required=True)
    who.add_argument("--user", help="HTTP Basic user; asks for the password")
    who.add_argument("--token", help="name of a new bearer token")
    credential.set_defaults(handler=cmd_taxii_credential)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        return args.handler(args)
    except (CrossfeedError, OSError, ValueError) as error:
        print(f"crossfeed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
