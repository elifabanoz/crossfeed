import base64
import gzip
import hashlib
import json
from dataclasses import replace

import pytest
from conftest import sha256_objects

from crossfeed.contract import (
    Encoding,
    Kind,
    TrustStore,
    decode_payload,
    generate_key,
    open_envelope,
)
from crossfeed.contract.canonical import canonical_json
from crossfeed.errors import ContractError, SignatureError


def test_open_returns_signed_manifest(snapshot_transfer, trust):
    assert open_envelope(snapshot_transfer.envelope, trust) == snapshot_transfer.manifest


def test_unknown_key_is_rejected(snapshot_transfer):
    stranger = TrustStore()
    stranger.add(generate_key().public_key())
    with pytest.raises(SignatureError, match="unknown"):
        open_envelope(snapshot_transfer.envelope, stranger)


def test_tampered_manifest_is_rejected(snapshot_transfer, trust):
    envelope = json.loads(snapshot_transfer.envelope)
    envelope["manifest"]["sequence"] = 99
    with pytest.raises(SignatureError):
        open_envelope(canonical_json(envelope), trust)


def test_signature_from_other_key_under_trusted_id_is_rejected(snapshot_transfer, trust):
    envelope = json.loads(snapshot_transfer.envelope)
    forged = generate_key().sign(b"anything")
    envelope["signature"]["value"] = base64.b64encode(forged).decode()
    with pytest.raises(SignatureError):
        open_envelope(canonical_json(envelope), trust)


def test_envelope_must_be_json(trust):
    with pytest.raises(ContractError):
        open_envelope(b"\xff not json", trust)


def test_payload_round_trip(snapshot_transfer):
    bundle = decode_payload(snapshot_transfer.manifest, snapshot_transfer.payload)
    assert bundle["type"] == "bundle"
    assert len(bundle["objects"]) == snapshot_transfer.manifest.payload.object_count


def test_payload_digest_is_checked(snapshot_transfer):
    corrupted = bytearray(snapshot_transfer.payload)
    corrupted[-1] ^= 0xFF
    with pytest.raises(ContractError, match="digest"):
        decode_payload(snapshot_transfer.manifest, bytes(corrupted))


def test_payload_is_reproducible(make_packager):
    first = make_packager(state_name="a.json").build(sha256_objects("c" * 64), Kind.SNAPSHOT)
    second = make_packager(state_name="b.json").build(sha256_objects("c" * 64), Kind.SNAPSHOT)
    assert first.payload == second.payload


def test_decompression_bomb_is_stopped(snapshot_transfer):
    bomb = gzip.compress(b"{" + b" " * (8 * 1024 * 1024) + b"}", mtime=0)
    manifest = replace(
        snapshot_transfer.manifest,
        payload=replace(
            snapshot_transfer.manifest.payload,
            encoding=Encoding.GZIP,
            size=len(bomb),
            sha256=hashlib.sha256(bomb).hexdigest(),
        ),
    )
    with pytest.raises(ContractError, match="limit"):
        decode_payload(manifest, bomb, max_decoded_bytes=1024 * 1024)
