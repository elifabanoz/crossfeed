"""Signing and opening transfers.

A transfer is two byte strings: the envelope (signed manifest) and the payload (encoded
STIX bundle). The manifest binds the payload through its size and SHA-256, so verifying the
envelope signature and then the payload digest authenticates the whole transfer.

Order of checks on the receiving side matters: size limits first, then the envelope
schema, then the signature, and only after that is any manifest field trusted.
"""

import base64
import gzip
import hashlib
import io
import json
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from crossfeed.contract.canonical import canonical_json
from crossfeed.contract.keys import TrustStore, key_id
from crossfeed.contract.manifest import (
    ENVELOPE_SCHEMA,
    MANIFEST_SCHEMA,
    Encoding,
    Manifest,
    validate,
)
from crossfeed.errors import ContractError, SignatureError

# Domain separation: a signature over a manifest can never be valid for any other message.
SIGNING_CONTEXT = MANIFEST_SCHEMA.encode("ascii") + b"\x00"

MAX_ENVELOPE_BYTES = 4096
DEFAULT_MAX_DECODED_BYTES = 256 * 1024 * 1024


@dataclass(frozen=True)
class Transfer:
    manifest: Manifest
    envelope: bytes
    payload: bytes


def signing_input(manifest_document: dict[str, Any]) -> bytes:
    return SIGNING_CONTEXT + canonical_json(manifest_document)


def seal(manifest: Manifest, private_key: Ed25519PrivateKey) -> bytes:
    document = manifest.to_dict()
    signature = private_key.sign(signing_input(document))
    envelope = {
        "schema": ENVELOPE_SCHEMA,
        "manifest": document,
        "signature": {
            "alg": "ed25519",
            "key_id": key_id(private_key.public_key()),
            "value": base64.b64encode(signature).decode("ascii"),
        },
    }
    validate(envelope, "envelope-v1.schema.json")
    data = canonical_json(envelope)
    if len(data) > MAX_ENVELOPE_BYTES:
        raise ContractError("envelope exceeds the maximum size")
    return data


def open_envelope(data: bytes, trust: TrustStore) -> Manifest:
    if len(data) > MAX_ENVELOPE_BYTES:
        raise ContractError("envelope exceeds the maximum size")
    try:
        envelope = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ContractError(f"envelope is not valid JSON: {error}") from None
    validate(envelope, "envelope-v1.schema.json")
    signature = envelope["signature"]
    public_key = trust.get(signature["key_id"])
    try:
        public_key.verify(
            base64.b64decode(signature["value"], validate=True),
            signing_input(envelope["manifest"]),
        )
    except (InvalidSignature, ValueError):
        raise SignatureError("envelope signature does not verify") from None
    return Manifest.from_dict(envelope["manifest"])


def encode_payload(bundle: dict[str, Any], encoding: Encoding) -> bytes:
    return encode_canonical(canonical_json(bundle), encoding)


def encode_canonical(raw: bytes, encoding: Encoding) -> bytes:
    """Encode an already canonical bundle; lets a producer check its size first."""
    if encoding is Encoding.IDENTITY:
        return raw
    # mtime=0 keeps the encoded bytes, and therefore the digest, reproducible.
    return gzip.compress(raw, compresslevel=9, mtime=0)


def decode_payload(
    manifest: Manifest,
    data: bytes,
    max_decoded_bytes: int = DEFAULT_MAX_DECODED_BYTES,
) -> dict[str, Any]:
    if len(data) != manifest.payload.size:
        raise ContractError("payload size does not match the manifest")
    if hashlib.sha256(data).hexdigest() != manifest.payload.sha256:
        raise ContractError("payload digest does not match the manifest")
    raw = data
    if manifest.payload.encoding is Encoding.GZIP:
        raw = _gunzip_bounded(data, max_decoded_bytes)
    elif len(raw) > max_decoded_bytes:
        raise ContractError("payload exceeds the decoded size limit")
    try:
        bundle = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ContractError(f"payload is not valid JSON: {error}") from None
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise ContractError("payload is not a STIX bundle")
    objects = bundle.get("objects", [])
    if not isinstance(objects, list) or len(objects) != manifest.payload.object_count:
        raise ContractError("bundle object count does not match the manifest")
    return bundle


def _gunzip_bounded(data: bytes, limit: int) -> bytes:
    output = io.BytesIO()
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            while chunk := stream.read(1024 * 1024):
                output.write(chunk)
                if output.tell() > limit:
                    raise ContractError("payload exceeds the decoded size limit")
    except (OSError, EOFError) as error:
        raise ContractError(f"payload is not valid gzip: {error}") from None
    return output.getvalue()
