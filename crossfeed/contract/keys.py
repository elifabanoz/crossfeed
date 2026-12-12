"""Ed25519 key handling and the receiver-side trust store."""

import hashlib
import os
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from crossfeed.errors import SignatureError


def generate_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def raw_public_bytes(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id(public_key: Ed25519PublicKey) -> str:
    return hashlib.sha256(raw_public_bytes(public_key)).digest()[:16].hex()


def write_keypair(private_key: Ed25519PrivateKey, directory: Path, name: str) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    private_path = directory / f"{name}.key"
    public_path = directory / f"{name}.pub"
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = os.open(private_path, flags, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(private_pem)
    public_path.write_bytes(
        private_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return private_path, public_path


def load_private_key(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SignatureError(f"{path} is not an Ed25519 private key")
    return key


def load_public_key(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise SignatureError(f"{path} is not an Ed25519 public key")
    return key


@dataclass
class TrustStore:
    """Public keys the receiver accepts, indexed by key id.

    The trust store is provisioned on the protected side out of band. Nothing that arrives
    over the diode can add or replace a key.
    """

    keys: dict[str, Ed25519PublicKey] = field(default_factory=dict)

    def add(self, public_key: Ed25519PublicKey) -> str:
        identifier = key_id(public_key)
        self.keys[identifier] = public_key
        return identifier

    def get(self, identifier: str) -> Ed25519PublicKey:
        try:
            return self.keys[identifier]
        except KeyError:
            raise SignatureError(f"unknown signing key {identifier}") from None

    @classmethod
    def from_directory(cls, directory: Path) -> "TrustStore":
        store = cls()
        for path in sorted(directory.glob("*.pub")):
            store.add(load_public_key(path))
        if not store.keys:
            raise SignatureError(f"no *.pub keys found in {directory}")
        return store
