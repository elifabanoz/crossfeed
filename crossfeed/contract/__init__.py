"""The data contract shared by both sides of the diode.

Everything in this package is deterministic and free of I/O apart from reading key files,
so that the producer and the receiver agree byte for byte on what was signed.
"""

from crossfeed.contract.envelope import (
    Transfer,
    decode_payload,
    encode_payload,
    open_envelope,
    seal,
)
from crossfeed.contract.keys import TrustStore, generate_key, key_id
from crossfeed.contract.manifest import Encoding, Kind, Manifest, Payload
from crossfeed.contract.sequencing import Position, Verdict, classify

__all__ = [
    "Encoding",
    "Kind",
    "Manifest",
    "Payload",
    "Position",
    "Transfer",
    "TrustStore",
    "Verdict",
    "classify",
    "decode_payload",
    "encode_payload",
    "generate_key",
    "key_id",
    "open_envelope",
    "seal",
]
