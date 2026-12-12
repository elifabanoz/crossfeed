"""The transfer manifest: typed model plus validation against the JSON schema."""

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from functools import cache
from importlib import resources
from typing import Any

from jsonschema import Draft202012Validator

from crossfeed.contract.canonical import canonical_json
from crossfeed.errors import ContractError

MANIFEST_SCHEMA = "crossfeed.manifest/1"
ENVELOPE_SCHEMA = "crossfeed.envelope/1"
STIX_MEDIA_TYPE = "application/stix+json;version=2.1"


class Kind(StrEnum):
    SNAPSHOT = "snapshot"
    DELTA = "delta"


class Encoding(StrEnum):
    IDENTITY = "identity"
    GZIP = "gzip"


@cache
def validator(name: str) -> Draft202012Validator:
    text = resources.files("crossfeed.contract").joinpath(f"schemas/{name}").read_text("utf-8")
    schema = json.loads(text)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def validate(document: Any, schema_file: str) -> None:
    errors = sorted(validator(schema_file).iter_errors(document), key=lambda e: list(e.path))
    if errors:
        first = errors[0]
        location = "/".join(str(part) for part in first.path) or "<root>"
        raise ContractError(f"{schema_file}: {location}: {first.message}")


def format_time(moment: datetime) -> str:
    if moment.tzinfo is None:
        raise ContractError("timestamps must be timezone-aware")
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class Payload:
    encoding: Encoding
    size: int
    sha256: str
    object_count: int
    media_type: str = STIX_MEDIA_TYPE

    def to_dict(self) -> dict[str, Any]:
        return {
            "media_type": self.media_type,
            "encoding": str(self.encoding),
            "size": self.size,
            "sha256": self.sha256,
            "object_count": self.object_count,
        }


@dataclass(frozen=True)
class Manifest:
    stream: str
    epoch: int
    sequence: int
    kind: Kind
    created: str
    producer_id: str
    producer_version: str
    payload: Payload

    @property
    def position(self) -> tuple[int, int]:
        return (self.epoch, self.sequence)

    def to_dict(self) -> dict[str, Any]:
        document = {
            "schema": MANIFEST_SCHEMA,
            "stream": self.stream,
            "epoch": self.epoch,
            "sequence": self.sequence,
            "kind": str(self.kind),
            "created": self.created,
            "producer": {"id": self.producer_id, "version": self.producer_version},
            "payload": self.payload.to_dict(),
        }
        validate(document, "manifest-v1.schema.json")
        return document

    @classmethod
    def from_dict(cls, document: Any) -> "Manifest":
        # JSON Schema treats 1.0 as an integer; the signed form must not contain floats at all.
        canonical_json(document)
        validate(document, "manifest-v1.schema.json")
        payload = document["payload"]
        return cls(
            stream=document["stream"],
            epoch=document["epoch"],
            sequence=document["sequence"],
            kind=Kind(document["kind"]),
            created=document["created"],
            producer_id=document["producer"]["id"],
            producer_version=document["producer"]["version"],
            payload=Payload(
                encoding=Encoding(payload["encoding"]),
                size=payload["size"],
                sha256=payload["sha256"],
                object_count=payload["object_count"],
                media_type=payload["media_type"],
            ),
        )
