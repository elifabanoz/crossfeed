import copy

import pytest

from crossfeed.contract import Encoding, Kind, Manifest, Payload
from crossfeed.errors import ContractError

VALID = {
    "schema": "crossfeed.manifest/1",
    "stream": "ti",
    "epoch": 1,
    "sequence": 7,
    "kind": "delta",
    "created": "2026-12-12T09:00:00Z",
    "producer": {"id": "crossfeed-low", "version": "0.1.0"},
    "payload": {
        "media_type": "application/stix+json;version=2.1",
        "encoding": "gzip",
        "size": 512,
        "sha256": "0" * 64,
        "object_count": 3,
    },
}


def test_round_trip():
    manifest = Manifest.from_dict(VALID)
    assert manifest.kind is Kind.DELTA
    assert manifest.payload == Payload(Encoding.GZIP, 512, "0" * 64, 3)
    assert manifest.to_dict() == VALID


def mutate(path, value):
    document = copy.deepcopy(VALID)
    target = document
    for key in path[:-1]:
        target = target[key]
    if value is KeyError:
        del target[path[-1]]
    else:
        target[path[-1]] = value
    return document


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("schema",), "crossfeed.manifest/2"),
        (("stream",), "Has Spaces"),
        (("epoch",), 0),
        (("sequence",), -1),
        (("sequence",), 1.0),
        (("kind",), "patch"),
        (("created",), "2026-12-12T09:00:00+03:00"),
        (("payload", "sha256"), "Z" * 64),
        (("payload", "size"), 0),
        (("payload", "encoding"), "zstd"),
        (("payload", "media_type"), "application/json"),
        (("producer", "id"), ""),
        (("unexpected",), "field"),
        (("payload",), KeyError),
    ],
)
def test_rejects_invalid_documents(path, value):
    with pytest.raises(ContractError):
        Manifest.from_dict(mutate(path, value))
