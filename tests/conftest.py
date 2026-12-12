from datetime import UTC, datetime

import pytest

from crossfeed.contract import Kind, TrustStore, generate_key
from crossfeed.low.packager import Packager
from crossfeed.stix import Indicator, producer_identity, to_stix

FIXED_TIME = datetime(2026, 12, 12, 9, 0, 0, tzinfo=UTC)


@pytest.fixture
def signing_key():
    return generate_key()


@pytest.fixture
def trust(signing_key):
    store = TrustStore()
    store.add(signing_key.public_key())
    return store


@pytest.fixture
def make_packager(signing_key, tmp_path):
    def factory(stream="ti", state_name="low-state.json"):
        return Packager(
            stream, "test-producer", signing_key, tmp_path / state_name, clock=lambda: FIXED_TIME
        )

    return factory


def sha256_objects(*digests, revoked=()):
    objects = [producer_identity("test-producer", FIXED_TIME)]
    for digest in digests:
        indicator = Indicator.create("sha256", digest, source="test")
        objects.append(to_stix(indicator, "test-producer", FIXED_TIME))
    for digest in revoked:
        indicator = Indicator.create("sha256", digest, source="test", revoked=True)
        objects.append(to_stix(indicator, "test-producer", FIXED_TIME))
    return objects


@pytest.fixture
def snapshot_transfer(make_packager):
    return make_packager().build(sha256_objects("a" * 64, "b" * 64), Kind.SNAPSHOT)
