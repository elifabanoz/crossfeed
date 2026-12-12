import pytest

from crossfeed.contract.canonical import canonical_json
from crossfeed.errors import ContractError


def test_keys_sorted_and_compact():
    assert (
        canonical_json({"b": 1, "a": [True, None, "ü"]}) == '{"a":[true,null,"ü"],"b":1}'.encode()
    )


def test_same_value_same_bytes_regardless_of_insertion_order():
    assert canonical_json({"x": {"q": 1, "p": 2}}) == canonical_json({"x": {"p": 2, "q": 1}})


@pytest.mark.parametrize("value", [1.5, {"a": float("nan")}, {1: "x"}, 2**60, b"bytes"])
def test_rejects_non_canonical_values(value):
    with pytest.raises(ContractError):
        canonical_json(value)
