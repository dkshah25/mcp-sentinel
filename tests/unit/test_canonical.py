import pytest

from sentinel.core.canonical import canonical_json, hash_json, sha256_hex


def test_key_order_does_not_matter() -> None:
    assert canonical_json({"b": 1, "a": [1, {"d": 1, "c": 2}]}) == '{"a":[1,{"c":2,"d":1}],"b":1}'
    assert hash_json({"a": 1, "b": 2}) == hash_json({"b": 2, "a": 1})


def test_different_values_different_hash() -> None:
    assert hash_json({"a": 1}) != hash_json({"a": 2})
    assert hash_json([1, 2]) != hash_json([2, 1])


def test_unicode_preserved_and_utf8_hashed() -> None:
    assert canonical_json({"k": "é"}) == '{"k":"é"}'
    assert sha256_hex("é") == sha256_hex("é".encode())


def test_known_vector() -> None:
    assert sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


@pytest.mark.parametrize("bad", [float("nan"), float("inf")])
def test_rejects_non_finite(bad: float) -> None:
    with pytest.raises(ValueError):
        canonical_json({"x": bad})
