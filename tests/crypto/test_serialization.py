import os
import pytest

from client.crypto.serialization import (
    encode_base64,
    decode_base64,
)


@pytest.mark.parametrize(
    "length",
    [0, 12, 16, 32, 64, 128],
)
def test_base64_round_trip(length):
    original = os.urandom(length)

    encoded = encode_base64(original)
    decoded = decode_base64(encoded)

    assert isinstance(encoded, str)
    assert decoded == original


def test_public_key_base64_length():
    raw_key = os.urandom(32)

    encoded = encode_base64(raw_key)

    assert len(encoded) == 44


@pytest.mark.parametrize(
    "invalid_data",
    [
        "!!!!",
        "abc",
        "YWJj$",
        "中文",
        "Zh==",
    ],
)
def test_invalid_base64_rejected(invalid_data):
    with pytest.raises(ValueError):
        decode_base64(invalid_data)


def test_invalid_encode_type():
    with pytest.raises(TypeError):
        encode_base64("Hello")


def test_invalid_decode_type():
    with pytest.raises(TypeError):
        decode_base64(b"SGVsbG8=")
