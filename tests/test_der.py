"""DER -> JWS conversion of ECDSA signatures. No cryptography needed.

Malformed encodings are written out byte by byte, so the tests don't depend on
the encoder agreeing with the decoder under test.
"""

from __future__ import annotations

import pytest

from pyjwt_kms.encoding import _der_to_raw_signature
from pyjwt_kms.specs import ECDSA_WIDTHS

WIDTHS = {"ES256": 32, "ES384": 48, "ES512": 66, "ES256K": 32}


def length(n: int) -> bytes:
    """A DER length."""
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + length(len(content)) + content


def integer(value: int) -> bytes:
    """A canonical DER INTEGER, negative values included."""
    size = (value + (value < 0)).bit_length() // 8 + 1
    return tlv(0x02, value.to_bytes(size, "big", signed=True))


def signature(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def test_widths():
    assert {alg: ECDSA_WIDTHS[alg] for alg in WIDTHS} == WIDTHS


@pytest.mark.parametrize(("alg", "width"), WIDTHS.items())
@pytest.mark.parametrize(
    "rs",
    [
        lambda top: (1, 1),
        lambda top: (top, top),  # the widest values: a leading zero byte in DER
        lambda top: (top >> 1, 0x7F),
        lambda top: (0x80, top >> 9),
    ],
)
def test_valid(alg, width, rs):
    r, s = rs((1 << (8 * width)) - 1)
    raw = _der_to_raw_signature(signature(integer(r), integer(s)), width)
    assert raw == r.to_bytes(width, "big") + s.to_bytes(width, "big")
    assert len(raw) == 2 * width


ONE = integer(1)
WIDTH = 32

MALFORMED = {
    "empty": b"",
    "tag only": b"\x30",
    "truncated content": signature(ONE, ONE)[:-1],
    "truncated integer": signature(ONE, b"\x02\x02\x01"),
    "length too long": b"\x30\x07" + ONE + ONE,
    "length too short": b"\x30\x05" + ONE + ONE,
    "integer length past end": b"\x30\x06\x02\x05\x01" + ONE,
    "SET instead of SEQUENCE": tlv(0x31, ONE + ONE),
    "OCTET STRING instead of INTEGER": signature(tlv(0x04, b"\x01"), ONE),
    "BIT STRING instead of SEQUENCE": tlv(0x03, b"\x00" + ONE + ONE),
    "context tag instead of INTEGER": signature(tlv(0x80, b"\x01"), ONE),
    "constructed INTEGER": signature(tlv(0x22, ONE), ONE),
    "one component": signature(ONE),
    "no components": signature(),
    "three components": signature(ONE, ONE, ONE),
    "nested sequence": signature(signature(ONE, ONE)),
    "trailing byte": signature(ONE, ONE) + b"\x00",
    "trailing signature": signature(ONE, ONE) * 2,
    "zero r": signature(integer(0), ONE),
    "zero s": signature(ONE, integer(0)),
    "negative r": signature(integer(-1), ONE),
    "negative s": signature(ONE, integer(-(1 << 255))),
    "r wider than 32 bytes": signature(integer(1 << 256), ONE),
    "s wider than 32 bytes": signature(ONE, integer((1 << 264) - 1)),
    "empty integer": signature(b"\x02\x00", ONE),
    "zero-padded integer": signature(b"\x02\x02\x00\x01", ONE),
    "zero-padded large integer": signature(
        b"\x02\x22\x00\x00" + ((1 << 256) - 1).to_bytes(32, "big"), ONE
    ),
    "0xff-padded negative integer": signature(b"\x02\x02\xff\xff", ONE),
    "long-form sequence length": b"\x30\x81\x06" + ONE + ONE,
    "long-form integer length": signature(b"\x02\x81\x01\x01", ONE),
    "indefinite length": b"\x30\x80" + ONE + ONE + b"\x00\x00",
    "longer than any 32-byte signature": signature(integer(1 << 600), ONE),
}


@pytest.mark.parametrize("der", MALFORMED.values(), ids=MALFORMED.keys())
def test_malformed_rejected(der):
    with pytest.raises(ValueError, match="malformed ECDSA signature"):
        _der_to_raw_signature(der, WIDTH)


@pytest.mark.parametrize(("alg", "width"), WIDTHS.items())
def test_too_wide_rejected_for_each_width(alg, width):
    too_wide = 1 << (8 * width)
    for r, s in [(too_wide, 1), (1, too_wide), (0, 1), (1, -1)]:
        with pytest.raises(ValueError, match="malformed ECDSA signature"):
            _der_to_raw_signature(signature(integer(r), integer(s)), width)


@pytest.mark.parametrize(("alg", "width"), WIDTHS.items())
def test_input_length_is_bounded_before_parsing(alg, width, monkeypatch):
    top = (1 << (8 * width)) - 1
    assert len(signature(integer(top), integer(top))) <= 2 * width + 9

    def must_not_parse(*args, **kwargs):
        raise AssertionError("oversized input reached pyasn1")

    monkeypatch.setattr("pyjwt_kms.encoding.der_decoder.decode", must_not_parse)
    with pytest.raises(ValueError, match="malformed"):
        _der_to_raw_signature(b"\x30" + b"\x00" * (2 * width + 9), width)
    with pytest.raises(ValueError, match="malformed"):
        _der_to_raw_signature(b"\x30" * 100_000, width)
