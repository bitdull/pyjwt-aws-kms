"""DER -> JWS conversion of ECDSA signatures. No cryptography needed.

Malformed encodings are written out byte by byte, so the tests don't depend on
the encoder agreeing with the decoder under test.
"""

from __future__ import annotations

import pytest

from pyjwt_aws_kms.algorithms import _SPECS, _der_to_raw_signature

ORDERS = {alg: _SPECS[alg].ec_order for alg in ("ES256", "ES384", "ES512", "ES256K")}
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


def expected(alg: str, r: int, s: int) -> bytes:
    return r.to_bytes(WIDTHS[alg], "big") + s.to_bytes(WIDTHS[alg], "big")


@pytest.mark.parametrize("alg", ORDERS)
@pytest.mark.parametrize(
    "rs",
    [
        lambda n: (1, 1),
        lambda n: (n - 1, n - 1),
        lambda n: (n // 2, 0x7F),  # high bit set: a leading zero byte in DER
        lambda n: (0x80, n >> 9),
    ],
)
def test_valid(alg, rs):
    r, s = rs(ORDERS[alg])
    raw = _der_to_raw_signature(signature(integer(r), integer(s)), ORDERS[alg])
    assert raw == expected(alg, r, s)
    assert len(raw) == 2 * WIDTHS[alg]


def test_widths():
    assert {alg: (n.bit_length() + 7) // 8 for alg, n in ORDERS.items()} == WIDTHS


ONE = integer(1)
P256 = ORDERS["ES256"]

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
    "negative s": signature(ONE, integer(-(P256 - 1))),
    "r equal to n": signature(integer(P256), ONE),
    "s greater than n": signature(ONE, integer(P256 + 1)),
    "r wider than the curve": signature(integer(1 << 256), ONE),
    "empty integer": signature(b"\x02\x00", ONE),
    "zero-padded integer": signature(b"\x02\x02\x00\x01", ONE),
    "zero-padded large integer": signature(
        b"\x02\x22\x00\x00" + (P256 - 1).to_bytes(32, "big"), ONE
    ),
    "0xff-padded negative integer": signature(b"\x02\x02\xff\xff", ONE),
    "long-form sequence length": b"\x30\x81\x06" + ONE + ONE,
    "long-form integer length": signature(b"\x02\x81\x01\x01", ONE),
    "indefinite length": b"\x30\x80" + ONE + ONE + b"\x00\x00",
    "too long to be a P-256 signature": signature(integer(1 << 600), ONE),
}


@pytest.mark.parametrize("der", MALFORMED.values(), ids=MALFORMED.keys())
def test_malformed_rejected(der):
    with pytest.raises(ValueError, match="ECDSA signature from KMS"):
        _der_to_raw_signature(der, P256)


@pytest.mark.parametrize("alg", ORDERS)
def test_out_of_range_rejected_for_each_curve(alg):
    n = ORDERS[alg]
    for r, s in [(n, 1), (1, n), (0, 1), (1, -1), (1 << (8 * WIDTHS[alg]), 1)]:
        with pytest.raises(ValueError, match="ECDSA signature from KMS"):
            _der_to_raw_signature(signature(integer(r), integer(s)), n)


@pytest.mark.parametrize("alg", ORDERS)
def test_input_length_is_bounded_before_parsing(alg):
    n, width = ORDERS[alg], WIDTHS[alg]
    longest = signature(integer(n - 1), integer(n - 1))
    assert len(longest) <= 2 * (width + 3) + 3
    with pytest.raises(ValueError, match="too long"):
        _der_to_raw_signature(b"\x30" + b"\x00" * (2 * (width + 3) + 3), n)
    with pytest.raises(ValueError, match="too long"):
        _der_to_raw_signature(b"\x30" * 100_000, n)
