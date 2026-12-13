"""Shared strict DER signature conversion."""
from pyasn1.codec.der import decoder as der_decoder
from pyasn1.codec.der import encoder as der_encoder
from pyasn1.error import PyAsn1Error
from pyasn1.type import namedtype, univ


class _ECDSASignature(univ.Sequence):
    """Ecdsa-Sig-Value (RFC 3279): SEQUENCE { r INTEGER, s INTEGER }."""

    componentType = namedtype.NamedTypes(
        namedtype.NamedType("r", univ.Integer()),
        namedtype.NamedType("s", univ.Integer()),
    )


def _der_to_raw_signature(der: bytes, width: int) -> bytes:
    """Convert a DER ECDSA signature from KMS to JWS's fixed-width ``r || s``
    (RFC 7518, section 3.4). KMS is trusted to sign correctly; this only checks
    that the conversion is unambiguous.

    :raises ValueError: if ``der`` is not the DER encoding of two positive
        integers of at most ``width`` bytes.
    """
    # Two INTEGERs of up to width + 1 bytes with 2-byte headers, in a SEQUENCE
    # with a header of up to 3 bytes.
    if len(der) > 2 * width + 9:
        raise ValueError("KMS returned a malformed ECDSA signature")
    try:
        decoded, rest = der_decoder.decode(der, asn1Spec=_ECDSASignature())
        r, s = int(decoded["r"]), int(decoded["s"])
        # pyasn1 accepts some non-canonical encodings, so require der to be exactly
        # the DER of what was decoded. This also rules out trailing data.
        if rest or der_encoder.encode(decoded) != der or r <= 0 or s <= 0:
            raise ValueError
        return r.to_bytes(width, "big") + s.to_bytes(width, "big")
    except (PyAsn1Error, ValueError, OverflowError) as e:
        raise ValueError("KMS returned a malformed ECDSA signature") from e


