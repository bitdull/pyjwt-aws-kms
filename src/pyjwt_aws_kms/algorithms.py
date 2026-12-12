"""PyJWT algorithms that sign with AWS KMS.

Signing with a :class:`KMSKey`, including fetching its public key, needs only the
standard library and ``pyasn1``. Verification, and anything done with an ordinary
key, is handed to PyJWT's own algorithm, which exists only when ``cryptography`` is
installed.
"""

from __future__ import annotations

import functools
import hashlib
from typing import Any, NamedTuple, override

import jwt
from jwt.algorithms import Algorithm, has_crypto
from jwt.exceptions import InvalidKeyError
from pyasn1.codec.der import decoder as der_decoder
from pyasn1.codec.der import encoder as der_encoder
from pyasn1.error import PyAsn1Error
from pyasn1.type import namedtype, univ

from .key import KMSKey, KMSPublicKey


class _Spec(NamedTuple):
    signing_algorithm: str  # KMS SigningAlgorithm
    hash_name: str | None  # hashlib name for the DIGEST sent to KMS; None: sent RAW
    key_specs: frozenset[str]  # KMS KeySpecs this JWT algorithm may use
    ec_order: int | None = None  # ECDSA curve order n; its byte length is the r/s width


_RSA = frozenset({"RSA_2048", "RSA_3072", "RSA_4096"})

# Curve orders, grouped as published in SEC 2 and FIPS 186-5 for easy comparison.
_P256_ORDER = int(
    "FFFFFFFF_00000000_FFFFFFFF_FFFFFFFF_BCE6FAAD_A7179E84_F3B9CAC2_FC632551", 16
)
_P384_ORDER = int(
    "FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_"
    "C7634D81_F4372DDF_581A0DB2_48B0A77A_ECEC196A_CCC52973",
    16,
)
_P521_ORDER = int(
    "01FF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFA_"
    "51868783_BF2F966B_7FCC0148_F709A5D0_3BB5C9B8_899C47AE_BB6FB71E_91386409",
    16,
)
_SECP256K1_ORDER = int(
    "FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFE_BAAEDCE6_AF48A03B_BFD25E8C_D0364141", 16
)

_SPECS: dict[str, _Spec] = {
    "RS256": _Spec("RSASSA_PKCS1_V1_5_SHA_256", "sha256", _RSA),
    "RS384": _Spec("RSASSA_PKCS1_V1_5_SHA_384", "sha384", _RSA),
    "RS512": _Spec("RSASSA_PKCS1_V1_5_SHA_512", "sha512", _RSA),
    "PS256": _Spec("RSASSA_PSS_SHA_256", "sha256", _RSA),
    "PS384": _Spec("RSASSA_PSS_SHA_384", "sha384", _RSA),
    "PS512": _Spec("RSASSA_PSS_SHA_512", "sha512", _RSA),
    "ES256": _Spec(
        "ECDSA_SHA_256", "sha256", frozenset({"ECC_NIST_P256"}), _P256_ORDER
    ),
    "ES384": _Spec(
        "ECDSA_SHA_384", "sha384", frozenset({"ECC_NIST_P384"}), _P384_ORDER
    ),
    "ES512": _Spec(
        "ECDSA_SHA_512", "sha512", frozenset({"ECC_NIST_P521"}), _P521_ORDER
    ),
    "ES256K": _Spec(
        "ECDSA_SHA_256", "sha256", frozenset({"ECC_SECG_P256K1"}), _SECP256K1_ORDER
    ),
    # KMS has no DIGEST mode for Ed25519, so the signing input itself is sent.
    "EdDSA": _Spec("ED25519_SHA_512", None, frozenset({"ECC_NIST_EDWARDS25519"})),
}
# ES256 and ES256K both use this, and KMS accepts it for P-256 and secp256k1 keys alike,
# so it cannot catch a mix-up. It rejects every other key/algorithm mismatch itself.
_AMBIGUOUS_SIGNING_ALGORITHM = "ECDSA_SHA_256"
# KMS limit for MessageType=RAW.
_MAX_RAW_MESSAGE_BYTES = 4096

_NEEDS_CRYPTOGRAPHY = (
    "needs the cryptography package (signing with a KMSKey does not). "
    "Install it with: pip install 'pyjwt-aws-kms[verify]'"
)


class _ECDSASignature(univ.Sequence):
    """Ecdsa-Sig-Value (RFC 3279): SEQUENCE { r INTEGER, s INTEGER }."""

    componentType = namedtype.NamedTypes(
        namedtype.NamedType("r", univ.Integer()),
        namedtype.NamedType("s", univ.Integer()),
    )


def _der_to_raw_signature(der: bytes, order: int) -> bytes:
    """Convert a DER ECDSA signature, as KMS returns it, to the fixed-width
    ``r || s`` that JWS requires (RFC 7518, section 3.4).

    :raises ValueError: unless ``der`` is the canonical DER encoding of two
        integers in ``[1, order - 1]``.
    """
    width = (order.bit_length() + 7) // 8
    # Largest valid encoding: two INTEGERs of width + 1 bytes (with a leading zero),
    # each with a 2-byte header, inside a SEQUENCE with a header of at most 3 bytes.
    if len(der) > 2 * (width + 3) + 3:
        raise ValueError("ECDSA signature from KMS is too long")
    try:
        decoded, rest = der_decoder.decode(der, asn1Spec=_ECDSASignature())
    except PyAsn1Error as e:
        raise ValueError("ECDSA signature from KMS is not valid DER") from e
    # pyasn1 tolerates some non-canonical forms (long-form lengths, zero-padded
    # integers), so require the one DER encoding of what was decoded.
    if rest or der_encoder.encode(decoded) != der:
        raise ValueError("ECDSA signature from KMS is not canonical DER")
    r, s = int(decoded["r"]), int(decoded["s"])
    if not (0 < r < order and 0 < s < order):
        raise ValueError("ECDSA signature from KMS is out of range for the curve")
    return r.to_bytes(width, "big") + s.to_bytes(width, "big")


@functools.lru_cache(maxsize=64)
def _load_der_public_key(der: bytes) -> Any:
    """A KMS public key as a ``cryptography`` object, for verification only.

    Cached by the DER itself, so repeated verification doesn't parse it again and
    the result can't belong to any other key. Only called once a delegate exists,
    and PyJWT provides a delegate only if it could import ``cryptography``.
    """
    from cryptography.hazmat.primitives.serialization import load_der_public_key

    return load_der_public_key(der)


class KMSAlgorithm(Algorithm):
    """The JWT algorithm ``name``, signing with KMS when given a :class:`KMSKey`.

    Signing with a :class:`KMSKey` works the same way whether or not ``delegate``
    is given. Everything else is passed to ``delegate``, the PyJWT algorithm this
    one replaces: verifying with a :class:`KMSKey` (using its cached public key, so
    no KMS call is made per verification), and any operation on an ordinary key.
    Without a delegate (PyJWT has none unless ``cryptography`` is installed), those
    operations raise :class:`ImportError`.
    """

    def __init__(self, name: str, delegate: Algorithm | None = None) -> None:
        self._name = name
        self._spec = _SPECS[name]
        self._delegate = delegate
        self.signing_algorithm = self._spec.signing_algorithm

    def _require_delegate(self) -> Algorithm:
        if self._delegate is None:
            raise ImportError(
                f"{self._name} verification, or use with a key that isn't a KMSKey, "
                f"{_NEEDS_CRYPTOGRAPHY}"
            )
        return self._delegate

    def _checked_public_key(self, key: KMSKey) -> KMSPublicKey:
        """The KMS key's cached public key, whose metadata must allow this algorithm.

        The key usage must be ``SIGN_VERIFY`` (checked by :meth:`KMSKey.public_key`),
        and the key spec and allowed signing algorithms must match this algorithm,
        else :class:`jwt.InvalidKeyError`.
        """
        public_key = key.public_key()
        if public_key.key_spec not in self._spec.key_specs:
            raise InvalidKeyError(
                f"{key!r} has key spec {public_key.key_spec}, which cannot be used "
                f"for {self._name}"
            )
        if self.signing_algorithm not in public_key.signing_algorithms:
            raise InvalidKeyError(
                f"{key!r} does not allow the KMS signing algorithm "
                f"{self.signing_algorithm}"
            )
        return public_key

    @override
    def compute_hash_digest(self, bytestr: bytes) -> bytes:
        if self._spec.hash_name is None:
            raise NotImplementedError
        return hashlib.new(self._spec.hash_name, bytestr).digest()

    @override
    def prepare_key(self, key: Any) -> Any:
        if isinstance(key, KMSKey):
            return key
        return self._require_delegate().prepare_key(key)

    @override
    def check_key_length(self, key: Any) -> str | None:
        if isinstance(key, KMSKey):
            # KMS has no undersized keys (its RSA minimum is 2048 bits), so don't
            # fetch the public key, which signing may not have permission to do.
            return None
        return self._require_delegate().check_key_length(key)

    @override
    def sign(self, msg: bytes, key: Any) -> bytes:
        if not isinstance(key, KMSKey):
            return self._require_delegate().sign(msg, key)

        # Normally sign with whatever key_id names now, alias or not. When signing
        # depends on what was learnt about the key, sign with that very key, as an
        # alias may since have moved.
        key_id = key.key_id
        if (
            key.check_curve_on_sign
            and self.signing_algorithm == _AMBIGUOUS_SIGNING_ALGORITHM
        ):
            key_id = self._checked_public_key(key).key_arn

        if self._spec.hash_name is None:
            if len(msg) > _MAX_RAW_MESSAGE_BYTES:
                raise ValueError(
                    f"{self.signing_algorithm} can sign at most "
                    f"{_MAX_RAW_MESSAGE_BYTES} bytes in KMS; got {len(msg)}"
                )
            message, message_type = msg, "RAW"
        else:
            # Hash locally: no size limit, and the message never leaves the process.
            message, message_type = self.compute_hash_digest(msg), "DIGEST"

        response = key.client.sign(
            KeyId=key_id,
            Message=message,
            MessageType=message_type,  # type: ignore[arg-type]
            SigningAlgorithm=self.signing_algorithm,  # type: ignore[arg-type]
        )
        signature = response["Signature"]
        if self._spec.ec_order is not None:
            return _der_to_raw_signature(signature, self._spec.ec_order)
        return signature

    @override
    def verify(self, msg: bytes, key: Any, sig: bytes) -> bool:
        delegate = self._require_delegate()
        if not isinstance(key, KMSKey):
            return delegate.verify(msg, key, sig)
        der = self._checked_public_key(key).der
        try:
            # Also checks the key family and (for ECDSA) the curve.
            public_key = delegate.prepare_key(_load_der_public_key(der))
        except TypeError as e:
            # Delegates raise TypeError for a cryptography key of the wrong family.
            raise InvalidKeyError(
                f"{key!r} has the wrong key type for this algorithm"
            ) from e
        return delegate.verify(msg, public_key, sig)

    # Instance methods rather than static ones, so JWK import/export keeps working
    # for non-KMS keys through the registry (jwt.get_algorithm_by_name(...)).
    @override
    def to_jwk(self, key_obj: Any, as_dict: bool = False) -> Any:  # type: ignore[override]
        if isinstance(key_obj, KMSKey):
            raise NotImplementedError(
                "KMSAlgorithm does not support JWK export of a KMSKey; "
                "load key.public_key().der with cryptography and export that"
            )
        delegate = self._require_delegate()
        if as_dict:
            return delegate.to_jwk(key_obj, as_dict=True)
        return delegate.to_jwk(key_obj, as_dict=False)

    @override
    def from_jwk(self, jwk: Any) -> Any:  # type: ignore[override]
        return self._require_delegate().from_jwk(jwk)


def register_algorithms(jws: jwt.PyJWS | None = None) -> None:
    """Make PyJWT accept :class:`KMSKey` for the asymmetric algorithms.

    Registers over the standard names (RS256, ES256, ...). A name PyJWT already has
    is wrapped, and the wrapper falls back to the algorithm it replaced for non-KMS
    keys, so existing behaviour is kept. A name PyJWT lacks (it has no asymmetric
    algorithms without ``cryptography``) gets a KMS-only algorithm, but only if the
    name is enabled: on the global registry, every name; on a ``PyJWS``, the names
    passed in ``PyJWS(algorithms=[...])``. Algorithms PyJWT has but ``jws`` was
    created without, or that were unregistered, are not added back. Nothing else
    (HMAC, ``none``, ...) is touched.

    :param jws: A ``PyJWS`` instance to register on. Defaults to the global
        registry used by ``jwt.encode`` / ``jwt.decode``.
    """
    target = jws if jws is not None else jwt.api_jws._jws_global_obj
    registry = target._algorithms
    enabled = set(target.get_algorithms())
    for name in _SPECS:
        existing = registry.get(name)
        if existing is not None:
            if isinstance(existing, KMSAlgorithm):
                existing = existing._delegate
            # PyJWT has no public "replace"; unregister + register would leave a
            # moment in which the name is missing for other threads. Assigning the
            # dict entry is a single atomic step.
            registry[name] = KMSAlgorithm(name, existing)
        elif name in enabled or (jws is None and not has_crypto):
            target.register_algorithm(name, KMSAlgorithm(name))
