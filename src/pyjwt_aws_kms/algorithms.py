"""PyJWT algorithms that sign with AWS KMS.

Signing with a :class:`KMSKey`, including fetching its public key, needs only the
standard library and ``pyasn1``. Verification, and anything done with an ordinary
key, is handed to PyJWT's own algorithm, which exists only when ``cryptography`` is
installed.
"""

from __future__ import annotations

import hashlib
from typing import Any, NamedTuple, override

import jwt
from jwt.algorithms import Algorithm, has_crypto
from jwt.exceptions import InvalidKeyError
from pyasn1.codec.der import decoder as der_decoder
from pyasn1.codec.der import encoder as der_encoder
from pyasn1.error import PyAsn1Error
from pyasn1.type import namedtype, univ

from .key import KMSKey


class _Spec(NamedTuple):
    signing_algorithm: str  # KMS SigningAlgorithm
    hash_name: str | None  # hashlib name of the DIGEST sent to KMS; None: sent RAW
    signature_width: int | None = None  # ECDSA: bytes in each of r and s
    # Checked before signing, for the algorithms KMS can't tell apart.
    key_spec: str | None = None


_SPECS: dict[str, _Spec] = {
    "RS256": _Spec("RSASSA_PKCS1_V1_5_SHA_256", "sha256"),
    "RS384": _Spec("RSASSA_PKCS1_V1_5_SHA_384", "sha384"),
    "RS512": _Spec("RSASSA_PKCS1_V1_5_SHA_512", "sha512"),
    "PS256": _Spec("RSASSA_PSS_SHA_256", "sha256"),
    "PS384": _Spec("RSASSA_PSS_SHA_384", "sha384"),
    "PS512": _Spec("RSASSA_PSS_SHA_512", "sha512"),
    # KMS signs ECDSA_SHA_256 with P-256 and secp256k1 keys alike, so ES256 and
    # ES256K check the key spec themselves. KMS rejects every other mismatch.
    "ES256": _Spec("ECDSA_SHA_256", "sha256", 32, "ECC_NIST_P256"),
    "ES256K": _Spec("ECDSA_SHA_256", "sha256", 32, "ECC_SECG_P256K1"),
    "ES384": _Spec("ECDSA_SHA_384", "sha384", 48),
    "ES512": _Spec("ECDSA_SHA_512", "sha512", 66),
    # KMS has no DIGEST mode for Ed25519, so the signing input itself is sent.
    "EdDSA": _Spec("ED25519_SHA_512", None),
}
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


class KMSAlgorithm(Algorithm):
    """The JWT algorithm ``name``, signing with KMS when given a :class:`KMSKey`.

    Signing with a :class:`KMSKey` is the same whether or not there is a
    ``delegate`` (the PyJWT algorithm this one replaces). Everything else goes to the
    delegate: verifying with a :class:`KMSKey`'s cached public key, and any use of
    an ordinary key. PyJWT has no delegate to give unless ``cryptography`` is
    installed; without one, those operations raise :class:`ImportError`.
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

        key_id = key.key_id
        if self._spec.key_spec is not None and key.check_curve_on_sign:
            public_key = key.public_key()
            if public_key.key_spec != self._spec.key_spec:
                raise InvalidKeyError(
                    f"{key!r} has key spec {public_key.key_spec}; "
                    f"{self._name} needs {self._spec.key_spec}"
                )
            # Sign with the key just checked, not whatever an alias names now.
            key_id = public_key.key_arn

        if self._spec.hash_name is None:
            if len(msg) > _MAX_RAW_MESSAGE_BYTES:
                raise ValueError(
                    f"{self.signing_algorithm} can sign at most "
                    f"{_MAX_RAW_MESSAGE_BYTES} bytes in KMS; got {len(msg)}"
                )
            message, message_type = msg, "RAW"
        else:
            message, message_type = self.compute_hash_digest(msg), "DIGEST"

        response = key.client.sign(
            KeyId=key_id,
            Message=message,
            MessageType=message_type,  # type: ignore[arg-type]
            SigningAlgorithm=self.signing_algorithm,  # type: ignore[arg-type]
        )
        if self._spec.signature_width is not None:
            return _der_to_raw_signature(
                response["Signature"], self._spec.signature_width
            )
        return response["Signature"]

    @override
    def verify(self, msg: bytes, key: Any, sig: bytes) -> bool:
        delegate = self._require_delegate()
        if not isinstance(key, KMSKey):
            return delegate.verify(msg, key, sig)
        if self.signing_algorithm not in key.signing_algorithms():
            raise InvalidKeyError(
                f"{key!r} does not allow the KMS signing algorithm "
                f"{self.signing_algorithm}"
            )
        try:
            # PyJWT checks the key family and, for ECDSA, the curve.
            public_key = delegate.prepare_key(key._loaded_public_key())
        except TypeError as e:
            # PyJWT's RSA and EC algorithms raise TypeError for the wrong family.
            raise InvalidKeyError(
                f"{key!r} has the wrong key type for {self._name}"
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
        return self._require_delegate().to_jwk(key_obj, as_dict=as_dict)  # type: ignore[call-overload]

    @override
    def from_jwk(self, jwk: Any) -> Any:  # type: ignore[override]
        return self._require_delegate().from_jwk(jwk)


def register_algorithms(jws: jwt.PyJWS | None = None) -> None:
    """Make PyJWT accept :class:`KMSKey` for the asymmetric algorithms.

    A name PyJWT already has is wrapped, and the wrapper falls back to the
    algorithm it replaced for non-KMS keys. A name PyJWT lacks (it has no
    asymmetric algorithms without ``cryptography``) gets a KMS-only algorithm, but
    only where it is enabled: every name on the global registry, or the names given
    to ``PyJWS(algorithms=[...])``. Names a ``PyJWS`` was created without, or that
    were unregistered, are not added. Nothing else (HMAC, ``none``) is touched.

    :param jws: A ``PyJWS`` instance to register on. Defaults to the global
        registry used by ``jwt.encode`` / ``jwt.decode``.
    """
    target = jws if jws is not None else jwt.api_jws._jws_global_obj
    registry = target._algorithms
    enabled = set(target.get_algorithms())
    for name in _SPECS:
        existing = registry.get(name)
        if isinstance(existing, KMSAlgorithm):
            continue
        if existing is not None:
            # PyJWT has no public "replace", and unregister + register would leave
            # the name missing for a moment. Assigning the entry is one atomic step.
            registry[name] = KMSAlgorithm(name, existing)
        elif name in enabled or (jws is None and not has_crypto):
            target.register_algorithm(name, KMSAlgorithm(name))
