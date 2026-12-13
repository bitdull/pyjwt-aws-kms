"""A reference to an asymmetric AWS KMS key, usable as a PyJWT key."""

from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass
from typing import TYPE_CHECKING, NamedTuple

from jwt.exceptions import InvalidKeyError

from ..encoding import _der_to_raw_signature
from ..provider import ProviderKey, ProviderPublicKey
from ..specs import ECDSA_WIDTHS, HASH_ALGORITHMS

if TYPE_CHECKING:
    from mypy_boto3_kms import KMSClient

_SIGN_VERIFY = "SIGN_VERIFY"


@dataclass(frozen=True)
class AwsPublicKey(ProviderPublicKey):
    """A ``SIGN_VERIFY`` key's public half and metadata from ``kms:GetPublicKey``,
    kept together so the metadata of one key is never paired with another's key."""

    key_arn: str
    """The ARN of the concrete key, even if :class:`AwsKmsKey` was given an alias."""
    key_spec: str | None
    signing_algorithms: tuple[str, ...]


class _Spec(NamedTuple):
    signing_algorithm: str  # KMS SigningAlgorithm
    # Checked before signing, for the algorithms KMS can't tell apart.
    key_spec: str | None = None


_SPECS: dict[str, _Spec] = {
    "RS256": _Spec("RSASSA_PKCS1_V1_5_SHA_256"),
    "RS384": _Spec("RSASSA_PKCS1_V1_5_SHA_384"),
    "RS512": _Spec("RSASSA_PKCS1_V1_5_SHA_512"),
    "PS256": _Spec("RSASSA_PSS_SHA_256"),
    "PS384": _Spec("RSASSA_PSS_SHA_384"),
    "PS512": _Spec("RSASSA_PSS_SHA_512"),
    # KMS signs ECDSA_SHA_256 with P-256 and secp256k1 keys alike, so ES256 and
    # ES256K check the key spec themselves. KMS rejects every other mismatch.
    "ES256": _Spec("ECDSA_SHA_256", "ECC_NIST_P256"),
    "ES256K": _Spec("ECDSA_SHA_256", "ECC_SECG_P256K1"),
    "ES384": _Spec("ECDSA_SHA_384"),
    "ES512": _Spec("ECDSA_SHA_512"),
    # KMS has no DIGEST mode for Ed25519, so the signing input itself is sent.
    "EdDSA": _Spec("ED25519_SHA_512"),
}
_EC_KEY_SPECS = {
    "ES256": "ECC_NIST_P256",
    "ES256K": "ECC_SECG_P256K1",
    "ES384": "ECC_NIST_P384",
    "ES512": "ECC_NIST_P521",
    "EdDSA": "ECC_NIST_EDWARDS25519",
}

# KMS limit for MessageType=RAW.
_MAX_RAW_MESSAGE_BYTES = 4096


class AwsKmsKey(ProviderKey[AwsPublicKey]):
    """Identifies an asymmetric KMS key and the client used to reach it.

    Pass an instance as the ``key`` argument of ``jwt.encode`` / ``jwt.decode``.

    The public key is fetched from KMS once, then cached for the life of the
    instance: verification never consults KMS again. Disabling or deleting the KMS
    key, or moving its alias, does not stop an existing instance verifying tokens.
    Create a new instance to pick up such changes.

    :param key_id: A key ID, key ARN, alias name or alias ARN. Most signing passes
        it to KMS unchanged, so an alias is resolved afresh on every call. Signing
        that depends on the cached key information (ES256/ES256K with the curve
        check) uses the cached key's ARN instead. Prefer a key ARN for a stable
        key identity.
    :param client: A boto3 KMS client. If omitted, one is created on first use
        with boto3's default configuration.
    :param check_curve_on_sign: Check the key's curve before signing with ES256 or
        ES256K, which KMS cannot tell apart. Needs ``kms:GetPublicKey`` (called once,
        then cached). Set to ``False`` to sign with only ``kms:Sign``, if you are sure
        the key matches the algorithm. Verification always checks the key.
    """

    def __init__(
        self,
        key_id: str,
        client: KMSClient | None = None,
        *,
        check_curve_on_sign: bool = True,
    ) -> None:
        super().__init__()
        self._key_id = key_id
        self._check_curve_on_sign = check_curve_on_sign
        self._client = client
        self._client_lock = threading.Lock()  # separate: public_key() needs client

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def check_curve_on_sign(self) -> bool:
        return self._check_curve_on_sign

    @property
    def client(self) -> KMSClient:
        if self._client is None:
            # boto3's default session is not thread-safe, so create one client once.
            with self._client_lock:
                if self._client is None:
                    import boto3

                    self._client = boto3.client("kms")
        return self._client

    def _fetch_public_key(self) -> AwsPublicKey:
        response = self.client.get_public_key(KeyId=self.key_id)
        key_usage = response.get("KeyUsage")
        if key_usage != _SIGN_VERIFY:
            raise InvalidKeyError(
                f"{self!r} has key usage {key_usage}; JWTs need {_SIGN_VERIFY}"
            )
        key_spec = response.get("KeySpec")
        native = tuple(response.get("SigningAlgorithms") or ())
        algorithms = []
        for name, spec in _SPECS.items():
            if spec.signing_algorithm not in native:
                continue
            if name in _EC_KEY_SPECS:
                if key_spec != _EC_KEY_SPECS[name]:
                    continue
            elif key_spec not in ("RSA_2048", "RSA_3072", "RSA_4096"):
                continue
            algorithms.append(name)
        return AwsPublicKey(
            der=response["PublicKey"],
            algorithms=tuple(algorithms),
            key_arn=response["KeyId"],
            key_spec=key_spec,
            signing_algorithms=native,
        )

    def signing_algorithms(self) -> tuple[str, ...]:
        """The KMS signing algorithms the key allows, as reported by
        ``kms:GetPublicKey`` (fetched once with the public key, then cached)."""
        return self.public_key().signing_algorithms

    def sign(self, message: bytes, algorithm: str) -> bytes:
        if algorithm not in _SPECS:
            raise InvalidKeyError("Unsupported AWS signing algorithm")
        spec = _SPECS[algorithm]
        key_id = self.key_id
        if spec.key_spec is not None and self.check_curve_on_sign:
            public_key = self.public_key()
            if public_key.key_spec != spec.key_spec:
                raise InvalidKeyError(
                    f"{self!r} has key spec {public_key.key_spec}; "
                    f"{algorithm} needs {spec.key_spec}"
                )
            # Sign with the key just checked, not whatever an alias names now.
            key_id = public_key.key_arn

        hash_name = HASH_ALGORITHMS[algorithm]
        if hash_name is None:
            if len(message) > _MAX_RAW_MESSAGE_BYTES:
                raise ValueError(
                    f"{spec.signing_algorithm} can sign at most "
                    f"{_MAX_RAW_MESSAGE_BYTES} bytes in KMS; got {len(message)}"
                )
            message_type = "RAW"
        else:
            message, message_type = hashlib.new(hash_name, message).digest(), "DIGEST"

        response = self.client.sign(
            KeyId=key_id,
            Message=message,
            MessageType=message_type,  # type: ignore[arg-type]
            SigningAlgorithm=spec.signing_algorithm,  # type: ignore[arg-type]
        )
        if algorithm in ECDSA_WIDTHS:
            return _der_to_raw_signature(response["Signature"], ECDSA_WIDTHS[algorithm])
        return response["Signature"]

    def __repr__(self) -> str:
        return f"AwsKmsKey(key_id={self.key_id!r})"
