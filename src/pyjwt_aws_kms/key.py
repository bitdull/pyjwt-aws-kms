"""A reference to an asymmetric AWS KMS key, usable as a PyJWT key."""

from __future__ import annotations

from typing import TYPE_CHECKING

import boto3
from cryptography.hazmat.primitives.serialization import load_der_public_key
from jwt.exceptions import InvalidKeyError

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.types import PublicKeyTypes
    from mypy_boto3_kms import KMSClient

_SIGN_VERIFY = "SIGN_VERIFY"


class KMSKey:
    """Identifies an asymmetric KMS key and the client used to reach it.

    Pass an instance as the ``key`` argument of ``jwt.encode`` / ``jwt.decode``.

    The public key is fetched from KMS once, then cached for the life of the
    instance: verification never consults KMS again. Disabling or deleting the KMS
    key, or changing its alias or permissions, does not stop an existing instance
    verifying tokens. Create a new instance to pick up such changes.

    :param key_id: A key ID, key ARN, alias name or alias ARN. Signing passes it
        to KMS on every call, so an alias is resolved afresh each time; prefer a key
        ARN so signing and verification always use the same key.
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
        self._key_id = key_id
        self._check_curve_on_sign = check_curve_on_sign
        self._client = client
        self._public_key: PublicKeyTypes | None = None
        self._signing_algorithms: tuple[str, ...] = ()

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def check_curve_on_sign(self) -> bool:
        return self._check_curve_on_sign

    @property
    def client(self) -> KMSClient:
        if self._client is None:
            self._client = boto3.client("kms")
        return self._client

    def public_key(self) -> PublicKeyTypes:
        """The key's public half, fetched once with ``kms:GetPublicKey`` and cached.

        :raises jwt.InvalidKeyError: if the KMS key's usage is not ``SIGN_VERIFY``.
        """
        if self._public_key is None:
            response = self.client.get_public_key(KeyId=self.key_id)
            key_usage = response.get("KeyUsage")
            if key_usage != _SIGN_VERIFY:
                raise InvalidKeyError(
                    f"{self!r} has key usage {key_usage}; JWTs need {_SIGN_VERIFY}"
                )
            public_key = load_der_public_key(response["PublicKey"])
            self._signing_algorithms = tuple(response.get("SigningAlgorithms") or ())
            self._public_key = public_key
        return self._public_key

    def signing_algorithms(self) -> tuple[str, ...]:
        """The KMS signing algorithms the key allows, as reported by
        ``kms:GetPublicKey`` (fetched once with the public key, then cached)."""
        self.public_key()
        return self._signing_algorithms

    def __repr__(self) -> str:
        return f"KMSKey(key_id={self.key_id!r})"
