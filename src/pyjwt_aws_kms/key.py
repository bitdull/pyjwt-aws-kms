"""A reference to an asymmetric AWS KMS key, usable as a PyJWT key."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import boto3
from jwt.exceptions import InvalidKeyError

if TYPE_CHECKING:
    from mypy_boto3_kms import KMSClient

_SIGN_VERIFY = "SIGN_VERIFY"


@dataclass(frozen=True)
class KMSPublicKey:
    """A ``SIGN_VERIFY`` key's public half and metadata from ``kms:GetPublicKey``,
    kept together so the metadata of one key is never paired with another's key."""

    key_arn: str
    """The ARN of the concrete key, even if :class:`KMSKey` was given an alias."""
    der: bytes
    """The DER-encoded SubjectPublicKeyInfo."""
    key_spec: str | None
    signing_algorithms: tuple[str, ...]


class KMSKey:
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
        self._key_id = key_id
        self._check_curve_on_sign = check_curve_on_sign
        self._client = client
        self._lock = threading.Lock()
        self._public_key: KMSPublicKey | None = None
        self._loaded: Any = None  # _public_key loaded into cryptography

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

    def public_key(self) -> KMSPublicKey:
        """The key's public half and metadata, fetched once with
        ``kms:GetPublicKey`` and cached. Does not need ``cryptography``.

        :raises jwt.InvalidKeyError: if the KMS key's usage is not ``SIGN_VERIFY``.
            Such a response is not cached.
        """
        # One fetch, so every caller (and _loaded) sees the same key, even if an
        # alias moves while concurrent first calls are in flight.
        with self._lock:
            if self._public_key is None:
                response = self.client.get_public_key(KeyId=self.key_id)
                key_usage = response.get("KeyUsage")
                if key_usage != _SIGN_VERIFY:
                    raise InvalidKeyError(
                        f"{self!r} has key usage {key_usage}; JWTs need {_SIGN_VERIFY}"
                    )
                self._public_key = KMSPublicKey(
                    key_arn=response["KeyId"],
                    der=response["PublicKey"],
                    key_spec=response.get("KeySpec"),
                    signing_algorithms=tuple(response.get("SigningAlgorithms") or ()),
                )
            return self._public_key

    def _loaded_public_key(self) -> Any:
        """The public key as a ``cryptography`` object, for verification only."""
        public_key = self.public_key()
        if self._loaded is None:
            from cryptography.hazmat.primitives.serialization import (
                load_der_public_key,
            )

            # Derived from the one cached KMSPublicKey, so a race only repeats work.
            self._loaded = load_der_public_key(public_key.der)
        return self._loaded

    def signing_algorithms(self) -> tuple[str, ...]:
        """The KMS signing algorithms the key allows, as reported by
        ``kms:GetPublicKey`` (fetched once with the public key, then cached)."""
        return self.public_key().signing_algorithms

    def __repr__(self) -> str:
        return f"KMSKey(key_id={self.key_id!r})"
