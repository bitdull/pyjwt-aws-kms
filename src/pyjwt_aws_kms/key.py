"""A reference to an asymmetric AWS KMS key, usable as a PyJWT key."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import TYPE_CHECKING

import boto3
from jwt.exceptions import InvalidKeyError

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.types import PublicKeyTypes
    from mypy_boto3_kms import KMSClient

_SIGN_VERIFY = "SIGN_VERIFY"

# Signing with a KMSKey never needs cryptography; verifying, or using an ordinary key, does.
_NEEDS_CRYPTOGRAPHY = (
    "this needs the cryptography package, which is not installed. "
    "Install it with: pip install 'pyjwt-aws-kms[verify]'"
)


@dataclass(frozen=True)
class PublicKeyInfo:
    """What ``kms:GetPublicKey`` returned for a key, kept together so that no
    caller can see the metadata of one key alongside the public key of another."""

    key_arn: str
    """The ARN of the concrete key, even if :class:`KMSKey` was given an alias."""
    der: bytes
    """The DER-encoded SubjectPublicKeyInfo."""
    key_spec: str | None
    key_usage: str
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
        self._info: PublicKeyInfo | None = None
        self._public_key: PublicKeyTypes | None = None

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

    def public_key_info(self) -> PublicKeyInfo:
        """The key's public half and metadata, fetched once with
        ``kms:GetPublicKey`` and cached. Does not need ``cryptography``.

        :raises jwt.InvalidKeyError: if the KMS key's usage is not ``SIGN_VERIFY``.
            Such a response is not cached.
        """
        # The lock makes the fetch happen once, so every caller sees the same key.
        with self._lock:
            if self._info is None:
                response = self.client.get_public_key(KeyId=self.key_id)
                key_usage = response.get("KeyUsage")
                if key_usage != _SIGN_VERIFY:
                    raise InvalidKeyError(
                        f"{self!r} has key usage {key_usage}; JWTs need {_SIGN_VERIFY}"
                    )
                self._info = PublicKeyInfo(
                    key_arn=response["KeyId"],
                    der=response["PublicKey"],
                    key_spec=response.get("KeySpec"),
                    key_usage=key_usage,
                    signing_algorithms=tuple(response.get("SigningAlgorithms") or ()),
                )
            return self._info

    def public_key(self) -> PublicKeyTypes:
        """The key's public half as a ``cryptography`` public key object
        (from :meth:`public_key_info`, so fetched once and cached).

        :raises ImportError: if ``cryptography`` is not installed.
        :raises jwt.InvalidKeyError: if the KMS key's usage is not ``SIGN_VERIFY``.
        """
        try:
            from cryptography.hazmat.primitives.serialization import (
                load_der_public_key,
            )
        except ImportError as e:
            raise ImportError(f"KMSKey.public_key(): {_NEEDS_CRYPTOGRAPHY}") from e
        info = self.public_key_info()
        if self._public_key is None:
            # Derived from the one cached PublicKeyInfo, so a race only repeats work.
            self._public_key = load_der_public_key(info.der)
        return self._public_key

    def signing_algorithms(self) -> tuple[str, ...]:
        """The KMS signing algorithms the key allows, as reported by
        ``kms:GetPublicKey`` (fetched once with the public key, then cached)."""
        return self.public_key_info().signing_algorithms

    def __repr__(self) -> str:
        return f"KMSKey(key_id={self.key_id!r})"
