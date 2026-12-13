"""Shared provider contract, public key caching and local verification."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from threading import Lock
from typing import Any

from jwt.exceptions import InvalidAlgorithmError


@dataclass(frozen=True)
class ProviderPublicKey:
    der: bytes
    algorithms: tuple[str, ...]


class ProviderKey[PublicKeyT: ProviderPublicKey](ABC):
    """Remote asymmetric signing key with an immutable, lifetime public key cache."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._public: PublicKeyT | None = None
        self._loaded: Any = None

    @abstractmethod
    def sign(self, message: bytes, algorithm: str) -> bytes:
        """Sign the JWS signing input and return a JWS-format signature."""

    @abstractmethod
    def _fetch_public_key(self) -> PublicKeyT:
        """Retrieve public key material and supported JWT algorithms."""

    def public_key(self) -> PublicKeyT:
        public = self._public
        if public is not None:
            return public
        with self._lock:
            if self._public is None:
                self._public = self._fetch_public_key()
            return self._public

    def _loaded_public_key(self) -> Any:
        public = self.public_key()
        if self._loaded is None:
            with self._lock:
                if self._loaded is None:
                    from cryptography.hazmat.primitives.serialization import (
                        load_der_public_key,
                    )

                    self._loaded = load_der_public_key(public.der)
        return self._loaded

    def verification_key(self, algorithm: str) -> Any:
        if algorithm not in self.public_key().algorithms:
            raise InvalidAlgorithmError(f"Key does not support JWT algorithm {algorithm}")
        return self._loaded_public_key()
