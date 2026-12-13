"""Provider-neutral PyJWT algorithm integration."""
from __future__ import annotations

import hashlib
from typing import Any, override

import jwt
from jwt.algorithms import Algorithm, has_crypto
from jwt.exceptions import InvalidAlgorithmError, InvalidKeyError

from .provider import ProviderKey
from .specs import HASH_ALGORITHMS

_NEEDS_CRYPTOGRAPHY = (
    "Local cryptographic operations require cryptography. "
    "Install it with: pip install 'pyjwt-kms[verify]'"
)


class KmsAlgorithm(Algorithm):
    """The JWT algorithm ``name``, signing with KMS when given a :class:`ProviderKey`.

    Signing with a :class:`ProviderKey` is the same whether or not there is a
    ``delegate`` (the PyJWT algorithm this one replaces). Everything else goes to the
    delegate: verifying with a :class:`ProviderKey`'s cached public key, and any use of
    an ordinary key. PyJWT has no delegate to give unless ``cryptography`` is
    installed; without one, those operations raise :class:`ImportError`.
    """

    def __init__(self, name: str, delegate: Algorithm | None = None) -> None:
        self._name = name
        self._delegate = delegate

    def _require_delegate(self) -> Algorithm:
        if self._delegate is None:
            raise ImportError(_NEEDS_CRYPTOGRAPHY)
        return self._delegate

    @override
    def compute_hash_digest(self, bytestr: bytes) -> bytes:
        hash_name = HASH_ALGORITHMS[self._name]
        if hash_name is None:
            raise NotImplementedError
        return hashlib.new(hash_name, bytestr).digest()

    @override
    def prepare_key(self, key: Any) -> Any:
        if isinstance(key, ProviderKey):
            return key
        return self._require_delegate().prepare_key(key)

    @override
    def check_key_length(self, key: Any) -> str | None:
        if isinstance(key, ProviderKey):
            # KMS has no undersized keys (its RSA minimum is 2048 bits), so don't
            # fetch the public key, which signing may not have permission to do.
            return None
        return self._require_delegate().check_key_length(key)

    @override
    def sign(self, msg: bytes, key: Any) -> bytes:
        if not isinstance(key, ProviderKey):
            return self._require_delegate().sign(msg, key)

        return key.sign(msg, self._name)

    @override
    def verify(self, msg: bytes, key: Any, sig: bytes) -> bool:
        delegate = self._require_delegate()
        if not isinstance(key, ProviderKey):
            return delegate.verify(msg, key, sig)
        # The token's header picks the algorithm, so a mismatch with the key is the
        # token's fault: raise InvalidAlgorithmError (an InvalidTokenError), as PyJWT
        # does for an algorithm outside `algorithms`, so an application catching
        # InvalidTokenError rejects the token rather than failing. A bad key itself
        # (wrong usage, KMS errors) is still raised as such, from public_key().
        loaded = key.verification_key(self._name)
        try:
            # PyJWT checks the key family and, for ECDSA, the curve.
            public_key = delegate.prepare_key(loaded)
        except (TypeError, InvalidKeyError) as e:
            # PyJWT's RSA and EC algorithms raise TypeError for the wrong family,
            # and InvalidKeyError for the wrong curve.
            raise InvalidAlgorithmError(
                f"{key!r} has the wrong key type or curve for {self._name}"
            ) from e
        return delegate.verify(msg, public_key, sig)

    # Instance methods rather than static ones, so JWK import/export keeps working
    # for non-KMS keys through the registry (jwt.get_algorithm_by_name(...)).
    @override
    def to_jwk(self, key_obj: Any, as_dict: bool = False) -> Any:  # type: ignore[override]
        if isinstance(key_obj, ProviderKey):
            raise NotImplementedError(
                "KmsAlgorithm does not support JWK export of a ProviderKey; "
                "load key.public_key().der with cryptography and export that"
            )
        return self._require_delegate().to_jwk(key_obj, as_dict=as_dict)  # type: ignore[call-overload]

    @override
    def from_jwk(self, jwk: Any) -> Any:  # type: ignore[override]
        return self._require_delegate().from_jwk(jwk)


def register_kms_algorithms(jws: jwt.PyJWS | None = None) -> None:
    """Make PyJWT accept :class:`ProviderKey` for the asymmetric algorithms.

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
    for name in HASH_ALGORITHMS:
        existing = registry.get(name)
        if isinstance(existing, KmsAlgorithm):
            continue
        if existing is not None:
            # PyJWT has no public "replace", and unregister + register would leave
            # the name missing for a moment. Assigning the entry is one atomic step.
            registry[name] = KmsAlgorithm(name, existing)
        elif name in enabled or (jws is None and not has_crypto):
            target.register_algorithm(name, KmsAlgorithm(name))
