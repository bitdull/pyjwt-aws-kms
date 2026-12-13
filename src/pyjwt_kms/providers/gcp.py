"""Google Cloud KMS adapter. Keys must be pinned to a version."""
import base64
import hashlib
import re
from typing import Any

from jwt.exceptions import InvalidKeyError

from ..encoding import _der_to_raw_signature
from ..provider import ProviderKey, ProviderPublicKey
from ..specs import ECDSA_WIDTHS, HASH_ALGORITHMS

_ALGORITHMS = {
    "RSA_SIGN_PKCS1_2048_SHA256": "RS256",
    "RSA_SIGN_PKCS1_3072_SHA256": "RS256",
    "RSA_SIGN_PKCS1_4096_SHA256": "RS256",
    "RSA_SIGN_PKCS1_4096_SHA512": "RS512",
    "RSA_SIGN_PSS_2048_SHA256": "PS256",
    "RSA_SIGN_PSS_3072_SHA256": "PS256",
    "RSA_SIGN_PSS_4096_SHA256": "PS256",
    "RSA_SIGN_PSS_4096_SHA512": "PS512",
    "EC_SIGN_P256_SHA256": "ES256",
    "EC_SIGN_P384_SHA384": "ES384",
    "EC_SIGN_SECP256K1_SHA256": "ES256K",
}


class GcpKmsKey(ProviderKey[ProviderPublicKey]):
    """A versioned key with automatic algorithm discovery by default.

    An explicit key_algorithm is trusted for signing and avoids public key retrieval.
    """

    def __init__(self, key_id: str, key_algorithm: str | None = None, client: Any = None) -> None:
        super().__init__()
        if not re.fullmatch(
            r"projects/[^/]+/locations/[^/]+/keyRings/[^/]+/cryptoKeys/[^/]+/cryptoKeyVersions/[0-9]+",
            key_id,
        ):
            raise ValueError("A complete Cloud KMS key version is required")
        if key_algorithm is not None and key_algorithm not in _ALGORITHMS:
            raise InvalidKeyError("Unsupported Cloud KMS algorithm")
        self._key_id = key_id
        self._algorithm = key_algorithm
        if client is None:
            from google.cloud import kms  # type: ignore[import-not-found]

            client = kms.KeyManagementServiceClient()
        self._client = client

    def sign(self, message: bytes, algorithm: str) -> bytes:
        allowed = (
            self.public_key().algorithms
            if self._algorithm is None
            else (_ALGORITHMS[self._algorithm],)
        )
        if algorithm not in allowed:
            raise InvalidKeyError("JWT algorithm does not match configured key algorithm")
        hash_name = HASH_ALGORITHMS[algorithm]
        if hash_name is None:
            raise InvalidKeyError("Cloud KMS requires a digest for this algorithm")
        response = self._client.asymmetric_sign(
            request={
                "name": self._key_id,
                "digest": {hash_name: hashlib.new(hash_name, message).digest()},
            }
        )
        signature = bytes(response.signature)
        if algorithm in ECDSA_WIDTHS:
            return _der_to_raw_signature(signature, ECDSA_WIDTHS[algorithm])
        return signature

    def _fetch_public_key(self) -> ProviderPublicKey:
        response = self._client.get_public_key(request={"name": self._key_id})
        actual = response.algorithm.name
        if actual not in _ALGORITHMS:
            raise InvalidKeyError("Unsupported Cloud KMS algorithm")
        if self._algorithm is not None and actual != self._algorithm:
            raise InvalidKeyError("Cloud KMS key algorithm does not match configuration")
        return ProviderPublicKey(
            base64.b64decode(
                "".join(response.pem.strip().splitlines()[1:-1]), validate=True
            ),
            (_ALGORITHMS[actual],),
        )
