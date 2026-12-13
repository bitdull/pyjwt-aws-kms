"""Azure Key Vault and Managed HSM adapter."""
import hashlib
import re
from threading import Lock
from typing import Any
from urllib.parse import urlsplit

from jwt.exceptions import InvalidKeyError
from pyasn1.codec.der.encoder import encode
from pyasn1.type import univ

from ..provider import ProviderKey, ProviderPublicKey
from ..specs import ECDSA_WIDTHS, HASH_ALGORITHMS

_RSA = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512")
_CURVES = {
    "P-256": ("ES256", "1.2.840.10045.3.1.7"),
    "P-384": ("ES384", "1.3.132.0.34"),
    "P-521": ("ES512", "1.3.132.0.35"),
    "P-256K": ("ES256K", "1.3.132.0.10"),
}


def _sequence(*items: Any) -> univ.Sequence:
    seq = univ.Sequence()
    for index, item in enumerate(items):
        seq.setComponentByPosition(index, item)
    return seq


def _spki(algorithm: univ.Sequence, public: bytes) -> bytes:
    return encode(_sequence(algorithm, univ.BitString.fromOctetString(public)))


class AzureKmsKey(ProviderKey[ProviderPublicKey]):
    """Use a versioned or unversioned HTTPS key URL.

    Unversioned keys are resolved on first use and pinned for the instance lifetime.
    Explicitly versioned signing does not require permission to retrieve the key.
    """

    def __init__(
        self, key_id: str, credential: Any = None, *,
        crypto_client: Any = None, key_client: Any = None,
    ) -> None:
        super().__init__()
        url = urlsplit(key_id)
        match = re.fullmatch(r"/keys/([a-zA-Z0-9-]+)(?:/([0-9a-fA-F]{32}))?", url.path)
        if (
            url.scheme != "https" or not url.hostname or url.username
            or url.password or url.query or url.fragment or not match
        ):
            raise ValueError("An Azure key HTTPS URL is required")
        self._name, self._version = match.groups()
        self._vault_url = f"https://{url.netloc}"
        self._credential = credential
        self._crypto_client = crypto_client
        self._key_client = key_client
        self._resolution_lock = Lock()
        self._resolved_key: Any = None

    def _get_credential(self) -> Any:
        if self._credential is None:
            from azure.identity import DefaultAzureCredential  # type: ignore[import-not-found]

            self._credential = DefaultAzureCredential()
        return self._credential

    def _get_key_client(self) -> Any:
        if self._key_client is None:
            from azure.keyvault.keys import KeyClient  # type: ignore[import-not-found]

            self._key_client = KeyClient(self._vault_url, self._get_credential())
        return self._key_client

    def _get_resolved_key(self) -> Any:
        """Fetch once, pinning the returned version even for unversioned URLs."""
        with self._resolution_lock:
            if self._resolved_key is None:
                client = self._get_key_client()
                if self._version is None:
                    key = client.get_key(self._name)
                else:
                    key = client.get_key(self._name, self._version)

                prefix = f"{self._vault_url}/keys/{self._name}/"
                version = self._version or r"[0-9a-fA-F]{32}"
                if not isinstance(key.id, str) or not re.fullmatch(
                    re.escape(prefix) + version, key.id, re.IGNORECASE
                ):
                    raise InvalidKeyError("Azure returned an unexpected key identifier")
                self._resolved_key = key
            return self._resolved_key

    def _resolve_key_id(self) -> str:
        if self._version is not None:
            return f"{self._vault_url}/keys/{self._name}/{self._version}"
        return self._get_resolved_key().id

    def sign(self, message: bytes, algorithm: str) -> bytes:
        if algorithm not in _RSA and algorithm not in ECDSA_WIDTHS:
            raise InvalidKeyError("Unsupported Azure signing algorithm")
        resolved_id = self._resolve_key_id()
        if self._crypto_client is None:
            from azure.keyvault.keys.crypto import CryptographyClient  # type: ignore[import-not-found]

            self._crypto_client = CryptographyClient(
                resolved_id, self._get_credential()
            )
        elif self._version is None and (
            getattr(self._crypto_client, "key_id", None) != resolved_id
        ):
            raise InvalidKeyError("Cryptography client must use the resolved key version")
        hash_name = HASH_ALGORITHMS[algorithm]
        if hash_name is None:
            raise InvalidKeyError("Azure requires a digest for this algorithm")
        signature = bytes(self._crypto_client.sign(
            algorithm, hashlib.new(hash_name, message).digest()
        ).signature)
        if algorithm in ECDSA_WIDTHS and len(signature) != 2 * ECDSA_WIDTHS[algorithm]:
            raise ValueError("Malformed Azure ECDSA signature")
        return signature

    def _fetch_public_key(self) -> ProviderPublicKey:
        key = self._get_resolved_key().key
        if "verify" not in (key.key_ops or ()):
            raise InvalidKeyError("Azure key does not allow verification")
        if key.kty in ("RSA", "RSA-HSM"):
            n, e = int.from_bytes(key.n, "big"), int.from_bytes(key.e, "big")
            if n.bit_length() < 2048 or e < 3:
                raise InvalidKeyError("Invalid RSA public key")
            alg = _sequence(univ.ObjectIdentifier("1.2.840.113549.1.1.1"), univ.Null(""))
            der = _spki(alg, encode(_sequence(univ.Integer(n), univ.Integer(e))))
            return ProviderPublicKey(der, _RSA)
        if key.kty in ("EC", "EC-HSM") and key.crv in _CURVES:
            name, oid = _CURVES[key.crv]
            width = ECDSA_WIDTHS[name]
            if len(key.x) != width or len(key.y) != width:
                raise InvalidKeyError("Invalid EC coordinate width")
            alg = _sequence(
                univ.ObjectIdentifier("1.2.840.10045.2.1"), univ.ObjectIdentifier(oid)
            )
            return ProviderPublicKey(_spki(alg, b"\x04" + key.x + key.y), (name,))
        raise InvalidKeyError("Unsupported Azure key type")
