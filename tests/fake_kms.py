"""A minimal in-process stand-in for the KMS client, backed by real keys.

moto does not implement MessageType=DIGEST and signs RSA-PSS with a non-JWS salt
length, so it cannot validate what this library sends. This fake follows KMS's
documented behaviour for the operations we use.
"""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

_HASHES = {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}
_MAX_RAW_BYTES = 4096

# Note that ECDSA_SHA_256 is valid for two different curves.
_ECDSA_CURVES: dict[str, tuple[type[ec.EllipticCurve], ...]] = {
    "ECDSA_SHA_256": (ec.SECP256R1, ec.SECP256K1),
    "ECDSA_SHA_384": (ec.SECP384R1,),
    "ECDSA_SHA_512": (ec.SECP521R1,),
}


def _key_accepts(key: Any, signing_algorithm: str) -> bool:
    if isinstance(key, rsa.RSAPrivateKey):
        return signing_algorithm.startswith("RSASSA_")
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return isinstance(key.curve, _ECDSA_CURVES.get(signing_algorithm, ()))
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return signing_algorithm == "ED25519_SHA_512"
    return False


def _signing_algorithms_for(key: Any) -> list[str]:
    if isinstance(key, rsa.RSAPrivateKey):
        return [
            f"RSASSA_{scheme}_SHA_{bits}"
            for scheme in ("PSS", "PKCS1_V1_5")
            for bits in ("256", "384", "512")
        ]
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return [
            a for a, curves in _ECDSA_CURVES.items() if isinstance(key.curve, curves)
        ]
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return ["ED25519_SHA_512"]
    raise AssertionError(f"unsupported key {key!r}")


class FakeKMS:
    def __init__(self) -> None:
        self._keys: dict[str, Any] = {}
        # Overrides of the GetPublicKey metadata, keyed by key ID.
        self._metadata: dict[str, dict[str, Any]] = {}
        self.sign_calls: list[dict[str, Any]] = []
        self.get_public_key_calls = 0

    def add_key(self, private_key: Any, **metadata: Any) -> str:
        """Add a key. ``metadata`` overrides fields of the GetPublicKey response,
        e.g. ``KeyUsage="ENCRYPT_DECRYPT"``; ``None`` removes the field."""
        key_id = f"key-{len(self._keys)}"
        self._keys[key_id] = private_key
        self._metadata[key_id] = metadata
        return key_id

    def get_public_key(self, KeyId: str) -> dict[str, Any]:
        self.get_public_key_calls += 1
        key = self._keys[KeyId]
        der = key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        response = {
            "KeyId": f"arn:aws:kms:eu-west-2:111122223333:key/{KeyId}",
            "PublicKey": der,
            "KeyUsage": "SIGN_VERIFY",
            "SigningAlgorithms": _signing_algorithms_for(key),
            **self._metadata[KeyId],
        }
        # An override of None means the field is absent from the response.
        return {k: v for k, v in response.items() if v is not None}

    def sign(
        self, KeyId: str, Message: bytes, MessageType: str, SigningAlgorithm: str
    ) -> dict[str, bytes]:
        self.sign_calls.append(
            {"Message": Message, "MessageType": MessageType, "Alg": SigningAlgorithm}
        )
        key = self._keys[KeyId]
        if not _key_accepts(key, SigningAlgorithm):
            raise ClientError(
                {
                    "Error": {
                        "Code": "InvalidKeyUsageException",
                        "Message": f"{SigningAlgorithm} does not match the key spec",
                    }
                },
                "Sign",
            )

        if SigningAlgorithm == "ED25519_SHA_512":
            assert isinstance(key, ed25519.Ed25519PrivateKey)
            assert MessageType == "RAW", "KMS has no DIGEST mode for Ed25519"
            assert len(Message) <= _MAX_RAW_BYTES
            return {"Signature": key.sign(Message)}

        hash_cls = _HASHES[SigningAlgorithm.rsplit("_", 1)[1]]
        hash_alg = hash_cls()
        if MessageType == "DIGEST":
            assert len(Message) == hash_alg.digest_size, "digest has the wrong length"
            signing_hash: Any = Prehashed(hash_alg)
        else:
            assert len(Message) <= _MAX_RAW_BYTES
            signing_hash = hash_alg

        if SigningAlgorithm.startswith("RSASSA_PKCS1_V1_5"):
            assert isinstance(key, rsa.RSAPrivateKey)
            return {"Signature": key.sign(Message, padding.PKCS1v15(), signing_hash)}
        if SigningAlgorithm.startswith("RSASSA_PSS"):
            assert isinstance(key, rsa.RSAPrivateKey)
            pss = padding.PSS(
                mgf=padding.MGF1(hash_alg), salt_length=hash_alg.digest_size
            )
            return {"Signature": key.sign(Message, pss, signing_hash)}
        if SigningAlgorithm.startswith("ECDSA"):
            assert isinstance(key, ec.EllipticCurvePrivateKey)
            return {"Signature": key.sign(Message, ec.ECDSA(signing_hash))}
        raise AssertionError(f"unsupported signing algorithm {SigningAlgorithm}")
