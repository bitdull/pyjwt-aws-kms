"""A pure-Python stand-in for the KMS client, for tests that must not import
cryptography (the core installation).

It cannot sign: each key returns a canned signature, so tests check what the
library sends to KMS and what it does with the reply. Real signatures are checked
by test_kms.py (with cryptography) and test_local_kms.py (against KMS).
"""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError

ARN_PREFIX = "arn:aws:kms:eu-west-2:111122223333:"

_RSA_ALGORITHMS = [
    f"RSASSA_{scheme}_SHA_{bits}"
    for scheme in ("PSS", "PKCS1_V1_5")
    for bits in ("256", "384", "512")
]
# What KMS reports in SigningAlgorithms for each key spec.
SIGNING_ALGORITHMS = {
    "RSA_2048": _RSA_ALGORITHMS,
    "RSA_3072": _RSA_ALGORITHMS,
    "RSA_4096": _RSA_ALGORITHMS,
    "ECC_NIST_P256": ["ECDSA_SHA_256"],
    "ECC_NIST_P384": ["ECDSA_SHA_384"],
    "ECC_NIST_P521": ["ECDSA_SHA_512"],
    "ECC_SECG_P256K1": ["ECDSA_SHA_256"],
    "ECC_NIST_EDWARDS25519": ["ED25519_SHA_512", "ED25519_PH_SHA_512"],
}


class StubKMS:
    def __init__(self) -> None:
        self._keys: dict[str, dict[str, Any]] = {}
        self._key_specs: dict[str, str] = {}
        self._signatures: dict[str, bytes] = {}
        self._aliases: dict[str, str] = {}
        self.sign_calls: list[dict[str, Any]] = []
        self.get_public_key_calls = 0
        # Called at the start of each GetPublicKey, e.g. to widen a race.
        self.on_get_public_key = lambda: None

    def add_key(self, key_spec: str, signature: bytes = b"", **metadata: Any) -> str:
        """Add a key that "signs" by returning ``signature`` (default: its key ID).
        ``metadata`` overrides fields of the GetPublicKey response; ``None``
        removes the field."""
        key_id = f"key-{len(self._keys)}"
        response = {
            "KeyId": self.arn(key_id),
            # Never parsed without cryptography; just has to be distinctive.
            "PublicKey": f"public key of {key_id}".encode(),
            "KeySpec": key_spec,
            "KeyUsage": "SIGN_VERIFY",
            "SigningAlgorithms": SIGNING_ALGORITHMS[key_spec],
            **metadata,
        }
        self._keys[key_id] = {k: v for k, v in response.items() if v is not None}
        self._key_specs[key_id] = key_spec
        self._signatures[key_id] = signature or key_id.encode()
        return key_id

    def arn(self, key_id: str) -> str:
        return f"{ARN_PREFIX}key/{key_id}"

    def set_alias(self, alias: str, key_id: str) -> None:
        """Create the alias, or point it at another key (CreateAlias/UpdateAlias)."""
        self._aliases[alias] = key_id

    def _resolve(self, key_id: str) -> str:
        name = key_id.removeprefix(ARN_PREFIX)
        if name.startswith("alias/"):
            name = self._aliases.get(name, "")
        name = name.removeprefix("key/")
        if name not in self._keys:
            raise ClientError(
                {"Error": {"Code": "NotFoundException", "Message": key_id}}, "Sign"
            )
        return name

    def get_public_key(self, KeyId: str) -> dict[str, Any]:
        self.on_get_public_key()
        self.get_public_key_calls += 1
        return dict(self._keys[self._resolve(KeyId)])

    def sign(
        self, KeyId: str, Message: bytes, MessageType: str, SigningAlgorithm: str
    ) -> dict[str, Any]:
        key_id = self._resolve(KeyId)
        self.sign_calls.append(
            {
                "KeyId": KeyId,
                "Message": Message,
                "MessageType": MessageType,
                "Alg": SigningAlgorithm,
            }
        )
        # KMS refuses a signing algorithm the key doesn't support.
        if SigningAlgorithm not in SIGNING_ALGORITHMS[self._key_specs[key_id]]:
            raise ClientError(
                {"Error": {"Code": "InvalidKeyUsageException", "Message": "no"}},
                "Sign",
            )
        return {"KeyId": self.arn(key_id), "Signature": self._signatures[key_id]}
