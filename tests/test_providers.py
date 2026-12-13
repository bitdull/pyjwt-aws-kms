import hashlib
from types import SimpleNamespace
from unittest.mock import Mock

import jwt
import pytest

from pyjwt_kms import register_kms_algorithms
from pyjwt_kms.providers.azure import AzureKmsKey
from pyjwt_kms.providers.gcp import GcpKmsKey

GCP_ID = "projects/p/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"
AZURE_ID = "https://example.vault.azure.net/keys/k/" + "1" * 32


def test_gcp_signing():
    client = Mock()
    client.asymmetric_sign.return_value.signature = b"signature"
    key = GcpKmsKey(GCP_ID, "RSA_SIGN_PKCS1_2048_SHA256", client)
    register_kms_algorithms()
    token = jwt.encode({"sub": "x"}, key, algorithm="RS256")
    message = token.rsplit(".", 1)[0].encode()
    client.asymmetric_sign.assert_called_once_with(
        request={"name": GCP_ID, "digest": {"sha256": hashlib.sha256(message).digest()}}
    )
    client.get_public_key.assert_not_called()
    with pytest.raises(jwt.InvalidKeyError):
        jwt.encode({"sub": "x"}, key, algorithm="PS256")


def test_azure_signing():
    client = Mock()
    client.sign.return_value.signature = b"\x01" * 96
    key = AzureKmsKey(AZURE_ID, crypto_client=client)
    register_kms_algorithms()
    token = jwt.encode({"sub": "x"}, key, algorithm="ES384")
    message = token.rsplit(".", 1)[0].encode()
    client.sign.assert_called_once_with("ES384", hashlib.sha384(message).digest())
    with pytest.raises(jwt.InvalidKeyError):
        jwt.encode({"sub": "x"}, key, algorithm="EdDSA")


@pytest.mark.verify
@pytest.mark.parametrize("configured", [None, "EC_SIGN_P384_SHA384"])
def test_gcp_local_verification(configured):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    private = ec.generate_private_key(ec.SECP384R1())
    client = Mock()
    client.get_public_key.return_value = SimpleNamespace(
        algorithm=SimpleNamespace(name="EC_SIGN_P384_SHA384"),
        pem=private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode(),
    )
    client.asymmetric_sign.side_effect = lambda request: SimpleNamespace(
        signature=private.sign(
            request["digest"]["sha384"], ec.ECDSA(utils.Prehashed(hashes.SHA384()))
        )
    )
    key = GcpKmsKey(GCP_ID, configured, client)
    register_kms_algorithms()
    token = jwt.encode({"sub": "x"}, key, algorithm="ES384")
    for _ in range(2):
        assert jwt.decode(token, key, algorithms=["ES384"]) == {"sub": "x"}
    client.get_public_key.assert_called_once()


def test_gcp_discovers_algorithm_once():
    client = Mock()
    client.get_public_key.return_value = SimpleNamespace(
        algorithm=SimpleNamespace(name="RSA_SIGN_PKCS1_2048_SHA256"),
        pem="-----BEGIN PUBLIC KEY-----\nYWJj\n-----END PUBLIC KEY-----",
    )
    client.asymmetric_sign.return_value.signature = b"signature"
    key = GcpKmsKey(GCP_ID, client=client)
    assert key.sign(b"message", "RS256") == b"signature"
    assert key.sign(b"another message", "RS256") == b"signature"
    with pytest.raises(jwt.InvalidKeyError):
        key.sign(b"message", "PS256")
    client.get_public_key.assert_called_once_with(request={"name": GCP_ID})
    assert client.asymmetric_sign.call_count == 2


def test_gcp_explicit_configuration_checked_when_fetching_public_key():
    client = Mock()
    client.get_public_key.return_value.algorithm.name = "RSA_SIGN_PSS_2048_SHA256"
    key = GcpKmsKey(GCP_ID, "RSA_SIGN_PKCS1_2048_SHA256", client)
    with pytest.raises(jwt.InvalidKeyError, match="does not match configuration"):
        key.public_key()


def test_azure_unversioned_key_pins_first_version():
    key_client = Mock()
    crypto_client = Mock(key_id=AZURE_ID)
    crypto_client.sign.return_value.signature = b"\x01" * 96
    public = SimpleNamespace(
        key_ops=["verify"], kty="EC", crv="P-384",
        x=b"\x01" * 48, y=b"\x02" * 48,
    )
    key_client.get_key.return_value = SimpleNamespace(id=AZURE_ID, key=public)
    key = AzureKmsKey(
        AZURE_ID.rsplit("/", 1)[0],
        key_client=key_client,
        crypto_client=crypto_client,
    )
    key.sign(b"message", "ES384")
    key_client.get_key.return_value = SimpleNamespace(
        id=AZURE_ID.rsplit("/", 1)[0] + "/" + "2" * 32,
        key=public,
    )
    key.sign(b"message", "ES384")
    assert key.public_key().algorithms == ("ES384",)
    key_client.get_key.assert_called_once_with("k")
    assert crypto_client.sign.call_count == 2


def test_azure_versioned_signing_does_not_fetch_metadata():
    key_client = Mock()
    crypto_client = Mock()
    crypto_client.sign.return_value.signature = b"\x01" * 96
    key = AzureKmsKey(
        AZURE_ID, key_client=key_client, crypto_client=crypto_client
    )
    key.sign(b"message", "ES384")
    key_client.get_key.assert_not_called()


@pytest.mark.parametrize("key_id", [AZURE_ID, AZURE_ID.rsplit("/", 1)[0]])
def test_azure_rejects_unexpected_key_identifier(key_id):
    key_client = Mock()
    key_client.get_key.return_value.id = AZURE_ID.replace("/keys/k/", "/keys/other/")
    key = AzureKmsKey(key_id, key_client=key_client)
    with pytest.raises(jwt.InvalidKeyError, match="unexpected key identifier"):
        key.public_key()


# Independent cryptographic fixtures: only the SDK boundary is mocked.
GCP_CASES = [
    ("RS256", "RSA_SIGN_PKCS1_2048_SHA256"),
    ("RS512", "RSA_SIGN_PKCS1_4096_SHA512"),
    ("PS256", "RSA_SIGN_PSS_2048_SHA256"),
    ("PS512", "RSA_SIGN_PSS_4096_SHA512"),
    ("ES256", "EC_SIGN_P256_SHA256"),
    ("ES256K", "EC_SIGN_SECP256K1_SHA256"),
    ("ES384", "EC_SIGN_P384_SHA384"),
]
AZURE_CASES = [
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
    "ES256", "ES256K", "ES384", "ES512",
]


@pytest.fixture(scope="module")
def private_keys():
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    return {
        "RSA": rsa.generate_private_key(public_exponent=65537, key_size=2048),
        "RSA4096": rsa.generate_private_key(public_exponent=65537, key_size=4096),
        "ES256": ec.generate_private_key(ec.SECP256R1()),
        "ES256K": ec.generate_private_key(ec.SECP256K1()),
        "ES384": ec.generate_private_key(ec.SECP384R1()),
        "ES512": ec.generate_private_key(ec.SECP521R1()),
    }


def _hash(alg):
    from cryptography.hazmat.primitives import hashes

    return {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}[
        alg.removesuffix("K")[-3:]
    ]()


def _sign_digest(private, alg, digest, *, raw=False):
    from cryptography.hazmat.primitives.asymmetric import ec, padding, utils

    h = _hash(alg)
    if alg.startswith("ES"):
        signature = private.sign(digest, ec.ECDSA(utils.Prehashed(h)))
        if raw:
            r, s = utils.decode_dss_signature(signature)
            width = (private.curve.key_size + 7) // 8
            return r.to_bytes(width, "big") + s.to_bytes(width, "big")
        return signature
    pad = (
        padding.PSS(mgf=padding.MGF1(h), salt_length=h.digest_size)
        if alg.startswith("PS") else padding.PKCS1v15()
    )
    return private.sign(digest, pad, utils.Prehashed(h))


def _assert_round_trip(key, private, alg):
    from jwt.utils import base64url_decode, base64url_encode

    register_kms_algorithms()
    token = jwt.encode({"sub": "test"}, key, algorithm=alg)
    assert jwt.decode(token, private.public_key(), algorithms=[alg]) == {"sub": "test"}
    for _ in range(2):
        assert jwt.decode(token, key, algorithms=[alg]) == {"sub": "test"}
    head, body, signature = token.split(".")
    bad = bytearray(base64url_decode(signature.encode()))
    bad[-1] ^= 1
    tampered = ".".join((head, body, base64url_encode(bytes(bad)).decode()))
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(tampered, key, algorithms=[alg])
    return token


@pytest.mark.verify
@pytest.mark.parametrize(("alg", "cloud_alg"), GCP_CASES)
def test_gcp_algorithm_round_trip(private_keys, alg, cloud_alg):
    from cryptography.hazmat.primitives import serialization

    private = private_keys[alg if alg.startswith("ES") else (
        "RSA4096" if "4096" in cloud_alg else "RSA"
    )]
    client = Mock()
    client.get_public_key.return_value = SimpleNamespace(
        algorithm=SimpleNamespace(name=cloud_alg),
        pem=private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode(),
    )

    def sign(request):
        return SimpleNamespace(
            signature=_sign_digest(private, alg, request["digest"][_hash(alg).name])
        )

    client.asymmetric_sign.side_effect = sign
    key = GcpKmsKey(GCP_ID, client=client)
    token = _assert_round_trip(key, private, alg)
    message = token.rsplit(".", 1)[0].encode()
    name = _hash(alg).name
    client.asymmetric_sign.assert_called_once_with(
        request={"name": GCP_ID, "digest": {name: hashlib.new(name, message).digest()}}
    )
    client.get_public_key.assert_called_once_with(request={"name": GCP_ID})


def _uint(value, width=None):
    return value.to_bytes(width or (value.bit_length() + 7) // 8, "big")


@pytest.mark.verify
@pytest.mark.parametrize("alg", AZURE_CASES)
def test_azure_algorithm_round_trip(private_keys, alg):
    private = private_keys[alg if alg.startswith("ES") else "RSA"]
    numbers = private.public_key().public_numbers()
    if alg.startswith("ES"):
        curve = {"ES256": "P-256", "ES256K": "P-256K", "ES384": "P-384", "ES512": "P-521"}
        width = (private.curve.key_size + 7) // 8
        public = SimpleNamespace(
            kty="EC", crv=curve[alg], key_ops=["verify"],
            x=_uint(numbers.x, width), y=_uint(numbers.y, width),
        )
    else:
        public = SimpleNamespace(
            kty="RSA", key_ops=["verify"], n=_uint(numbers.n), e=_uint(numbers.e),
        )
    client = Mock()
    key_client = Mock()
    key_client.get_key.return_value = SimpleNamespace(id=AZURE_ID, key=public)

    def sign(algorithm, digest):
        assert algorithm == alg
        return SimpleNamespace(signature=_sign_digest(private, alg, digest, raw=True))

    client.sign.side_effect = sign
    key = AzureKmsKey(AZURE_ID, crypto_client=client, key_client=key_client)
    token = _assert_round_trip(key, private, alg)
    message = token.rsplit(".", 1)[0].encode()
    client.sign.assert_called_once_with(alg, hashlib.new(_hash(alg).name, message).digest())
    key_client.get_key.assert_called_once_with("k", "1" * 32)


@pytest.mark.parametrize("provider", ["gcp", "azure"])
def test_provider_signing_error_propagates(provider):
    client = Mock()
    error = RuntimeError("service unavailable")
    if provider == "gcp":
        client.asymmetric_sign.side_effect = error
        key = GcpKmsKey(GCP_ID, "RSA_SIGN_PKCS1_2048_SHA256", client)
    else:
        client.sign.side_effect = error
        key = AzureKmsKey(AZURE_ID, crypto_client=client)
    with pytest.raises(RuntimeError) as caught:
        key.sign(b"message", "RS256")
    assert caught.value is error


def test_azure_rejects_malformed_signature():
    client = Mock()
    client.sign.return_value.signature = b"invalid"
    key = AzureKmsKey(AZURE_ID, crypto_client=client)
    with pytest.raises(ValueError, match="Malformed Azure ECDSA"):
        key.sign(b"message", "ES384")


def test_azure_rejects_key_without_verify_permission():
    client = Mock()
    client.get_key.return_value = SimpleNamespace(
        id=AZURE_ID, key=SimpleNamespace(key_ops=["sign"]),
    )
    with pytest.raises(jwt.InvalidKeyError, match="does not allow verification"):
        AzureKmsKey(AZURE_ID, key_client=client).public_key()
