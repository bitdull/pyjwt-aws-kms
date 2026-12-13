"""Functional tests against a running Local KMS (the keys are seeded into its image).

Start Local KMS before running these tests. Override the endpoint with LOCAL_KMS_ENDPOINT.
The tests are skipped when nothing is listening, unless REQUIRE_KMS=true (as in
CI), which makes them fail instead.

Set REAL_KMS=true to run the same tests against real AWS KMS instead (region from
AWS_REGION / AWS_DEFAULT_REGION, default eu-west-2; credentials from the usual boto3
chain). The aliases below must exist there. Needs kms:DescribeKey, kms:GetPublicKey
and kms:Sign on them.

Every signature is checked by KMS's own Verify API, which needs no cryptography,
so the core installation is tested against an independent verifier. Tests marked
``verify`` also check tokens through this library (cached KMS public key) and with
a plain ``cryptography`` public key. Either way, a wrong signature encoding (DER
vs r||s, PSS salt length, ...) can't pass by agreeing with itself.
"""

from __future__ import annotations

import os
import uuid

import boto3
import jwt
import pytest
from botocore.config import Config
from botocore.exceptions import (
    ClientError,
    EndpointConnectionError,
    NoCredentialsError,
)
from pyasn1.codec.der import encoder
from pyasn1.type import univ

from pyjwt_kms import register_kms_algorithms
from pyjwt_kms.providers.aws import AwsKmsKey

pytestmark = pytest.mark.integration

REAL_KMS = os.environ.get("REAL_KMS", "").lower() in ("1", "true", "yes")
REQUIRE_KMS = os.environ.get("REQUIRE_KMS", "").lower() in ("1", "true", "yes")
ENDPOINT = os.environ.get("LOCAL_KMS_ENDPOINT", "http://localhost:8080")
REGION = (
    os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "eu-west-2"
)

real_kms_only = pytest.mark.skipif(
    not REAL_KMS,
    reason="Local KMS 4.0.0-rc.2 does not enforce the curve for ECDSA algorithms",
)
local_kms_only = pytest.mark.skipif(
    REAL_KMS, reason="creates keys, which can't be deleted at once in real KMS"
)

# JWT alg -> seeded alias
CASES = {
    "RS256": "alias/seed_rsa_2048_sign_verify",
    "RS384": "alias/seed_rsa_3072_sign_verify",
    "RS512": "alias/seed_rsa_4096_sign_verify",
    "PS256": "alias/seed_rsa_2048_sign_verify",
    "PS384": "alias/seed_rsa_3072_sign_verify",
    "PS512": "alias/seed_rsa_4096_sign_verify",
    "ES256": "alias/seed_ecc_nist_p256_sign_verify",
    "ES384": "alias/seed_ecc_nist_p384_sign_verify",
    "ES512": "alias/seed_ecc_nist_p521_sign_verify",
    "ES256K": "alias/seed_ecc_secg_p256k1_sign_verify",
    "EdDSA": "alias/seed_ecc_nist_edwards25519_sign_verify",
}


@pytest.fixture(scope="module")
def client():
    config = Config(retries={"max_attempts": 1}, connect_timeout=5)
    if REAL_KMS:
        # Real AWS: standard credential chain (env vars, profile, SSO, ...).
        kms = boto3.client("kms", region_name=REGION, config=config)
    else:
        kms = boto3.client(
            "kms",
            endpoint_url=ENDPOINT,
            region_name=REGION,
            aws_access_key_id="local",
            aws_secret_access_key="local",
            config=config,
        )
    unavailable = pytest.fail if REQUIRE_KMS else pytest.skip
    try:
        kms.describe_key(KeyId=CASES["ES256"])
    except EndpointConnectionError:
        unavailable(f"Local KMS not reachable at {ENDPOINT}")
    except NoCredentialsError:
        unavailable("REAL_KMS set but no AWS credentials were found")
    return kms


@pytest.fixture(autouse=True)
def _registered():
    register_kms_algorithms()


SIGNING_ALGORITHMS = {
    "RS256": "RSASSA_PKCS1_V1_5_SHA_256",
    "RS384": "RSASSA_PKCS1_V1_5_SHA_384",
    "RS512": "RSASSA_PKCS1_V1_5_SHA_512",
    "PS256": "RSASSA_PSS_SHA_256",
    "PS384": "RSASSA_PSS_SHA_384",
    "PS512": "RSASSA_PSS_SHA_512",
    "ES256": "ECDSA_SHA_256",
    "ES384": "ECDSA_SHA_384",
    "ES512": "ECDSA_SHA_512",
    "ES256K": "ECDSA_SHA_256",
    "EdDSA": "ED25519_SHA_512",
}


def kms_verifies(client, key_id: str, alg: str, token: str) -> bool:
    """Whether KMS's Verify API accepts the token's signature."""
    signing_input, signature_b64 = token.rsplit(".", 1)
    signature = jwt.utils.base64url_decode(signature_b64)
    if alg.startswith("ES"):
        # KMS expects DER; JWS has fixed-width r || s.
        half = len(signature) // 2
        der = univ.Sequence()
        der.setComponentByPosition(0, univ.Integer(int.from_bytes(signature[:half])))
        der.setComponentByPosition(1, univ.Integer(int.from_bytes(signature[half:])))
        signature = encoder.encode(der)
    try:
        return client.verify(
            KeyId=key_id,
            # RAW, so KMS hashes the signing input itself.
            Message=signing_input.encode(),
            MessageType="RAW",
            Signature=signature,
            SigningAlgorithm=SIGNING_ALGORITHMS[alg],
        )["SignatureValid"]
    except ClientError as e:
        if e.response["Error"]["Code"] == "KMSInvalidSignatureException":
            return False
        raise


@pytest.mark.parametrize("alg", CASES)
def test_signature_accepted_by_kms_verify(client, alg):
    token = jwt.encode(
        {"sub": "functional-test"}, AwsKmsKey(CASES[alg], client), algorithm=alg
    )
    assert kms_verifies(client, CASES[alg], alg, token)
    # And the check is meaningful: a different message is rejected.
    header, _, signature = token.split(".")
    other = jwt.utils.base64url_encode(b'{"sub":"other"}').decode()
    assert not kms_verifies(client, CASES[alg], alg, f"{header}.{other}.{signature}")


@pytest.mark.verify
@pytest.mark.parametrize("alg", CASES)
def test_sign_and_verify(client, alg):
    from cryptography.hazmat.primitives.serialization import load_der_public_key

    key = AwsKmsKey(CASES[alg], client)
    payload = {"sub": "functional-test", "alg": alg}

    token = jwt.encode(payload, key, algorithm=alg)

    # Through the library: public key fetched from KMS and cached.
    assert jwt.decode(token, key, algorithms=[alg]) == payload

    # Independently: a plain cryptography key, no KMS wrapper involved.
    public = load_der_public_key(client.get_public_key(KeyId=CASES[alg])["PublicKey"])
    assert jwt.decode(token, public, algorithms=[alg]) == payload  # type: ignore[arg-type]


@pytest.mark.verify
@pytest.mark.parametrize("alg", [a for a in CASES if a != "EdDSA"])
def test_large_payload_is_signed_via_digest(client, alg):
    """Over KMS's 4096-byte RAW limit, so only works because we send a digest."""
    key = AwsKmsKey(CASES[alg], client)
    payload = {"blob": "x" * 10_000}
    token = jwt.encode(payload, key, algorithm=alg)
    assert jwt.decode(token, key, algorithms=[alg]) == payload


def test_eddsa_oversize_payload_rejected(client):
    key = AwsKmsKey(CASES["EdDSA"], client)
    with pytest.raises(ValueError, match="at most 4096"):
        jwt.encode({"blob": "x" * 10_000}, key, algorithm="EdDSA")


@pytest.mark.parametrize(
    ("alg", "key_alg"),
    [("ES256", "ES256K"), ("ES256K", "ES256")],
)
def test_es256_and_es256k_mix_up_rejected_before_signing(client, alg, key_alg):
    key = AwsKmsKey(CASES[key_alg], client)
    with pytest.raises(jwt.InvalidKeyError):
        jwt.encode({"sub": "x"}, key, algorithm=alg)


@pytest.mark.parametrize(
    ("alg", "key_alg"),
    [
        pytest.param("ES256", "ES384", marks=real_kms_only),
        pytest.param("ES256", "ES512", marks=real_kms_only),
        pytest.param("ES256K", "ES512", marks=real_kms_only),
        pytest.param("ES384", "ES256", marks=real_kms_only),
        pytest.param("ES384", "ES256K", marks=real_kms_only),
        pytest.param("ES512", "ES256", marks=real_kms_only),
        ("RS256", "ES256"),
        ("PS256", "ES256"),
        ("EdDSA", "RS256"),
    ],
)
def test_other_mismatches_are_rejected_by_kms(client, alg, key_alg):
    """With the curve check off, KMS itself must refuse to sign."""
    key = AwsKmsKey(CASES[key_alg], client, check_curve_on_sign=False)
    with pytest.raises(ClientError):
        jwt.encode({"sub": "x"}, key, algorithm=alg)


@pytest.mark.verify
def test_tampered_token_rejected(client):
    key = AwsKmsKey(CASES["ES256"], client)
    token = jwt.encode({"sub": "x"}, key, algorithm="ES256")
    header, _, signature = token.split(".")
    forged = jwt.utils.base64url_encode(b'{"sub":"evil"}').decode()
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(f"{header}.{forged}.{signature}", key, algorithms=["ES256"])


@pytest.mark.verify
def test_key_resolved_by_alias_and_by_key_id_agree(client):
    alias = CASES["ES256"]
    key_id = client.describe_key(KeyId=alias)["KeyMetadata"]["KeyId"]
    token = jwt.encode({"sub": "x"}, AwsKmsKey(alias, client), algorithm="ES256")
    assert jwt.decode(token, AwsKmsKey(key_id, client), algorithms=["ES256"]) == {
        "sub": "x"
    }


@pytest.mark.verify
@pytest.mark.parametrize(
    ("alg", "alias"),
    [
        ("RS256", "alias/seed_rsa_2048_encrypt_decrypt"),
        ("ES256", "alias/seed_ecc_nist_p256_key_agreement"),
    ],
)
def test_key_without_sign_verify_usage_rejected(client, alg, alias):
    try:
        client.describe_key(KeyId=alias)
    except ClientError as e:
        if e.response["Error"]["Code"] == "NotFoundException":
            pytest.skip(f"{alias} does not exist")
        raise
    token = jwt.encode({"sub": "x"}, AwsKmsKey(CASES[alg], client), algorithm=alg)
    with pytest.raises(jwt.InvalidKeyError, match="SIGN_VERIFY"):
        jwt.decode(token, AwsKmsKey(alias, client), algorithms=[alg])


@local_kms_only
def test_alias_moved_between_key_lookup_and_signing(client):
    def create_key(key_spec: str) -> str:
        return client.create_key(KeyUsage="SIGN_VERIFY", KeySpec=key_spec)[
            "KeyMetadata"
        ]["Arn"]

    p256, secp256k1 = create_key("ECC_NIST_P256"), create_key("ECC_SECG_P256K1")
    rsa_old, rsa_new = create_key("RSA_2048"), create_key("RSA_2048")
    ec_alias = f"alias/test-{uuid.uuid4()}"
    rsa_alias = f"alias/test-{uuid.uuid4()}"
    client.create_alias(AliasName=ec_alias, TargetKeyId=p256)
    client.create_alias(AliasName=rsa_alias, TargetKeyId=rsa_old)
    ec_key, rsa_key = AwsKmsKey(ec_alias, client), AwsKmsKey(rsa_alias, client)
    ec_key.public_key()
    rsa_key.public_key()

    client.update_alias(AliasName=ec_alias, TargetKeyId=secp256k1)
    client.update_alias(AliasName=rsa_alias, TargetKeyId=rsa_new)

    # ES256 depends on the checked key spec, so it is signed by that same key...
    token = jwt.encode({"sub": "x"}, ec_key, algorithm="ES256")
    assert kms_verifies(client, p256, "ES256", token)
    # ...where following the alias would have signed with a secp256k1 key.
    with pytest.raises(jwt.InvalidKeyError):
        jwt.encode({"sub": "x"}, AwsKmsKey(ec_alias, client), algorithm="ES256")

    # RS256 depends on nothing cached, so it follows the alias.
    token = jwt.encode({"sub": "x"}, rsa_key, algorithm="RS256")
    assert kms_verifies(client, rsa_new, "RS256", token)
