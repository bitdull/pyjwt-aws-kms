"""Unit tests with a fake KMS that really signs, and local verification
(the [verify] installation: needs cryptography)."""

import hashlib

import jwt
import pytest
from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from pyjwt_kms import KmsAlgorithm, register_kms_algorithms
from pyjwt_kms.encoding import _der_to_raw_signature
from pyjwt_kms.providers.aws import AwsKmsKey
from pyjwt_kms.specs import ECDSA_WIDTHS

from .fake_kms import FakeKMS

pytestmark = pytest.mark.verify

RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)

CASES = [
    ("RS256", lambda: RSA_KEY, "sha256"),
    ("RS384", lambda: RSA_KEY, "sha384"),
    ("RS512", lambda: RSA_KEY, "sha512"),
    ("PS256", lambda: RSA_KEY, "sha256"),
    ("PS384", lambda: RSA_KEY, "sha384"),
    ("PS512", lambda: RSA_KEY, "sha512"),
    ("ES256", lambda: ec.generate_private_key(ec.SECP256R1()), "sha256"),
    ("ES384", lambda: ec.generate_private_key(ec.SECP384R1()), "sha384"),
    ("ES512", lambda: ec.generate_private_key(ec.SECP521R1()), "sha512"),
    ("ES256K", lambda: ec.generate_private_key(ec.SECP256K1()), "sha256"),
    ("EdDSA", lambda: ed25519.Ed25519PrivateKey.generate(), None),
]


@pytest.fixture(autouse=True)
def _registered():
    register_kms_algorithms()


@pytest.fixture
def kms() -> FakeKMS:
    return FakeKMS()


def make_key(kms: FakeKMS, private_key, **kwargs) -> AwsKmsKey:
    return AwsKmsKey(kms.add_key(private_key), kms, **kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize(("alg", "new_key", "digest"), CASES, ids=[c[0] for c in CASES])
def test_round_trip(kms, alg, new_key, digest):
    private = new_key()
    key = make_key(kms, private)
    token = jwt.encode({"sub": "x"}, key, algorithm=alg, headers={"kid": key.key_id})
    assert jwt.get_unverified_header(token)["kid"] == key.key_id
    assert jwt.decode(token, key, algorithms=[alg]) == {"sub": "x"}
    # Independently: a fresh PyJWS, whose algorithms this library has not wrapped.
    unwrapped = jwt.PyJWS()
    assert not isinstance(unwrapped.get_algorithm_by_name(alg), KmsAlgorithm)
    assert unwrapped.decode(token, private.public_key(), algorithms=[alg])


@pytest.mark.parametrize(("alg", "new_key", "digest"), CASES, ids=[c[0] for c in CASES])
def test_digest_computed_locally_except_eddsa(kms, alg, new_key, digest):
    key = make_key(kms, new_key())
    token = jwt.encode({"sub": "x"}, key, algorithm=alg)
    (call,) = kms.sign_calls
    signing_input = token.rsplit(".", 1)[0].encode()
    if digest is None:
        assert call["MessageType"] == "RAW"
        assert call["Message"] == signing_input
    else:
        assert call["MessageType"] == "DIGEST"
        assert call["Message"] == hashlib.new(digest, signing_input).digest()


def test_large_message_has_no_size_limit(kms):
    key = make_key(kms, RSA_KEY)
    payload = {"blob": "x" * 10_000}
    token = jwt.encode(payload, key, algorithm="RS256")
    assert jwt.decode(token, key, algorithms=["RS256"]) == payload


def test_eddsa_oversize_message_rejected(kms):
    key = make_key(kms, ed25519.Ed25519PrivateKey.generate())
    with pytest.raises(ValueError, match="at most 4096"):
        jwt.encode({"blob": "x" * 10_000}, key, algorithm="EdDSA")


def test_tampered_token_rejected(kms):
    key = make_key(kms, ec.generate_private_key(ec.SECP256R1()))
    token = jwt.encode({"sub": "x"}, key, algorithm="ES256")
    header, _, signature = token.split(".")
    forged = jwt.utils.base64url_encode(b'{"sub":"evil"}').decode()
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(f"{header}.{forged}.{signature}", key, algorithms=["ES256"])


def test_wrong_curve_rejected(kms):
    signer = make_key(kms, ec.generate_private_key(ec.SECP384R1()))
    other = make_key(kms, ec.generate_private_key(ec.SECP256R1()))
    token = jwt.encode({"sub": "x"}, signer, algorithm="ES384")
    with pytest.raises(jwt.InvalidAlgorithmError):
        jwt.decode(token, other, algorithms=["ES384"])


def test_local_keys_still_work():
    private = ec.generate_private_key(ec.SECP256R1())
    token = jwt.encode({"a": 1}, private, algorithm="ES256")
    assert jwt.decode(token, private.public_key(), algorithms=["ES256"]) == {"a": 1}


def test_public_key_cached(kms):
    key = make_key(kms, RSA_KEY)
    assert key.public_key() is key.public_key()


def test_register_is_idempotent():
    register_kms_algorithms()
    register_kms_algorithms()
    algorithm = jwt.get_algorithm_by_name("RS256")
    assert isinstance(algorithm, KmsAlgorithm)
    assert not isinstance(algorithm._delegate, KmsAlgorithm)


# --- Regression tests -------------------------------------------------------

WEAK_RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=1024)


def test_minimum_key_length_still_enforced_for_local_keys():
    jws = jwt.PyJWS(options={"enforce_minimum_key_length": True})
    register_kms_algorithms(jws)
    with pytest.raises(jwt.InvalidKeyError, match="1024 bits"):
        jws.encode(b"{}", WEAK_RSA_KEY, algorithm="RS256")


def test_minimum_key_length_warns_for_local_keys():
    with pytest.warns(jwt.warnings.InsecureKeyLengthWarning):
        jwt.encode({}, WEAK_RSA_KEY, algorithm="RS256")


# KMS itself would accept these keys: both algorithms use ECDSA_SHA_256.
AMBIGUOUS_CASES = [("ES256", ec.SECP256K1), ("ES256K", ec.SECP256R1)]


@pytest.mark.parametrize(
    ("alg", "new_key"),
    [(a, lambda c=c: ec.generate_private_key(c())) for a, c in AMBIGUOUS_CASES]
    + [("ES256", lambda: RSA_KEY)],
)
def test_sign_checks_key_for_es256_and_es256k(kms, alg, new_key):
    key = make_key(kms, new_key())
    with pytest.raises(jwt.InvalidKeyError):
        jwt.encode({"sub": "x"}, key, algorithm=alg)
    assert kms.sign_calls == []


@pytest.mark.parametrize(("alg", "new_key", "digest"), CASES, ids=[c[0] for c in CASES])
def test_sign_fetches_public_key_only_for_es256_and_es256k(kms, alg, new_key, digest):
    key = make_key(kms, new_key())
    jwt.encode({"sub": "x"}, key, algorithm=alg)
    jwt.encode({"sub": "x"}, key, algorithm=alg)
    assert kms.get_public_key_calls == (1 if alg in ("ES256", "ES256K") else 0)


@pytest.mark.parametrize("alg", ["ES256", "ES256K"])
def test_opt_out_signs_without_fetching_public_key(kms, alg):
    private = {"ES256": ec.SECP256R1, "ES256K": ec.SECP256K1}[alg]
    key = make_key(kms, ec.generate_private_key(private()), check_curve_on_sign=False)
    token = jwt.encode({"sub": "x"}, key, algorithm=alg)
    assert kms.get_public_key_calls == 0
    assert jwt.decode(token, key, algorithms=[alg]) == {"sub": "x"}


@pytest.mark.parametrize(("alg", "curve"), AMBIGUOUS_CASES)
def test_opt_out_does_not_disable_check_on_verify(kms, alg, curve):
    key = make_key(kms, ec.generate_private_key(curve()), check_curve_on_sign=False)
    token = jwt.encode({"sub": "x"}, key, algorithm=alg)
    # Both curves report ECDSA_SHA_256, so PyJWT's curve check rejects the key.
    with pytest.raises(jwt.InvalidAlgorithmError, match="algorithm"):
        jwt.decode(token, key, algorithms=[alg])


@pytest.mark.parametrize(
    ("alg", "new_key"),
    [
        ("ES384", lambda: ec.generate_private_key(ec.SECP256R1())),
        ("ES512", lambda: ec.generate_private_key(ec.SECP256R1())),
        ("RS256", lambda: ec.generate_private_key(ec.SECP256R1())),
        ("PS256", lambda: ec.generate_private_key(ec.SECP256R1())),
        ("EdDSA", lambda: RSA_KEY),
    ],
)
def test_other_mismatches_are_rejected_by_kms(kms, alg, new_key):
    key = make_key(kms, new_key())
    with pytest.raises(ClientError, match="InvalidKeyUsageException"):
        jwt.encode({"sub": "x"}, key, algorithm=alg)
    assert kms.get_public_key_calls == 0


def test_verify_with_wrong_key_family_raises_invalid_algorithm(kms):
    token = jwt.encode({"sub": "x"}, make_key(kms, RSA_KEY), algorithm="RS256")
    ec_key = make_key(kms, ec.generate_private_key(ec.SECP256R1()))
    with pytest.raises(jwt.InvalidAlgorithmError):
        jwt.decode(token, ec_key, algorithms=["RS256"])


# Verification relies on PyJWT to reject a key of the wrong family or curve.
@pytest.mark.parametrize(
    ("alg", "signer", "verifier"),
    [
        ("RS256", RSA_KEY, lambda: ed25519.Ed25519PrivateKey.generate()),
        ("PS256", RSA_KEY, lambda: ec.generate_private_key(ec.SECP256R1())),
        ("ES256", ec.generate_private_key(ec.SECP256R1()), lambda: RSA_KEY),
        (
            "ES256",
            ec.generate_private_key(ec.SECP256R1()),
            lambda: ec.generate_private_key(ec.SECP256K1()),
        ),
        (
            "ES256K",
            ec.generate_private_key(ec.SECP256K1()),
            lambda: ec.generate_private_key(ec.SECP256R1()),
        ),
        (
            "ES384",
            ec.generate_private_key(ec.SECP384R1()),
            lambda: ec.generate_private_key(ec.SECP521R1()),
        ),
        (
            "ES512",
            ec.generate_private_key(ec.SECP521R1()),
            lambda: ec.generate_private_key(ec.SECP384R1()),
        ),
        ("EdDSA", ed25519.Ed25519PrivateKey.generate(), lambda: RSA_KEY),
    ],
)
def test_verify_rejects_wrong_family_or_curve(kms, alg, signer, verifier):
    token = jwt.encode({"sub": "x"}, make_key(kms, signer), algorithm=alg)
    with pytest.raises(jwt.InvalidAlgorithmError):
        jwt.decode(token, make_key(kms, verifier()), algorithms=[alg])


@pytest.mark.parametrize(
    ("alg", "public_key"),
    [
        ("RS256", RSA_KEY.public_key()),
        ("ES256", ec.generate_private_key(ec.SECP256R1()).public_key()),
        ("EdDSA", ed25519.Ed25519PrivateKey.generate().public_key()),
    ],
)
def test_jwk_round_trip_through_registry_for_local_keys(alg, public_key):
    algorithm = jwt.get_algorithm_by_name(alg)
    assert isinstance(algorithm, KmsAlgorithm)
    jwk = algorithm.to_jwk(public_key, as_dict=True)
    assert isinstance(jwk, dict)
    assert algorithm.to_jwk(algorithm.from_jwk(jwk), as_dict=True) == jwk
    assert isinstance(algorithm.to_jwk(public_key), str)


def test_jwk_export_of_kms_key_not_supported(kms):
    with pytest.raises(NotImplementedError):
        jwt.get_algorithm_by_name("RS256").to_jwk(make_key(kms, RSA_KEY))


def test_register_on_restricted_instance_skips_disabled_algorithms(kms):
    jws = jwt.PyJWS(algorithms=["ES256"])
    register_kms_algorithms(jws)
    assert jws.get_algorithms() == ["ES256"]
    assert isinstance(jws.get_algorithm_by_name("ES256"), KmsAlgorithm)
    key = make_key(kms, ec.generate_private_key(ec.SECP256R1()))
    token = jws.encode(b'{"sub":"x"}', key, algorithm="ES256")
    assert jws.decode(token, key, algorithms=["ES256"]) == b'{"sub":"x"}'


def test_register_keeps_every_name_registered():
    before = set(jwt.api_jws._jws_global_obj.get_algorithms())
    register_kms_algorithms()
    assert set(jwt.api_jws._jws_global_obj.get_algorithms()) == before


# --- KMS key metadata -------------------------------------------------------


@pytest.mark.parametrize("key_usage", ["ENCRYPT_DECRYPT", "KEY_AGREEMENT", None])
@pytest.mark.parametrize("check_curve_on_sign", [True, False])
def test_key_without_sign_verify_usage_rejected(kms, key_usage, check_curve_on_sign):
    key = AwsKmsKey(
        kms.add_key(RSA_KEY, KeyUsage=key_usage),
        kms,  # type: ignore[arg-type]
        check_curve_on_sign=check_curve_on_sign,
    )
    token = jwt.encode({"sub": "x"}, make_key(kms, RSA_KEY), algorithm="RS256")
    with pytest.raises(jwt.InvalidKeyError, match="SIGN_VERIFY"):
        jwt.decode(token, key, algorithms=["RS256"])
    with pytest.raises(jwt.InvalidKeyError, match="SIGN_VERIFY"):
        key.public_key()


def test_key_without_sign_verify_usage_rejected_before_signing(kms):
    private = ec.generate_private_key(ec.SECP256R1())
    key = AwsKmsKey(kms.add_key(private, KeyUsage="KEY_AGREEMENT"), kms)  # type: ignore[arg-type]
    with pytest.raises(jwt.InvalidKeyError, match="SIGN_VERIFY"):
        jwt.encode({"sub": "x"}, key, algorithm="ES256")
    assert kms.sign_calls == []


def test_rejected_metadata_is_not_cached(kms):
    key = AwsKmsKey(kms.add_key(RSA_KEY, KeyUsage="ENCRYPT_DECRYPT"), kms)  # type: ignore[arg-type]
    for _ in range(2):
        with pytest.raises(jwt.InvalidKeyError):
            key.public_key()
    assert kms.get_public_key_calls == 2


def test_signing_algorithm_not_allowed_by_kms_rejected(kms):
    key = AwsKmsKey(
        kms.add_key(RSA_KEY, SigningAlgorithms=["RSASSA_PKCS1_V1_5_SHA_256"]),
        kms,  # type: ignore[arg-type]
    )
    signer = make_key(kms, RSA_KEY)
    token = jwt.encode({"sub": "x"}, signer, algorithm="PS256")
    with pytest.raises(jwt.InvalidAlgorithmError, match="PS256"):
        jwt.decode(token, key, algorithms=["PS256"])
    token = jwt.encode({"sub": "x"}, signer, algorithm="RS256")
    assert jwt.decode(token, key, algorithms=["RS256"]) == {"sub": "x"}


@pytest.mark.parametrize("allowed", [None, []])
def test_missing_signing_algorithms_rejected(kms, allowed):
    key = AwsKmsKey(
        kms.add_key(RSA_KEY, SigningAlgorithms=allowed),
        kms,  # type: ignore[arg-type]
    )
    token = jwt.encode({"sub": "x"}, make_key(kms, RSA_KEY), algorithm="RS256")
    with pytest.raises(jwt.InvalidAlgorithmError, match="RS256"):
        jwt.decode(token, key, algorithms=["RS256"])


def test_signing_algorithms_reported(kms):
    key = make_key(kms, ec.generate_private_key(ec.SECP384R1()))
    assert key.signing_algorithms() == ("ECDSA_SHA_384",)
    assert key.signing_algorithms() == ("ECDSA_SHA_384",)
    assert kms.get_public_key_calls == 1


# --- Immutable key identity -------------------------------------------------


@pytest.mark.parametrize(
    ("attribute", "value"), [("key_id", "alias/other"), ("check_curve_on_sign", False)]
)
def test_key_identity_is_read_only(kms, attribute, value):
    key = make_key(kms, RSA_KEY)
    original = getattr(key, attribute)
    with pytest.raises(AttributeError):
        setattr(key, attribute, value)
    assert getattr(key, attribute) == original


# --- Local verification -----------------------------------------------------


@pytest.mark.parametrize(("alg", "new_key", "digest"), CASES, ids=[c[0] for c in CASES])
def test_repeated_verification_makes_no_kms_calls(kms, alg, new_key, digest):
    key = make_key(kms, new_key())
    token = jwt.encode({"sub": "x"}, key, algorithm=alg)
    for _ in range(3):
        assert jwt.decode(token, key, algorithms=[alg]) == {"sub": "x"}
    assert kms.get_public_key_calls == 1
    assert len(kms.sign_calls) == 1


@pytest.mark.parametrize(("alg", "new_key", "digest"), CASES, ids=[c[0] for c in CASES])
def test_tampered_signature_rejected(kms, alg, new_key, digest):
    key = make_key(kms, new_key())
    signing_input, signature = jwt.encode({"sub": "x"}, key, algorithm=alg).rsplit(
        ".", 1
    )
    raw = bytearray(jwt.utils.base64url_decode(signature))
    raw[len(raw) // 2] ^= 1
    forged = jwt.utils.base64url_encode(bytes(raw)).decode()
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(f"{signing_input}.{forged}", key, algorithms=[alg])


def test_public_key_matches_and_its_loaded_form_is_cached(kms):
    key = make_key(kms, RSA_KEY)
    der = key.public_key().der
    assert der == RSA_KEY.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    token = jwt.encode({"sub": "x"}, key, algorithm="RS256")
    jwt.decode(token, key, algorithms=["RS256"])
    assert key._loaded_public_key() is key._loaded_public_key()
    assert kms.get_public_key_calls == 1


def test_verification_keeps_the_cached_key_after_the_alias_moves(kms):
    old_private = ec.generate_private_key(ec.SECP256R1())
    old, new = (
        kms.add_key(old_private),
        kms.add_key(ec.generate_private_key(ec.SECP256R1())),
    )
    kms.set_alias("alias/jwt", old)
    verifier = AwsKmsKey("alias/jwt", kms)  # type: ignore[arg-type]
    old_token = jwt.encode({"sub": "old"}, verifier, algorithm="ES256")
    assert jwt.decode(old_token, verifier, algorithms=["ES256"]) == {"sub": "old"}

    kms.set_alias("alias/jwt", new)
    new_token = jwt.encode({"sub": "new"}, AwsKmsKey("alias/jwt", kms), algorithm="ES256")  # type: ignore[arg-type]

    # The existing instance still trusts the old key, and only the old key.
    assert jwt.decode(old_token, verifier, algorithms=["ES256"]) == {"sub": "old"}
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(new_token, verifier, algorithms=["ES256"])
    # A new instance picks up the move.
    assert jwt.decode(new_token, AwsKmsKey("alias/jwt", kms), algorithms=["ES256"])  # type: ignore[arg-type]
    # Signing with ES256 stayed on the key the existing instance checked.
    assert jwt.decode(
        jwt.encode({"sub": "x"}, verifier, algorithm="ES256"),
        old_private.public_key(),
        algorithms=["ES256"],
    )


def test_ordinary_signing_follows_the_alias_but_verification_does_not(kms):
    old, new = kms.add_key(RSA_KEY), kms.add_key(rsa.generate_private_key(65537, 2048))
    kms.set_alias("alias/jwt", old)
    key = AwsKmsKey("alias/jwt", kms)  # type: ignore[arg-type]
    key.public_key()
    kms.set_alias("alias/jwt", new)
    # Signed by the new key, verified against the cached old one: the hazard the
    # README describes, and why a key ARN is preferred.
    token = jwt.encode({"sub": "x"}, key, algorithm="RS256")
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(token, key, algorithms=["RS256"])


# --- Equivalence with and without cryptography ------------------------------


@pytest.mark.parametrize(
    ("alg", "private"),
    [
        ("RS256", RSA_KEY),
        ("RS512", RSA_KEY),
        ("EdDSA", ed25519.Ed25519PrivateKey.generate()),
    ],
)
def test_signing_is_the_same_without_a_delegate(kms, alg, private):
    # These algorithms are deterministic, so whole tokens can be compared.
    key = make_key(kms, private)
    with_delegate = jwt.get_algorithm_by_name(alg)
    assert isinstance(with_delegate, KmsAlgorithm) and with_delegate._delegate
    signing_input = b"header.payload"
    assert with_delegate.sign(signing_input, key) == KmsAlgorithm(alg).sign(
        signing_input, key
    )
    assert kms.sign_calls[0] == kms.sign_calls[1]


# --- Checks against cryptography as an independent reference ---------------


@pytest.mark.parametrize(
    ("alg", "curve", "hash_alg"),
    [
        ("ES256", ec.SECP256R1, hashes.SHA256),
        ("ES384", ec.SECP384R1, hashes.SHA384),
        ("ES512", ec.SECP521R1, hashes.SHA512),
        ("ES256K", ec.SECP256K1, hashes.SHA256),
    ],
)
def test_der_conversion_matches_cryptography(alg, curve, hash_alg):
    private = ec.generate_private_key(curve())
    width = ECDSA_WIDTHS[alg]
    assert width == (curve.key_size + 7) // 8
    for i in range(50):
        der = private.sign(b"message %d" % i, ec.ECDSA(hash_alg()))
        r, s = decode_dss_signature(der)
        raw = _der_to_raw_signature(der, width)
        assert raw == r.to_bytes(width, "big") + s.to_bytes(width, "big")


def test_token_naming_an_algorithm_the_key_cannot_verify_is_an_invalid_token(kms):
    """An application catching only InvalidTokenError rejects the token, rather
    than failing, when its header picks another allowed algorithm."""
    rsa_key = make_key(kms, RSA_KEY)
    ec_key = make_key(kms, ec.generate_private_key(ec.SECP256R1()))
    for token, key in [
        (jwt.encode({"sub": "x"}, ec_key, algorithm="ES256"), rsa_key),
        (jwt.encode({"sub": "x"}, rsa_key, algorithm="RS256"), ec_key),
    ]:
        with pytest.raises(jwt.InvalidTokenError):
            jwt.decode(token, key, algorithms=["RS256", "ES256"])
