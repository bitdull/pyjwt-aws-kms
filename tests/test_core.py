"""Tests of the core installation: no cryptography needed or imported.

They run in both environments, so signing is shown to behave the same whether or
not cryptography is installed. CI also runs them from the built wheel with no
cryptography present (PYJWT_KMS_CORE_TESTS=true).
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import sys
import threading
import time

import jwt
import pytest
from botocore.exceptions import ClientError
from jwt.algorithms import has_crypto
from pyasn1.codec.der import encoder
from pyasn1.type import univ

from pyjwt_kms import KmsAlgorithm, register_kms_algorithms
from pyjwt_kms.providers.aws import (
    _SPECS,
    AwsKmsKey,
    AwsPublicKey,
)

from .stub_kms import StubKMS

CORE_ENV = os.environ.get("PYJWT_KMS_CORE_TESTS", "").lower() in ("1", "true")

# JWT alg -> (KMS key spec, hashlib name or None for RAW, r/s width or None)
CASES = {
    "RS256": ("RSA_2048", "sha256", None),
    "RS384": ("RSA_3072", "sha384", None),
    "RS512": ("RSA_4096", "sha512", None),
    "PS256": ("RSA_2048", "sha256", None),
    "PS384": ("RSA_3072", "sha384", None),
    "PS512": ("RSA_4096", "sha512", None),
    "ES256": ("ECC_NIST_P256", "sha256", 32),
    "ES384": ("ECC_NIST_P384", "sha384", 48),
    "ES512": ("ECC_NIST_P521", "sha512", 66),
    "ES256K": ("ECC_SECG_P256K1", "sha256", 32),
    "EdDSA": ("ECC_NIST_EDWARDS25519", None, None),
}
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
UNRELATED = ["none", "HS256", "HS384", "HS512"]


def der_signature(r: int, s: int) -> bytes:
    seq = univ.Sequence()
    seq.setComponentByPosition(0, univ.Integer(r))
    seq.setComponentByPosition(1, univ.Integer(s))
    return encoder.encode(seq)


def signing_input_and_signature(token: str) -> tuple[bytes, bytes]:
    signing_input, signature = token.rsplit(".", 1)
    return signing_input.encode(), jwt.utils.base64url_decode(signature)


@pytest.fixture(autouse=True)
def _registered():
    register_kms_algorithms()


@pytest.fixture
def kms() -> StubKMS:
    return StubKMS()


def make_key(kms: StubKMS, key_spec: str, signature: bytes = b"", **kwargs) -> AwsKmsKey:
    metadata = kwargs.pop("metadata", {})
    return AwsKmsKey(kms.add_key(key_spec, signature, **metadata), kms, **kwargs)  # type: ignore[arg-type]


@pytest.mark.skipif(not CORE_ENV, reason="only in the core (no cryptography) job")
def test_cryptography_is_not_installed():
    assert importlib.util.find_spec("cryptography") is None
    with pytest.raises(ImportError):
        import cryptography  # noqa: F401
    assert not has_crypto


# --- Signing ----------------------------------------------------------------


@pytest.mark.parametrize("alg", CASES)
def test_sign(kms, alg):
    key_spec, digest, width = CASES[alg]
    if width:
        # The widest r (a leading zero byte in DER) and a small s (left-padded).
        r, s = (1 << (8 * width)) - 1, 7
        canned = der_signature(r, s)
    else:
        canned = f"{alg} signature".encode()
    key = make_key(kms, key_spec, canned)

    token = jwt.encode({"sub": "x"}, key, algorithm=alg, headers={"kid": "k"})

    signing_input, signature = signing_input_and_signature(token)
    (call,) = kms.sign_calls
    assert call["Alg"] == SIGNING_ALGORITHMS[alg]
    if digest is None:
        assert call["MessageType"] == "RAW"
        assert call["Message"] == signing_input
    else:
        assert call["MessageType"] == "DIGEST"
        assert call["Message"] == hashlib.new(digest, signing_input).digest()
    if width:
        assert signature == r.to_bytes(width, "big") + s.to_bytes(width, "big")
        assert len(signature) == 2 * width
    else:
        assert signature == canned
    assert jwt.get_unverified_header(token) == {"alg": alg, "kid": "k", "typ": "JWT"}


@pytest.mark.parametrize("alg", CASES)
def test_compute_hash_digest(alg):
    algorithm = jwt.get_algorithm_by_name(alg)
    digest = CASES[alg][1]
    if digest is None:
        with pytest.raises(NotImplementedError):
            algorithm.compute_hash_digest(b"abc")
    else:
        assert (
            algorithm.compute_hash_digest(b"abc")
            == hashlib.new(digest, b"abc").digest()
        )


def test_large_payload_is_hashed_locally(kms):
    key = make_key(kms, "RSA_2048")
    jwt.encode({"blob": "x" * 10_000}, key, algorithm="RS256")
    assert len(kms.sign_calls[0]["Message"]) == 32


def test_eddsa_raw_message_limit(kms):
    key = make_key(kms, "ECC_NIST_EDWARDS25519")
    algorithm = KmsAlgorithm("EdDSA")
    algorithm.sign(b"x" * 4096, key)
    with pytest.raises(ValueError, match="at most 4096 bytes in KMS; got 4097"):
        algorithm.sign(b"x" * 4097, key)
    with pytest.raises(ValueError, match="at most 4096"):
        jwt.encode({"blob": "x" * 10_000}, key, algorithm="EdDSA")
    assert len(kms.sign_calls) == 1


def test_malformed_ecdsa_signature_from_kms_rejected(kms):
    key = make_key(kms, "ECC_NIST_P384", b"\x30\x00")
    with pytest.raises(ValueError, match="malformed ECDSA signature"):
        jwt.encode({"sub": "x"}, key, algorithm="ES384")


def test_kms_error_propagates(kms):
    key = make_key(kms, "ECC_NIST_P256")
    with pytest.raises(ClientError, match="InvalidKeyUsageException"):
        jwt.encode({"sub": "x"}, key, algorithm="RS256")


# --- Key checks on signing --------------------------------------------------


@pytest.mark.parametrize("alg", [a for a in CASES if a not in ("ES256", "ES256K")])
def test_sign_needs_only_kms_sign(kms, alg):
    key = make_key(kms, CASES[alg][0], der_signature(1, 1))
    jwt.encode({"sub": "x"}, key, algorithm=alg)
    assert kms.get_public_key_calls == 0
    assert kms.sign_calls[0]["KeyId"] == key.key_id


@pytest.mark.parametrize(
    ("alg", "key_spec"),
    [
        ("ES256", "ECC_SECG_P256K1"),
        ("ES256K", "ECC_NIST_P256"),
        ("ES256", "RSA_2048"),
        ("ES256K", "ECC_NIST_EDWARDS25519"),
    ],
)
def test_es256_and_es256k_check_key_spec_before_signing(kms, alg, key_spec):
    key = make_key(kms, key_spec)
    with pytest.raises(jwt.InvalidKeyError, match="key spec"):
        jwt.encode({"sub": "x"}, key, algorithm=alg)
    assert kms.sign_calls == []


@pytest.mark.parametrize(
    "metadata",
    [
        {"KeySpec": None},
        {"KeyUsage": "KEY_AGREEMENT"},
        {"KeyUsage": None},
    ],
)
def test_es256_rejects_doubtful_metadata_before_signing(kms, metadata):
    key = make_key(kms, "ECC_NIST_P256", metadata=metadata)
    with pytest.raises(jwt.InvalidKeyError):
        jwt.encode({"sub": "x"}, key, algorithm="ES256")
    assert kms.sign_calls == []


@pytest.mark.parametrize("alg", ["ES256", "ES256K"])
def test_es256_and_es256k_fetch_key_info_once(kms, alg):
    key = make_key(kms, CASES[alg][0], der_signature(1, 1))
    for _ in range(3):
        jwt.encode({"sub": "x"}, key, algorithm=alg)
    assert kms.get_public_key_calls == 1


@pytest.mark.parametrize("alg", ["ES256", "ES256K"])
def test_opt_out_signs_with_only_kms_sign(kms, alg):
    # A deliberately wrong curve: with the check off, nothing stops KMS signing.
    wrong = {"ES256": "ECC_SECG_P256K1", "ES256K": "ECC_NIST_P256"}[alg]
    key = make_key(kms, wrong, der_signature(1, 1), check_curve_on_sign=False)
    jwt.encode({"sub": "x"}, key, algorithm=alg)
    assert kms.get_public_key_calls == 0
    assert kms.sign_calls[0]["KeyId"] == key.key_id


def test_rejected_metadata_is_not_cached(kms):
    key = make_key(kms, "ECC_NIST_P256", metadata={"KeyUsage": "ENCRYPT_DECRYPT"})
    for _ in range(2):
        with pytest.raises(jwt.InvalidKeyError, match="SIGN_VERIFY"):
            key.public_key()
    assert kms.get_public_key_calls == 2


# --- Aliases and the key information cache ----------------------------------


def test_public_key(kms):
    key_id = kms.add_key("ECC_NIST_P384")
    kms.set_alias("alias/a", key_id)
    key = AwsKmsKey("alias/a", kms)  # type: ignore[arg-type]
    info = key.public_key()
    assert info == AwsPublicKey(
        algorithms=("ES384",),
        key_arn=kms.arn(key_id),
        der=f"public key of {key_id}".encode(),
        key_spec="ECC_NIST_P384",
        signing_algorithms=("ECDSA_SHA_384",),
    )
    assert key.public_key() is info
    assert key.signing_algorithms() == ("ECDSA_SHA_384",)
    assert kms.get_public_key_calls == 1
    with pytest.raises(AttributeError):
        info.key_arn = "other"  # type: ignore[misc]


def test_ordinary_signing_follows_a_moved_alias(kms):
    old, new = kms.add_key("RSA_2048"), kms.add_key("RSA_2048")
    kms.set_alias("alias/signing", old)
    key = AwsKmsKey("alias/signing", kms)  # type: ignore[arg-type]
    key.public_key()  # cached, but plain signing doesn't depend on it

    kms.set_alias("alias/signing", new)
    token = jwt.encode({"sub": "x"}, key, algorithm="RS256")

    assert kms.sign_calls[0]["KeyId"] == "alias/signing"
    assert signing_input_and_signature(token)[1] == new.encode()
    assert key.public_key().key_arn == kms.arn(old)


def test_key_dependent_signing_stays_on_the_checked_key(kms):
    checked = kms.add_key("ECC_NIST_P256", der_signature(1, 1))
    # The alias then moves to a secp256k1 key, which KMS would sign ES256 with.
    other = kms.add_key("ECC_SECG_P256K1", der_signature(2, 2))
    kms.set_alias("alias/signing", checked)
    key = AwsKmsKey("alias/signing", kms)  # type: ignore[arg-type]

    key.public_key()
    kms.set_alias("alias/signing", other)
    token = jwt.encode({"sub": "x"}, key, algorithm="ES256")

    assert kms.sign_calls[0]["KeyId"] == kms.arn(checked)
    assert signing_input_and_signature(token)[1] == (1).to_bytes(32, "big") * 2

    # A new AwsKmsKey sees where the alias points now, and refuses it for ES256.
    with pytest.raises(jwt.InvalidKeyError, match="ECC_SECG_P256K1"):
        jwt.encode({"sub": "x"}, AwsKmsKey("alias/signing", kms), algorithm="ES256")  # type: ignore[arg-type]


def test_new_key_instance_fetches_current_key_info(kms):
    old, new = kms.add_key("ECC_NIST_P256"), kms.add_key("ECC_NIST_P256")
    kms.set_alias("alias/signing", old)
    assert AwsKmsKey("alias/signing", kms).public_key().key_arn == kms.arn(old)  # type: ignore[arg-type]
    kms.set_alias("alias/signing", new)
    assert AwsKmsKey("alias/signing", kms).public_key().key_arn == kms.arn(new)  # type: ignore[arg-type]


def test_cached_public_key_is_returned_without_the_lock(kms):
    key = AwsKmsKey(kms.add_key("ECC_NIST_P256"), kms)  # type: ignore[arg-type]
    cached = key.public_key()
    # A held lock would block a call that took it; the cached path must not.
    with key._lock:
        assert key.public_key() is cached
    assert kms.get_public_key_calls == 1


def test_concurrent_first_use_fetches_once_and_agrees(kms):
    first, second = kms.add_key("ECC_NIST_P256"), kms.add_key("ECC_NIST_P256")
    kms.set_alias("alias/signing", first)
    key = AwsKmsKey("alias/signing", kms)  # type: ignore[arg-type]

    def slow_fetch() -> None:
        # Move the alias mid-fetch: a second fetch would see a different key.
        time.sleep(0.05)
        kms.set_alias("alias/signing", second)

    kms.on_get_public_key = slow_fetch
    results: list[AwsPublicKey] = []
    threads = [
        threading.Thread(target=lambda: results.append(key.public_key()))
        for _ in range(8)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert kms.get_public_key_calls == 1
    assert len(results) == 8
    assert all(info is results[0] for info in results)


# --- Without cryptography ---------------------------------------------------


def test_verify_without_delegate_raises_import_error(kms):
    key = make_key(kms, "ECC_NIST_P256")
    algorithm = KmsAlgorithm("ES256")
    with pytest.raises(ImportError, match=r"pyjwt-kms\[verify\]"):
        algorithm.verify(b"msg", key, b"sig")
    # Fails before asking KMS for anything: there is no remote fallback.
    assert kms.get_public_key_calls == 0
    assert kms.sign_calls == []


@pytest.mark.parametrize(
    "call",
    [
        lambda a: a.prepare_key("-----BEGIN PUBLIC KEY-----"),
        lambda a: a.check_key_length(object()),
        lambda a: a.sign(b"msg", object()),
        lambda a: a.verify(b"msg", object(), b"sig"),
        lambda a: a.to_jwk(object()),
        lambda a: a.from_jwk({"kty": "EC"}),
    ],
)
def test_ordinary_keys_without_delegate_raise_import_error(call):
    with pytest.raises(ImportError, match=r"pyjwt-kms\[verify\]"):
        call(KmsAlgorithm("ES256"))


def test_public_key_and_key_dependent_signing_need_no_cryptography(kms, monkeypatch):
    # Hide cryptography (None in sys.modules makes an import fail), even in the
    # dev environment where it is installed and may already be imported.
    for name in [m for m in sys.modules if m.split(".")[0] == "cryptography"]:
        monkeypatch.setitem(sys.modules, name, None)
    monkeypatch.setitem(sys.modules, "cryptography", None)
    key = make_key(kms, "ECC_NIST_P256", der_signature(1, 1))
    assert key.public_key().key_spec == "ECC_NIST_P256"
    # ES256 signing depends on the public key's metadata (as ML-DSA will).
    jwt.encode({"sub": "x"}, key, algorithm="ES256")
    assert kms.sign_calls[0]["KeyId"] == key.public_key().key_arn


@pytest.mark.skipif(has_crypto, reason="needs PyJWT without cryptography")
def test_decode_without_cryptography_raises_import_error(kms):
    key = make_key(kms, "ECC_NIST_P256", der_signature(1, 1))
    token = jwt.encode({"sub": "x"}, key, algorithm="ES256")
    with pytest.raises(ImportError, match=r"pyjwt-kms\[verify\]"):
        jwt.decode(token, key, algorithms=["ES256"])


def test_jwk_export_of_kms_key_not_supported(kms):
    with pytest.raises(NotImplementedError):
        jwt.get_algorithm_by_name("ES256").to_jwk(make_key(kms, "ECC_NIST_P256"))


# --- Registration -----------------------------------------------------------


def test_register_covers_every_algorithm():
    assert set(_SPECS) == set(CASES)
    for name in CASES:
        algorithm = jwt.get_algorithm_by_name(name)
        assert isinstance(algorithm, KmsAlgorithm)
        # PyJWT has its own algorithm to delegate to only with cryptography.
        assert (algorithm._delegate is not None) == has_crypto


def test_register_is_idempotent():
    before = {n: jwt.get_algorithm_by_name(n) for n in CASES}
    names = set(jwt.api_jws._jws_global_obj.get_algorithms())
    register_kms_algorithms()
    register_kms_algorithms()
    for name in CASES:
        algorithm = jwt.get_algorithm_by_name(name)
        assert isinstance(algorithm, KmsAlgorithm)
        assert not isinstance(algorithm._delegate, KmsAlgorithm)
        assert algorithm is before[name]
    assert set(jwt.api_jws._jws_global_obj.get_algorithms()) == names


def test_register_leaves_unrelated_algorithms_alone():
    jws = jwt.PyJWS()
    before = {name: jws.get_algorithm_by_name(name) for name in UNRELATED}
    register_kms_algorithms(jws)
    register_kms_algorithms()
    for name, algorithm in before.items():
        assert jws.get_algorithm_by_name(name) is algorithm
        assert not isinstance(jwt.get_algorithm_by_name(name), KmsAlgorithm)


def test_register_on_restricted_instance_registers_only_enabled_names(kms):
    jws = jwt.PyJWS(algorithms=["ES256", "HS256"])
    register_kms_algorithms(jws)
    register_kms_algorithms(jws)
    assert sorted(jws.get_algorithms()) == ["ES256", "HS256"]
    assert isinstance(jws.get_algorithm_by_name("ES256"), KmsAlgorithm)
    with pytest.raises(NotImplementedError):
        jws.get_algorithm_by_name("ES384")
    key = make_key(kms, "ECC_NIST_P256", der_signature(1, 1))
    jws.encode(b'{"sub":"x"}', key, algorithm="ES256")


def test_register_does_not_widen_an_instance_without_asymmetric_algorithms():
    jws = jwt.PyJWS(algorithms=["HS256"])
    register_kms_algorithms(jws)
    assert jws.get_algorithms() == ["HS256"]
    for name in CASES:
        with pytest.raises(NotImplementedError):
            jws.get_algorithm_by_name(name)


def test_register_on_default_instance():
    jws = jwt.PyJWS()
    register_kms_algorithms(jws)
    names = set(jws.get_algorithms())
    # PyJWS() enables PyJWT's defaults, which include asymmetric algorithms only
    # with cryptography. Without it, list them: PyJWS(algorithms=[...]).
    if has_crypto:
        assert set(CASES) <= names
    else:
        assert names == set(UNRELATED)


def test_global_registry_without_cryptography(monkeypatch):
    # Stand-in for PyJWT's global registry when cryptography is absent.
    jws = jwt.PyJWS(algorithms=UNRELATED)
    monkeypatch.setattr(jwt.api_jws, "_jws_global_obj", jws)
    monkeypatch.setattr("pyjwt_kms.algorithms.has_crypto", False)
    register_kms_algorithms()
    assert set(jws.get_algorithms()) == set(UNRELATED) | set(CASES)
    for name in CASES:
        assert jws.get_algorithm_by_name(name)._delegate is None  # type: ignore[attr-defined]


def test_global_registry_does_not_restore_unregistered_algorithms(monkeypatch):
    jws = jwt.PyJWS(algorithms=UNRELATED)
    monkeypatch.setattr(jwt.api_jws, "_jws_global_obj", jws)
    # With cryptography, a name missing from the global registry was removed on purpose.
    monkeypatch.setattr("pyjwt_kms.algorithms.has_crypto", True)
    register_kms_algorithms()
    assert set(jws.get_algorithms()) == set(UNRELATED)


def test_key_identity_is_read_only(kms):
    key = make_key(kms, "RSA_2048")
    with pytest.raises(AttributeError):
        key.key_id = "alias/other"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        key.check_curve_on_sign = False  # type: ignore[misc]
    assert repr(key) == "AwsKmsKey(key_id='key-0')"


def test_client_created_once_under_concurrency(monkeypatch):
    import boto3

    created = []

    def slow_client(service):
        time.sleep(0.01)
        created.append(object())
        return created[-1]

    monkeypatch.setattr(boto3, "client", slow_client)
    key = AwsKmsKey("alias/x")
    barrier = threading.Barrier(8)
    seen = []

    def use():
        barrier.wait()
        seen.append(key.client)

    threads = [threading.Thread(target=use) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(created) == 1
    assert all(c is created[0] for c in seen)
