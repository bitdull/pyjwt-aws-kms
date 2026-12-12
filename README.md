# pyjwt-aws-kms

Sign asymmetric JWTs using AWS KMS without requiring native cryptographic dependencies. Optional
local verification avoids per-token AWS requests.

The library plugs into [PyJWT](https://pyjwt.readthedocs.io/). The private key never leaves
[AWS KMS](https://aws.amazon.com/kms/): your application prepares what is to be signed, KMS signs it,
and the library turns KMS's signature into a JWS signature.

```python
from datetime import UTC, datetime, timedelta

import jwt
from pyjwt_aws_kms import KMSKey, register_algorithms

register_algorithms()

key = KMSKey("arn:aws:kms:eu-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab")
token = jwt.encode(
    {"sub": "user-123", "exp": datetime.now(tz=UTC) + timedelta(minutes=15)},
    key,
    algorithm="ES256",
)
```

- Requires Python 3.12+ and PyJWT 2.x (2.15.1 or later).
- **Signing** needs only pure-Python packages: `boto3`, `pyjwt` (without its `crypto` extra) and
  `pyasn1`. `cryptography` is not required.
- **Verification** is optional. With `pyjwt-aws-kms[verify]` installed, `jwt.decode` verifies
  locally with the key's public half, fetched from KMS once and cached. It never calls KMS per
  token.
- Asymmetric KMS keys only. HMAC and KMS's own `Verify` API are deliberately not supported; see
  [Not supported](#not-supported).

## Install

To sign:

```sh
pip install pyjwt-aws-kms
```

To sign and verify:

```sh
pip install 'pyjwt-aws-kms[verify]'
```

The `verify` extra installs PyJWT's `crypto` extra, and with it `cryptography`. What matters is
whether `cryptography` is available, not how it got there: if another dependency already installs
it, verification works without the extra.

Neither installation changes how signing works. Signing with a `KMSKey` uses the same code either
way, and never uses `cryptography`.

## Usage

### 1. Register the algorithms

Call `register_algorithms()` once at start-up, before you encode or decode:

```python
from pyjwt_aws_kms import register_algorithms

register_algorithms()
```

This makes PyJWT's asymmetric algorithms (`RS256`, `ES256`, ...) accept a KMS key. Where PyJWT
already has the algorithm (that is, when `cryptography` is installed), it is wrapped, and anything
other than a `KMSKey` (a PEM string, a `cryptography` key object, a `PyJWK`) is handled exactly as
before. You can mix KMS and local keys in the same application. Without `cryptography`, PyJWT has no
asymmetric algorithms, so KMS-only ones are registered instead. PyJWT's HMAC algorithms and `none`
are left alone.

### 2. Create a `KMSKey`

```python
from pyjwt_aws_kms import KMSKey

key = KMSKey("arn:aws:kms:eu-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab")
```

The first argument is anything KMS accepts as a `KeyId`: a key ID, a key ARN, an alias name or an
alias ARN. A key ARN names one key for good; an alias can be moved to another key. See
[Caching, aliases and revocation](#caching-aliases-and-revocation) before using an alias.

A `KMSKey` creates a default boto3 KMS client on first use. To control the region, credentials,
retries or endpoint, pass your own:

```python
import boto3

client = boto3.client("kms", region_name="eu-west-2")
key = KMSKey("arn:aws:kms:eu-west-2:111122223333:key/1234abcd-...", client)
```

Reuse one `KMSKey` per KMS key rather than creating one per request, so the cached public key is
reused.

> **Signing with `ES256` or `ES256K`** needs `kms:GetPublicKey` as well as `kms:Sign`, unless you
> opt out with `KMSKey(..., check_curve_on_sign=False)`. See
> [Signing with ES256 and ES256K](#signing-with-es256-and-es256k).

### 3. Sign

Use the key as the `key` argument of `jwt.encode`, with an `algorithm` that matches the KMS key's
type (see [Supported algorithms](#supported-algorithms)):

```python
token = jwt.encode(
    {
        "sub": "user-123",
        "iss": "https://example.com",
        "exp": datetime.now(tz=UTC) + timedelta(minutes=15),
    },
    key,
    algorithm="RS256",
    headers={"kid": "1234abcd-12ab-34cd-56ef-1234567890ab"},
)
```

All the usual PyJWT behaviour (claims, headers, `PyJWT` instances) is unchanged. `kid` is not set
automatically; see [Key rotation and `kid`](#key-rotation-and-kid).

### 4. Verify (needs `pyjwt-aws-kms[verify]`)

```python
claims = jwt.decode(token, key, algorithms=["RS256"], issuer="https://example.com")
```

The first verification fetches the public key with `kms:GetPublicKey`. After that, verification is
local: no AWS request per token. The library checks that the KMS key's usage is `SIGN_VERIFY` and that KMS reports the requested signing algorithm as
supported. PyJWT checks that the key's family and (for ECDSA) curve match the token's algorithm. A mismatch
raises `jwt.InvalidKeyError`.

When verifying, never build a `KMSKey` from the `kid` of an incoming token: the token is untrusted
until verified. Look the `kid` up in a fixed set of keys you trust, and reject tokens whose `kid`
isn't in it.

### Without the verification dependencies

Without `cryptography`, signing with a `KMSKey` and fetching its public key work as normal. Only
these raise `ImportError`, with a message saying to install `pyjwt-aws-kms[verify]`:

- `jwt.decode` with a `KMSKey`. This happens before any request to KMS. The library never falls back
  to KMS's `Verify` API.
- Using one of the asymmetric algorithms with an ordinary key, or for JWK import/export.

### The public key

`key.public_key()` works in either installation. It returns the public key as DER, with the key's
metadata from KMS, fetched once with `kms:GetPublicKey` and cached:

```python
public_key = key.public_key()
public_key.der                 # DER-encoded SubjectPublicKeyInfo
public_key.key_arn             # the concrete key's ARN, even if key_id is an alias
public_key.key_spec            # e.g. "ECC_NIST_P256"
public_key.signing_algorithms  # e.g. ("ECDSA_SHA_256",)
```

### Verifying without KMS

Because KMS keys are asymmetric, anyone with the public key can verify your tokens. They don't need
AWS access or this library. Fetch the public key once and give it to them, or publish it yourself,
for example in a JWKS endpoint:

```python
from cryptography.hazmat.primitives.serialization import load_der_public_key

public_key = load_der_public_key(key.public_key().der)
jwt.decode(token, public_key, algorithms=["RS256"])
```

## Migrating from the previous API

The pure-Python signing refactor changes two public interfaces:

- `KMSKey.public_key()` now returns a `KMSPublicKey` containing DER bytes and KMS metadata,
  regardless of whether cryptography is installed. To obtain the previous cryptography public key
  object, install the `verify` extra and use
  `load_der_public_key(key.public_key().der)` from `cryptography.hazmat.primitives.serialization`.
- If you construct `KMSAlgorithm` directly, its constructor is now
  `KMSAlgorithm(name, delegate=None)`, where `name` is a JOSE algorithm identifier such as
  `"RS256"`. The previous constructor accepted the delegate, KMS signing algorithm and optional
  curve. Most consumers should continue to use `register_algorithms()` instead.

Applications that previously relied on the mandatory cryptography dependency for local verification
should install `pyjwt-aws-kms[verify]`.

## Supported algorithms

The JWT `algorithm` must match the KMS key's key spec:

| JWT `alg`               | KMS key spec                                | KMS signing algorithm                    |
|-------------------------|---------------------------------------------|------------------------------------------|
| `RS256` `RS384` `RS512` | `RSA_2048` / `RSA_3072` / `RSA_4096`        | `RSASSA_PKCS1_V1_5_SHA_256` / `384` / `512` |
| `PS256` `PS384` `PS512` | `RSA_2048` / `RSA_3072` / `RSA_4096`        | `RSASSA_PSS_SHA_256` / `384` / `512`     |
| `ES256`                 | `ECC_NIST_P256`                             | `ECDSA_SHA_256`                          |
| `ES384`                 | `ECC_NIST_P384`                             | `ECDSA_SHA_384`                          |
| `ES512`                 | `ECC_NIST_P521`                             | `ECDSA_SHA_512`                          |
| `ES256K`                | `ECC_SECG_P256K1`                           | `ECDSA_SHA_256`                          |
| `EdDSA`                 | `ECC_NIST_EDWARDS25519`                     | `ED25519_SHA_512`                        |

Every algorithm can sign in both installations. Verifying needs `pyjwt-aws-kms[verify]`.
[ML-DSA](#ml-dsa) is planned.

The KMS key's usage must be `SIGN_VERIFY`. Whenever the library fetches the public key, it checks
the usage KMS reports, and raises `jwt.InvalidKeyError` for anything else (an encryption or key
agreement key, say). That applies to every verification, and to signing with `ES256` or `ES256K`.
`key.signing_algorithms()` returns the signing algorithms KMS reports for the key.

Signing with an algorithm that doesn't match the key (for example `RS256` with an EC key) makes KMS
reject the request, and boto3 raises its usual `ClientError`. `ES256` and `ES256K` are checked before
KMS is called, as described next.

### Signing with ES256 and ES256K

`ES256` and `ES256K` use the same KMS signing algorithm (`ECDSA_SHA_256`), so KMS can't tell them
apart. Given an `ECC_SECG_P256K1` key and `ES256` (or an `ECC_NIST_P256` key and `ES256K`), it would
sign without complaint, producing a token that correct verifiers reject.

To prevent that, the library checks the key spec that KMS reports before signing with either
algorithm, and raises `jwt.InvalidKeyError` if it doesn't match. This needs **`kms:GetPublicKey` as
well as `kms:Sign`**. The key information is fetched once per `KMSKey`, then cached. The signature
is then requested from the key that was checked, by its key ARN, even if `KMSKey` was given an alias
(see [Aliases](#aliases)).

If you're sure the key matches the algorithm, you can opt out and sign with only `kms:Sign`:

```python
key = KMSKey("arn:aws:kms:eu-west-2:111122223333:key/1234abcd-...", check_curve_on_sign=False)
```

Opting out only affects signing. Verification always checks the key's family and curve. The
setting has no effect on other algorithms, which never fetch the public key to sign.

## Permissions

The IAM principal needs, on the KMS key:

| To do this | Permission |
|------------|------------|
| Sign (`jwt.encode`) with `ES256` or `ES256K` | `kms:Sign` and `kms:GetPublicKey` (called once per `KMSKey`, then cached) |
| Sign with `ES256` or `ES256K`, using `check_curve_on_sign=False` | `kms:Sign` |
| Sign with any other algorithm | `kms:Sign` |
| Verify with the `KMSKey` (`jwt.decode`) | `kms:GetPublicKey` (called once per `KMSKey`, then cached) |
| `key.public_key()`, `key.signing_algorithms()` | `kms:GetPublicKey` (cached as above) |

Example policy statement:

```json
{
  "Effect": "Allow",
  "Action": ["kms:Sign", "kms:GetPublicKey"],
  "Resource": "arn:aws:kms:eu-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
}
```

A service that only issues tokens needs just `kms:Sign`, unless it uses `ES256` or `ES256K` without
[opting out of the curve check](#signing-with-es256-and-es256k). One that only verifies needs just
`kms:GetPublicKey`, or no AWS access at all if you hand it the public key.

IAM resource ARNs refer to the key, not its alias, so use the key ARN in policies even if your code
uses an alias. `ES256` and `ES256K` signing with the curve check sends KMS the key ARN rather than
the alias, so a policy condition on `kms:RequestAlias` will not match those requests.

## How signing works

- **Digests are computed locally.** For every algorithm except EdDSA, the library hashes the JWT's
  signing input with Python's `hashlib` (SHA-256, SHA-384 or SHA-512, as the algorithm requires) and
  sends KMS only the digest (`MessageType=DIGEST`). KMS never sees your token contents, and there is
  no size limit on the payload.
- **EdDSA** is the exception: KMS has no digest mode for Ed25519 (`ED25519_SHA_512`), so the JWT's
  signing input itself is sent (`MessageType=RAW`). This is standard Ed25519, so tokens interoperate
  with any EdDSA verifier. KMS's prehashed variant (`ED25519_PH_SHA_512`) would not, and is not used.
  KMS limits `RAW` messages to 4096 bytes, so a larger token raises `ValueError` before any request is
  made.
- **ECDSA** signatures come back from KMS in DER form. They are converted with `pyasn1` to the
  fixed-width `r || s` form that JWS requires (32 bytes each for `ES256` and `ES256K`, 48 for
  `ES384`, 66 for `ES512`). KMS is trusted to produce valid signatures, so the conversion only makes
  sure it is unambiguous: it accepts only the canonical DER encoding of exactly two positive integers
  that fit the width, with nothing after them, and it rejects over-long input before parsing.
  Anything else raises `ValueError`.
- **Verification** is done locally by PyJWT's own algorithm (with `cryptography`), using the
  public key from `GetPublicKey`. KMS's `Verify` API is never called. Verification is the only
  thing that loads the public key into `cryptography`; fetching and checking it don't need it.

## Caching, aliases and revocation

A `KMSKey` fetches its public key and metadata from KMS the first time they are needed, then keeps
them for the life of the object. Concurrent first uses share a single request. There is no expiry and
no refresh: create a new `KMSKey` to get fresh information. Verification never asks KMS again, which
keeps it fast, free of per-token cost and independent of AWS availability, but it does **not** track
later changes in KMS.

### Revocation

A `KMSKey` that has fetched its public key keeps accepting tokens signed by that key after any of
these:

- disabling the KMS key, or scheduling it for deletion
- removing the IAM permissions for `kms:GetPublicKey`
- deleting the alias, or pointing it at a different key

Disabling or deleting a KMS key stops new tokens being signed with it. It does not revoke trust in
tokens already signed, or in its public key wherever that has been cached or published. To stop
trusting a key, stop using every `KMSKey` (and every copy of the public key) that refers to it:
typically by deploying new configuration and restarting. Keep token lifetimes (`exp`) short so that
tokens signed before a key was withdrawn expire soon after.

### Aliases

An alias is a movable name for a key, and KMS may take a moment to apply a change to one. What the
library does with an alias depends on the operation:

- **Ordinary signing follows the alias.** For every algorithm except `ES256` and `ES256K` with the
  curve check, the alias is passed to KMS on every call, so tokens are signed with whichever key the
  alias names at the time, even if a public key was cached earlier.
- **Key-dependent signing uses the key it checked.** `ES256` and `ES256K` signing depends on the
  key spec the library checked, so it signs with that key's ARN, not the alias. If the alias moves
  between the check and the signature, the token is still signed by the checked key, never by an
  unchecked one. (Future [ML-DSA](#ml-dsa) signing will work the same way.)
- **Verification uses the cached public key**: the key the alias named when the `KMSKey` first
  fetched it.

So after an alias moves, a long-lived `KMSKey` may sign with one key and verify with another, and
reject its own tokens. For that reason:

- Use a key ARN when you need a stable key identity. `key.public_key().key_arn` gives the ARN of the
  key an alias names (when first fetched).
- If you rotate by moving an alias, create new `KMSKey` objects afterwards (for example by
  restarting), in signers and verifiers alike.

### Key rotation and `kid`

The library does not manage rotation or `kid` values; that is up to your application. A typical
approach:

- Give each key a stable `kid`, for example its KMS key ID, and set it when signing
  (`headers={"kid": ...}`). A key ARN also works as a `kid`, but it reveals your AWS account ID and
  region to anyone who reads a token. An alias makes a poor `kid`, because the same name can come to
  mean two keys.
- To rotate, start signing with a new key (and new `kid`), while verifiers keep the old key, chosen by
  `kid`, until every token signed with it has expired.
- Previously issued tokens need the old public key until they expire, so don't schedule the old KMS
  key's deletion until then (or keep a copy of its public key).

## Using your own `PyJWT` / `PyJWS` instance

By default `register_algorithms()` registers on PyJWT's global registry, which is what
`jwt.encode` and `jwt.decode` use. To keep it contained, register on a `PyJWS` instance instead:

```python
import jwt
from pyjwt_aws_kms import register_algorithms

jws = jwt.PyJWS(algorithms=["ES256"])
register_algorithms(jws)

jws.encode(b'{"sub":"x"}', key, algorithm="ES256")
```

`register_algorithms()` never adds an algorithm that an instance was deliberately created without:

- An algorithm the instance has is wrapped. Only the algorithms enabled on a
  `PyJWS(algorithms=[...])` instance are wrapped.
- An algorithm the instance lacks is added only if it was asked for. On the global registry,
  that means every algorithm, if PyJWT is missing them because `cryptography` isn't installed.
  An algorithm unregistered from the global registry when `cryptography` is installed is not
  added back. On a `PyJWS`, it means the names passed in `algorithms=[...]`.

So without `cryptography`, a plain `jwt.PyJWS()` (whose defaults then include no asymmetric
algorithms) gets none. List the ones you want: `jwt.PyJWS(algorithms=["ES256"])`.

Calling `register_algorithms()` more than once is safe, as is calling it while other threads are
encoding or decoding.

## Not supported

This library is deliberately limited to signing with asymmetric KMS keys:

- **HMAC** (`HS256`/`384`/`512`), and KMS's `GenerateMac`/`VerifyMac`.
- **KMS's `Verify` API.** Verification is always local. KMS is not used as a fallback, even
  without `cryptography`.
- **Key management**: rotation, cache expiry or refresh, and shared or distributed caching.
- **Claims and algorithm choice**: the library doesn't add claims or choose an algorithm for you.
- **JWK export of a `KMSKey` itself.** Load `key.public_key().der` with `cryptography` and export
  that instead. JWK import/export of
  ordinary keys through the registered algorithms keeps working (with `cryptography`).
- RSA-OAEP and other encryption keys, SM2, and `ED25519_PH_SHA_512`.

## ML-DSA

KMS supports ML-DSA (FIPS 204) keys, but PyJWT does not yet have ML-DSA algorithms (proposed in
[jpadilla/pyjwt#1256](https://github.com/jpadilla/pyjwt/pull/1256)), so this library doesn't offer
them yet. The planned approach, once PyJWT releases them:

1. Fetch and cache the ML-DSA public key and metadata from KMS, as for `ES256`.
2. Check that the key spec (`ML_DSA_44`, `ML_DSA_65` or `ML_DSA_87`) matches the JWT algorithm.
3. Compute the external message representative μ over the JWS signing input locally, with
   [`mldsa-mu`](https://github.com/bitdull/mldsa-mu-py), a small, pure-Python library.
4. Sign μ with `MessageType=EXTERNAL_MU` and `SigningAlgorithm=ML_DSA_SHAKE_256`, using the ARN of
   the key whose public key was used for μ.
5. Verify through PyJWT's ML-DSA algorithm, as for the other algorithms.

## Local development against Local KMS

[Local KMS](https://github.com/nsmithuk/local-kms) emulates KMS for development and tests. Point
the boto3 client at it:

```python
client = boto3.client(
    "kms",
    endpoint_url="http://localhost:8080",
    region_name="eu-west-2",
    aws_access_key_id="local",  # any value; Local KMS doesn't check them
    aws_secret_access_key="local",
)
key = KMSKey("alias/seed_ecc_nist_p256_sign_verify", client)
```

> **Note:** use Local KMS 4.0.0-rc.2 or later. Earlier releases signed `PS256`/`PS384`/`PS512` with
> the wrong RSA-PSS salt length, so those tokens failed verification in standard libraries.

## Development

The project uses [uv](https://docs.astral.sh/uv/) and hatchling. The dev environment includes
`cryptography`, so it runs every test.

```sh
uv sync                  # create .venv and install dependencies
uv run pytest            # unit tests (+ functional tests if Local KMS is running)
uv run ruff check .
uv run mypy src
```

The tests:

- **`tests/test_core.py` and `tests/test_der.py`** don't use `cryptography`. They run in both
  installations, with a stub KMS client that can't sign. To run them as the core installation does,
  without `cryptography`:

  ```sh
  uv build
  PYJWT_AWS_KMS_CORE_TESTS=true uv run --refresh-package pyjwt-aws-kms --isolated --no-project \
    --with dist/*.whl --with pytest \
    pytest tests/test_core.py tests/test_der.py
  ```

- **`tests/test_kms.py`** (marked `verify`) uses an in-process fake KMS client backed by real
  `cryptography` keys, and verifies tokens locally.
- **`tests/test_local_kms.py`** (marked `integration`) runs against a real KMS endpoint and is
  skipped if none is reachable, or fails if `REQUIRE_KMS=true`. KMS's `Verify` API checks every
  signature, so these tests also run without `cryptography` (`-m "not verify"`).

To run the functional tests against Local KMS, start it with the seed file, then run pytest:

```sh
./run-local-kms.sh       # needs Docker; listens on 127.0.0.1:8080
uv run pytest tests/test_local_kms.py
```

To run the same tests against real AWS KMS, set `REAL_KMS=true` and provide credentials the usual
way (environment variables, a profile, SSO). The region defaults to `eu-west-2`, or set
`AWS_REGION`:

```sh
REAL_KMS=true uv run pytest tests/test_local_kms.py
```

The aliases listed in `CASES` in `tests/test_local_kms.py` (for example
`alias/seed_rsa_2048_sign_verify`) must exist in that account and region. They match the keys
seeded into the Local KMS image. The identity needs `kms:DescribeKey`, `kms:GetPublicKey`,
`kms:Sign` and `kms:Verify` on them. Tests that create keys are skipped against real AWS.

## Licence

[MIT](LICENSE)
