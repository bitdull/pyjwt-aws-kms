# AWS KMS

[Back to the main README](../README.md)

Sign JWTs with asymmetric AWS KMS keys. AWS signing requires no native Python
extensions, making it suitable for lightweight containers and Lambda.

## Installation

To sign JWTs:

```sh
pip install 'pyjwt-kms[aws]'
```

To sign and verify JWTs:

```sh
pip install 'pyjwt-kms[aws,verify]'
```

## Quick start

```python
from datetime import UTC, datetime, timedelta

import jwt
from pyjwt_kms import register_kms_algorithms
from pyjwt_kms.providers.aws import AwsKmsKey

register_kms_algorithms()

key = AwsKmsKey("arn:aws:kms:eu-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab")
token = jwt.encode(
    {"sub": "user-123", "exp": datetime.now(UTC) + timedelta(minutes=1)},
    key,
    algorithm="ES384",
)
claims = jwt.decode(token, key, algorithms=["ES384"])
```

Use an ECC_NIST_P384 key with SIGN_VERIFY usage for this example.

## Key identifiers and credentials

The first argument is anything KMS accepts as a `KeyId`: a key ID, a key ARN, an alias name or an
alias ARN. A key ARN names one key for good; an alias can be moved to another key. See
[Aliases](#aliases) before using an alias.

A `AwsKmsKey` creates a default boto3 KMS client on first use. To control the region, credentials,
retries or endpoint, pass your own:

```python
import boto3

client = boto3.client("kms", region_name="eu-west-2")
key = AwsKmsKey("arn:aws:kms:eu-west-2:111122223333:key/1234abcd-...", client)
```

Reuse one `AwsKmsKey` per KMS key rather than creating one per request, so the cached public key is
reused.

> **Signing with `ES256` or `ES256K`** needs `kms:GetPublicKey` as well as `kms:Sign`, unless you
> opt out with `AwsKmsKey(..., check_curve_on_sign=False)`. See
> [Signing with ES256 and ES256K](#signing-with-es256-and-es256k).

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

Every algorithm can sign in both installations. Verifying needs `pyjwt-kms[aws,verify]`.
ML-DSA is not currently supported.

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
well as `kms:Sign`**. The key information is fetched once per `AwsKmsKey`, then cached. The signature
is then requested from the key that was checked, by its key ARN, even if `AwsKmsKey` was given an alias
(see [Aliases](#aliases)).

If you're sure the key matches the algorithm, you can opt out and sign with only `kms:Sign`:

```python
key = AwsKmsKey("arn:aws:kms:eu-west-2:111122223333:key/1234abcd-...", check_curve_on_sign=False)
```

Opting out only affects signing. Verification always checks the key's family and curve. The
setting has no effect on other algorithms, which never fetch the public key to sign.

## Permissions

The IAM principal needs, on the KMS key:

| To do this | Permission |
|------------|------------|
| Sign (`jwt.encode`) with `ES256` or `ES256K` | `kms:Sign` and `kms:GetPublicKey` (called once per `AwsKmsKey`, then cached) |
| Sign with `ES256` or `ES256K`, using `check_curve_on_sign=False` | `kms:Sign` |
| Sign with any other algorithm | `kms:Sign` |
| Verify with the `AwsKmsKey` (`jwt.decode`) | `kms:GetPublicKey` (called once per `AwsKmsKey`, then cached) |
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
  no AWS KMS RAW-message size limit on the payload.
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

## Public key metadata

```python
public_key = key.public_key()
public_key.der                 # DER-encoded SubjectPublicKeyInfo
public_key.algorithms          # supported JWT algorithm names
public_key.key_arn             # concrete key ARN
public_key.key_spec            # e.g. "ECC_NIST_P384"
public_key.signing_algorithms  # native KMS signing algorithms
```

A key with usage other than SIGN_VERIFY raises `jwt.InvalidKeyError` when its
public key is fetched. AWS API failures propagate as botocore exceptions.

## Aliases

An alias is a movable name for a key, and KMS may take a moment to apply a change to one. What the
library does with an alias depends on the operation:

- **Ordinary signing follows the alias.** For every algorithm except `ES256` and `ES256K` with the
  curve check, the alias is passed to KMS on every call, so tokens are signed with whichever key the
  alias names at the time, even if a public key was cached earlier.
- **Key-dependent signing uses the key it checked.** `ES256` and `ES256K` signing depends on the
  key spec the library checked, so it signs with that key's ARN, not the alias. If the alias moves
  between the check and the signature, the token is still signed by the checked key, never by an
  unchecked one.
- **Verification uses the cached public key**: the key the alias named when the `AwsKmsKey` first
  fetched it.

So after an alias moves, a long-lived `AwsKmsKey` may sign with one key and verify with another, and
reject its own tokens. For that reason:

- Use a key ARN when you need a stable key identity. `key.public_key().key_arn` gives the ARN of the
  key an alias names (when first fetched).
- If you rotate by moving an alias, create new `AwsKmsKey` objects afterwards (for example by
  restarting), in signers and verifiers alike.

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
key = AwsKmsKey("alias/seed_ecc_nist_p384_sign_verify", client)
```

> **Note:** use Local KMS 4.0.0-rc.2 or later. Earlier releases signed `PS256`/`PS384`/`PS512` with
> the wrong RSA-PSS salt length, so those tokens failed verification in standard libraries.

For general caching, verification, rotation and security guidance, see the
[main README](../README.md).
