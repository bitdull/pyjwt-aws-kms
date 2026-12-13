# Google Cloud KMS

[Back to the main README](../README.md)

> [!NOTE]
> Support for this provider is currently in beta. Validate signing and
> verification in your own environment before production use.

## Installation

To sign JWTs:

```sh
pip install 'pyjwt-kms[gcp]'
```

To sign and verify JWTs:

```sh
pip install 'pyjwt-kms[gcp,verify]'
```

The Google SDK
may install native dependencies, including cryptography, even for signing-only
applications.

## Quick start

```python
from datetime import UTC, datetime, timedelta

import jwt
from pyjwt_kms import register_kms_algorithms
from pyjwt_kms.providers.gcp import GcpKmsKey

register_kms_algorithms()

key = GcpKmsKey(
    "projects/my-project/locations/europe-west2/keyRings/application-keys/"
    "cryptoKeys/jwt-signing/cryptoKeyVersions/1"
)
token = jwt.encode(
    {"sub": "user-123", "exp": datetime.now(UTC) + timedelta(minutes=1)},
    key,
    algorithm="ES384",
)
claims = jwt.decode(token, key, algorithms=["ES384"])
```

Use an ASYMMETRIC_SIGN key version configured with EC_SIGN_P384_SHA384
for this example. Local verification requires cryptography.

## Key identifiers and credentials

Use the complete, versioned resource name:

```text
projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>/cryptoKeyVersions/<version>
```

The key ring groups keys; the CryptoKey groups their versions. The
CryptoKeyVersion identifies the actual signing key. Asymmetric signing does
not have a primary version, so an unversioned CryptoKey name is not accepted.

By default, the Google SDK uses Application Default Credentials. Pass a
configured client to select your own credentials, endpoint or client options:

```python
from google.cloud import kms

client = kms.KeyManagementServiceClient()
key_id = client.crypto_key_version_path(
    "my-project", "europe-west2", "application-keys", "jwt-signing", "1"
)
key = GcpKmsKey(key_id, client=client)
```

## Supported algorithms

The signing algorithm is configured on the key version in Cloud KMS, rather
than selected by the signing API request.

| JWT algorithm | Cloud KMS algorithm |
| --- | --- |
| RS256 | RSA_SIGN_PKCS1_2048_SHA256, RSA_SIGN_PKCS1_3072_SHA256, RSA_SIGN_PKCS1_4096_SHA256 |
| RS512 | RSA_SIGN_PKCS1_4096_SHA512 |
| PS256 | RSA_SIGN_PSS_2048_SHA256, RSA_SIGN_PSS_3072_SHA256, RSA_SIGN_PSS_4096_SHA256 |
| PS512 | RSA_SIGN_PSS_4096_SHA512 |
| ES256 | EC_SIGN_P256_SHA256 |
| ES384 | EC_SIGN_P384_SHA384 |
| ES256K | EC_SIGN_SECP256K1_SHA256 |

Only these mappings are currently implemented. Availability depends on the
key's protection level and service support.

## Algorithm discovery

By default, the first signature or verification retrieves the public key and
its configured algorithm. Both are cached for the lifetime of the object.
The JWT algorithm must match the discovered configuration before signing.

This matters because, for example, RS256 and PS256 both hash with SHA-256,
but use different RSA padding. Cloud KMS determines the padding from its key
configuration, not from the signing request.

For signing-only IAM permissions, explicitly supply the exact Cloud KMS
algorithm:

```python
key = GcpKmsKey(key_id, key_algorithm="EC_SIGN_P384_SHA384")
```

This avoids the public key lookup during signing. The caller is responsible for
ensuring the configuration matches the real key version. A wrong declaration
can produce an invalid JWT. If the public key is subsequently fetched for
verification, the actual algorithm is checked against the explicit value.

## Permissions

| Operation | Required IAM permission |
| --- | --- |
| Signing with automatic discovery | cloudkms.cryptoKeyVersions.useToSign and cloudkms.cryptoKeyVersions.viewPublicKey |
| Signing with explicit algorithm | cloudkms.cryptoKeyVersions.useToSign |
| Local verification or public key retrieval | cloudkms.cryptoKeyVersions.viewPublicKey |

Permissions are granted on the parent CryptoKey or an appropriate ancestor,
not directly on individual versions.

## How signing works

The JWT signing input is hashed locally with Python's hashlib. Cloud KMS
receives the digest, not the token contents. ECDSA signatures are converted
from DER into the fixed-width JWS representation. Verification uses the
cached public key locally; there is no remote verification call.

## Rotation and caveats

A key object refers to one version for its lifetime. Create a new object
using the new version's identifier when rotating. The application must
manage JWT kid values and retain old public keys while old tokens remain valid.

Cloud KMS and SDK failures propagate to the caller.

See the [main README](../README.md) for shared caching, verification and
security guidance.
