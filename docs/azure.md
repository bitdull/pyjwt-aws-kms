# Azure Key Vault and Managed HSM

[Back to the main README](../README.md)

> [!NOTE]
> Support for this provider is currently in beta. Validate signing and
> verification in your own environment before production use.

## Installation

To sign JWTs:

```sh
pip install 'pyjwt-kms[azure]'
```

To sign and verify JWTs:

```sh
pip install 'pyjwt-kms[azure,verify]'
```

The Azure SDK
may install cryptography or other native dependencies even for signing-only
applications.

## Quick start

```python
from datetime import UTC, datetime, timedelta

import jwt
from pyjwt_kms import register_kms_algorithms
from pyjwt_kms.providers.azure import AzureKmsKey

register_kms_algorithms()

key = AzureKmsKey(
    "https://my-vault.vault.azure.net/keys/jwt-signing/"
    "0123456789abcdef0123456789abcdef"
)
token = jwt.encode(
    {"sub": "user-123", "exp": datetime.now(UTC) + timedelta(minutes=1)},
    key,
    algorithm="ES384",
)
claims = jwt.decode(token, key, algorithms=["ES384"])
```

Use a P-384 signing key for this example, with sign and verify key operations
as appropriate. Local verification requires cryptography.

## Key identifiers

The library accepts native HTTPS key identifiers for Key Vault and Managed HSM.

```text
https://<vault>.vault.azure.net/keys/<name>/<version>
https://<vault>.vault.azure.net/keys/<name>

https://<hsm>.managedhsm.azure.net/keys/<name>/<version>
https://<hsm>.managedhsm.azure.net/keys/<name>
```

A versioned URL identifies a specific key version. An unversioned URL is
resolved on first use, and the returned version is pinned for the lifetime
of the object. Both signing and verification then use that same version.

```python
key = AzureKmsKey("https://my-vault.vault.azure.net/keys/jwt-signing")
```

Create a new key object to pick up rotation. A versioned URL avoids the initial
metadata request for signing.

## Credentials

By default, the library creates an Azure DefaultAzureCredential on first use.
To use a specific credential, pass it to the constructor:

```python
from azure.identity import ManagedIdentityCredential

key = AzureKmsKey(key_id, credential=ManagedIdentityCredential())
```

Configured CryptographyClient and KeyClient instances can also be supplied
using the crypto_client and key_client keyword arguments. They must refer to
the same trusted vault and key; for an unversioned identifier the supplied
cryptography client must identify the resolved version.

## Supported algorithms

| JWT algorithm | Azure key type or curve |
| --- | --- |
| RS256, RS384, RS512 | RSA or RSA-HSM (at least 2048 bits) |
| PS256, PS384, PS512 | RSA or RSA-HSM (at least 2048 bits) |
| ES256 | P-256 |
| ES384 | P-384 |
| ES512 | P-521 |
| ES256K | P-256K |

EC keys may be software-backed or HSM-backed, subject to service support.
The JWT algorithm is passed to Azure's signing API. Not every curve or
algorithm is available on every service or protection tier. EdDSA and ML-DSA
are not currently implemented.

## Permissions

| Operation | Required key data-plane operations |
| --- | --- |
| Signing with versioned URL | sign |
| Signing with unversioned URL | get and sign |
| Local verification or public key retrieval | get |

Grant the applicable permissions through Azure RBAC, Key Vault access policies
or Managed HSM local RBAC, according to the service's authorisation model.
The key's permitted operations must also allow the intended use; the library
checks for the verify key operation when retrieving a public key for local
verification. No remote verify permission is needed for local verification.

## How signing works

The library hashes the JWT signing input locally using hashlib and passes
the digest to Azure's CryptographyClient. Azure ECDSA signatures are already
in the fixed-width JWS representation, so no DER signature conversion is needed.
The library checks their length.

Azure exposes public key material in JWK form. The library constructs a
DER-encoded SubjectPublicKeyInfo from the RSA modulus and exponent or EC
coordinates, then caches it for local verification.

## Rotation and caveats

Unversioned identifiers are pinned rather than continuously refreshed. Create
a new key object to discover a new version, and use a distinct application
kid for each signing key. Previously issued tokens still need their old
public keys.

Use trusted, configured key URLs. Azure SDK and service failures propagate to
the caller.

See the [main README](../README.md) for shared caching, verification and
security guidance.
