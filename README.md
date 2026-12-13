# pyjwt-kms

Sign JSON Web Tokens (JWTs) with PyJWT using asymmetric keys held in cloud key
management services, without exposing private key material to your application.

## Choose your provider

| Provider | Installation | Documentation |
| --- | --- | --- |
| AWS KMS | `pip install 'pyjwt-kms[aws]'` | [AWS KMS guide](docs/aws.md) |
| Google Cloud KMS | `pip install 'pyjwt-kms[gcp]'` | [Google Cloud KMS guide](docs/gcp.md) |
| Azure Key Vault and Managed HSM | `pip install 'pyjwt-kms[azure]'` | [Azure guide](docs/azure.md) |

Each guide explains the provider's native key identifiers, credentials,
supported algorithms, permissions and provider-specific caveats.

### Supported algorithms

| JWT algorithm | AWS KMS | Google Cloud KMS | Azure |
| --- | :---: | :---: | :---: |
| `RS256` | ✅ | ✅ | ✅ |
| `RS384` | ✅ | ❌ | ✅ |
| `RS512` | ✅ | ✅ | ✅ |
| `PS256` | ✅ | ✅ | ✅ |
| `PS384` | ✅ | ❌ | ✅ |
| `PS512` | ✅ | ✅ | ✅ |
| `ES256` | ✅ | ✅ | ✅ |
| `ES256K` | ✅ | ✅ | ✅ |
| `ES384` | ✅ | ✅ | ✅ |
| `ES512` | ✅ | ❌ | ✅ |
| `EdDSA` | ✅ | ❌ | ❌ |

✅ Supported by this library. ❌ Not currently supported by this library.
Support depends on the key type, configuration and service availability.
See the provider guides for details.

> [!WARNING]
> Just because you can use a 256-bit elliptic curve doesn't mean you have to.
> Consider `ES384` for new applications where compatibility permits, particularly
> if you want a greater classical security margin.
>
> Neither is post-quantum secure.

## Requirements and installation

- Python 3.12 or later.
- PyJWT 2.15.1 or later, below version 3.
- The SDK for your chosen provider.

Signing is supported by default when installing your chosen provider extra.

To also support JWT verification, include the `verify` extra:

```sh
pip install 'pyjwt-kms[aws,verify]'
pip install 'pyjwt-kms[gcp,verify]'
pip install 'pyjwt-kms[azure,verify]'
```

The `verify` extra is provider-independent and works with all supported KMS
providers. It installs `cryptography` through PyJWT's `crypto` extra. If
`cryptography` is already installed, no additional dependency is needed.

Multiple provider extras can coexist. The `all` extra installs every provider
and verification support.

The shared signing implementation does not require cryptography. Individual
provider SDKs may introduce native dependencies; consult the provider guide.

## Usage

Register the KMS algorithms once at application start-up:

```python
from pyjwt_kms import register_kms_algorithms

register_kms_algorithms()
```

Choose one of the three provider keys below, importing only the provider you
intend to use. Everything after key creation is ordinary PyJWT:

```python
from datetime import UTC, datetime, timedelta

import jwt
from pyjwt_kms.providers.aws import AwsKmsKey
from pyjwt_kms.providers.gcp import GcpKmsKey
from pyjwt_kms.providers.azure import AzureKmsKey

# Choose one of these three alternatives:
key = AwsKmsKey("alias/jwt-signing")
key = GcpKmsKey("projects/my-project/locations/global/keyRings/my-ring/cryptoKeys/jwt-signing/cryptoKeyVersions/1")
key = AzureKmsKey("https://my-vault.vault.azure.net/keys/jwt-signing")

# From here on, it's just the PyJWT API you already know.
token = jwt.encode(
    {
        "sub": "user-123",
        "iss": "https://example.com",
        "exp": datetime.now(UTC) + timedelta(minutes=1),
    },
    key,
    algorithm="ES384",
    headers={"kid": "signing-key-2026-01"},
)

claims = jwt.decode(
    token,
    key,
    algorithms=["ES384"],
    issuer="https://example.com",
    options={"require": ["exp"]},
)
```

Choose an algorithm supported by the actual cloud key. The library does not
choose an algorithm, add claims or set a kid automatically.

Ordinary PyJWT keys (PEM, cryptography keys and PyJWK) continue to work through
the original algorithms when cryptography is available. HMAC and none are
left untouched.

## How it works

The library wraps PyJWT's asymmetric algorithms and delegates signing to the
provider when given a ProviderKey. Private keys remain in the cloud service.

For supported RSA and ECDSA algorithms the signing input is hashed locally
with hashlib, and only the digest is sent to the provider. Algorithms requiring
raw input are documented in their respective provider guides.

Verification is always local using PyJWT's original algorithms. The public
key and supported algorithm identifiers are retrieved on first use and cached.
Remote verification APIs are never called.

## Public keys and verification

```python
public_key = key.public_key()
public_key.der         # DER-encoded SubjectPublicKeyInfo
public_key.algorithms  # supported JWT algorithm identifiers
```

Some providers expose additional metadata. Public key retrieval requires the
appropriate cloud permission, but does not itself require local cryptography.

Anyone with the public key can verify the JWT without access to the cloud
provider or this library:

```python
from cryptography.hazmat.primitives.serialization import load_der_public_key

local_key = load_der_public_key(key.public_key().der)
claims = jwt.decode(token, local_key, algorithms=["ES384"])
```

## Caching, rotation and revocation

Reuse key objects rather than constructing one for each request. Public keys
are cached for the lifetime of an object, and concurrent initial retrievals
share a single successful fetch. There is no cache expiry or refresh.

**Disabling or deleting a remote key does not revoke trust in a cached public
key.** Local verification remains possible even if the cloud service is
unavailable or permissions are removed. To withdraw trust, remove the key
from verifier configuration and discard cached copies.

Provider-specific alias and version resolution rules differ. Read the
provider guide before using a movable or unversioned identifier.

For rotation:

- Assign each signing key a stable application-defined kid.
- Maintain a trusted mapping from kid to verification key.
- Start signing with a new key and a new kid.
- Retain old verification keys until their tokens expire, unless trust needs
  to be withdrawn immediately.

The library does not manage rotation, key selection or revocation. Keep token
lifetimes short and validate the claims required by your application.

## Security and error handling

Only accept explicitly configured, appropriate asymmetric algorithms when
verifying. Never derive the allowlist from the incoming token. Treat kid as
untrusted input: look it up in a trusted mapping instead of passing it directly
to a cloud SDK or provider constructor.

An incompatible JWT algorithm is rejected with jwt.InvalidAlgorithmError during
verification. Invalid key configuration and cloud API failures can raise
separate key or SDK exceptions; do not confuse operational failures with
invalid tokens. To detect public key retrieval failures at start-up, call
key.public_key() before serving requests.

## Using a dedicated PyJWS instance

By default registration targets PyJWT's global registry. To restrict
registration to a separate instance:

```python
import jwt
from pyjwt_kms import register_kms_algorithms

jws = jwt.PyJWS(algorithms=["ES384"])
register_kms_algorithms(jws)

jws.encode(b'{"sub":"x"}', key, algorithm="ES384")
```

Registration wraps enabled asymmetric algorithms and is idempotent. Without
cryptography, explicitly list the asymmetric algorithms needed on a dedicated
PyJWS instance. Registration uses PyJWT's private registry to replace existing
algorithms without temporarily unregistering them.

## Scope and limitations

- Asymmetric signing only; no HMAC-backed KMS signing or encryption.
- Local verification only; no remote verification fallback.
- No automatic key rotation, cache refresh or distributed caching.
- No automatic claims, key selection or algorithm selection.
- No direct JWK export of provider key objects. Load the DER public key and
  export that instead.
- ML-DSA is not currently implemented.

## Development

The project uses [uv](https://docs.astral.sh/uv/) and hatchling.

```sh
uv sync --all-extras
uv run pytest
uv run ruff check .
uv run mypy src
```

The test suite includes signing-only tests, local cryptographic verification,
mocked provider clients and AWS functional tests against Local KMS. See the
[AWS guide](docs/aws.md) for local emulator configuration.

## Licence

[MIT](LICENSE)
