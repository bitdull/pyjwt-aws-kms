"""Provider-independent JWS algorithm properties."""

# None means the signing input is passed without prehashing.
HASH_ALGORITHMS: dict[str, str | None] = {
    "RS256": "sha256",
    "RS384": "sha384",
    "RS512": "sha512",
    "PS256": "sha256",
    "PS384": "sha384",
    "PS512": "sha512",
    "ES256": "sha256",
    "ES256K": "sha256",
    "ES384": "sha384",
    "ES512": "sha512",
    "EdDSA": None,
}

# Number of bytes in each ECDSA signature component (r and s).
ECDSA_WIDTHS = {
    "ES256": 32,
    "ES256K": 32,
    "ES384": 48,
    "ES512": 66,
}
