from __future__ import annotations

import base64
from typing import Any, Dict

from cryptography.hazmat.primitives.asymmetric import rsa

from .keys import KeyRecord


def _b64url_uint(val: int) -> str:
    """Base64url-encode an unsigned integer per JWK requirements."""
    byte_length = (val.bit_length() + 7) // 8 or 1
    raw = val.to_bytes(byte_length, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def public_jwk_from_keyrecord(rec: KeyRecord) -> Dict[str, Any]:
    pub = rec.private_key.public_key()
    numbers: rsa.RSAPublicNumbers = pub.public_numbers()

    return {
        "kty": "RSA",
        "kid": rec.kid,
        "use": "sig",
        "alg": "RS256",
        "n": _b64url_uint(numbers.n),
        "e": _b64url_uint(numbers.e),
        # Helpful metadata (not strictly required, but useful)
        "exp": int(rec.expires_at.timestamp()),
    }

