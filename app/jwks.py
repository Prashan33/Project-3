from __future__ import annotations

import base64
from typing import Any

from cryptography.hazmat.primitives.asymmetric import rsa

from .keys import KeyRecord


def _b64url_uint(value: int) -> str:
    byte_length = (value.bit_length() + 7) // 8 or 1
    raw = value.to_bytes(byte_length, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def public_jwk_from_key_record(record: KeyRecord) -> dict[str, Any]:
    public_numbers: rsa.RSAPublicNumbers = record.private_key.public_key().public_numbers()
    return {
        "kty": "RSA",
        "kid": record.kid,
        "use": "sig",
        "alg": "RS256",
        "n": _b64url_uint(public_numbers.n),
        "e": _b64url_uint(public_numbers.e),
    }
