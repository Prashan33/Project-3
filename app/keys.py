from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from cryptography.hazmat.primitives.asymmetric import rsa


@dataclass(frozen=True)
class KeyRecord:
    kid: str
    private_key: rsa.RSAPrivateKey
    expires_at: datetime  # UTC
