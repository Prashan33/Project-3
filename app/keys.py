from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import List, Optional
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric import rsa


@dataclass(frozen=True)
class KeyRecord:
    kid: str
    private_key: rsa.RSAPrivateKey
    expires_at: datetime  # UTC


class KeyStore:
    """
    Holds an active key (unexpired) and an expired key.
    JWKS endpoint returns only unexpired public keys.
    """

    def __init__(self) -> None:
        now = datetime.now(timezone.utc)

        self._active = KeyRecord(
            kid=str(uuid4()),
            private_key=rsa.generate_private_key(public_exponent=65537, key_size=2048),
            expires_at=now + timedelta(days=1),
        )

        self._expired = KeyRecord(
            kid=str(uuid4()),
            private_key=rsa.generate_private_key(public_exponent=65537, key_size=2048),
            expires_at=now - timedelta(days=1),
        )

    def active_key(self) -> KeyRecord:
        return self._active

    def expired_key(self) -> KeyRecord:
        return self._expired

    def unexpired_keys(self) -> List[KeyRecord]:
        now = datetime.now(timezone.utc)
        keys: List[KeyRecord] = []
        if self._active.expires_at > now:
            keys.append(self._active)
        return keys

    def get_by_kid(self, kid: str) -> Optional[KeyRecord]:
        if kid == self._active.kid:
            return self._active
        if kid == self._expired.kid:
            return self._expired
        return None

