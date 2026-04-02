from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jwt

from .keys import KeyRecord


def issue_jwt(signing_key: KeyRecord, subject: str, lifetime_minutes: int = 5) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=lifetime_minutes)).timestamp()),
    }
    return jwt.encode(
        payload,
        signing_key.private_key,
        algorithm="RS256",
        headers={"kid": signing_key.kid, "alg": "RS256", "typ": "JWT"},
    )
