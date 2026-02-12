from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict

import jwt  # PyJWT

from .keys import KeyRecord


def issue_jwt(rec: KeyRecord, expired: bool) -> str:
    now = datetime.now(timezone.utc)

    # If expired=True, use the key's expiry (already in the past)
    # Otherwise issue a short-lived token
    exp_dt = rec.expires_at if expired else (now + timedelta(minutes=5))

    payload: Dict[str, Any] = {
        "sub": "fake-user",
        "iat": int(now.timestamp()),
        "exp": int(exp_dt.timestamp()),
    }

    token = jwt.encode(
        payload,
        rec.private_key,
        algorithm="RS256",
        headers={"kid": rec.kid, "alg": "RS256", "typ": "JWT"},
    )
    return token

