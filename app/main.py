from __future__ import annotations

import sqlite3
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request, status
from pydantic import BaseModel

from .db import Database
from .jwks import public_jwk_from_key_record
from .jwt_utils import issue_jwt
from .rate_limiter import AuthRateLimiter

app = FastAPI(title="JWKS Server", version="3.0")

db = Database()
db.init_db()
rate_limiter = AuthRateLimiter(requests_per_second=10)
app.state.db = db
app.state.rate_limiter = rate_limiter


class RegisterRequest(BaseModel):
    username: str
    email: str | None = None


class AuthRequest(BaseModel):
    username: str
    password: str


async def _read_auth_credentials(request: Request) -> AuthRequest:
    auth_header = request.headers.get("authorization")
    if auth_header:
        scheme, _, credentials = auth_header.partition(" ")
        if scheme.lower() == "basic":
            import base64

            try:
                decoded = base64.b64decode(credentials).decode("utf-8")
                username, password = decoded.split(":", 1)
                return AuthRequest(username=username, password=password)
            except Exception as exc:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials") from exc

    content_type = request.headers.get("content-type", "")
    if "application/json" in content_type:
        body = await request.json()
        return AuthRequest.model_validate(body)

    if "application/x-www-form-urlencoded" in content_type or "multipart/form-data" in content_type:
        form = await request.form()
        return AuthRequest(username=str(form.get("username", "")), password=str(form.get("password", "")))

    try:
        body = await request.json()
        return AuthRequest.model_validate(body)
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials") from exc


@app.get("/.well-known/jwks.json")
def get_jwks() -> dict[str, list[dict[str, str]]]:
    return {"keys": [public_jwk_from_key_record(key) for key in db.get_valid_public_keys()]}


@app.post("/register", status_code=status.HTTP_201_CREATED)
def register_user(payload: RegisterRequest) -> dict[str, str | None]:
    if db.get_user_by_username(payload.username) is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username already exists.")

    generated_password = str(uuid4())
    try:
        user = db.create_user(
            username=payload.username,
            email=payload.email,
            password=generated_password,
        )
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username or email already exists.") from exc

    return {
        "username": user.username,
        "email": user.email,
        "password": generated_password,
    }


@app.post("/auth")
async def authenticate(request: Request) -> dict[str, str]:
    client_ip = request.client.host if request.client else "unknown"
    if not rate_limiter.allow(client_ip):
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Too Many Requests")

    payload = await _read_auth_credentials(request)
    user = db.verify_user_credentials(payload.username, payload.password)
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    db.update_last_login(user.id)
    db.log_successful_auth(client_ip, user.id)
    signing_key = db.get_active_signing_key()
    token = issue_jwt(signing_key=signing_key, subject=user.username)
    return {"token": token}
