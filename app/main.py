from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .jwks import public_jwk_from_keyrecord
from .keys import KeyStore
from .jwt_utils import issue_jwt

app = FastAPI(title="JWKS Server", version="1.0")

keystore = KeyStore()


@app.get("/.well-known/jwks.json")
@app.get("/jwks")
def jwks():
    keys = [public_jwk_from_keyrecord(k) for k in keystore.unexpired_keys()]
    return {"keys": keys}


@app.post("/auth")
async def auth(request: Request):
    # If the "expired" query parameter exists, issue an expired JWT
    expired_requested = "expired" in request.query_params

    if expired_requested:
        rec = keystore.expired_key()
        token = issue_jwt(rec, expired=True)
    else:
        rec = keystore.active_key()
        token = issue_jwt(rec, expired=False)

    return JSONResponse(status_code=200, content={"token": token})

