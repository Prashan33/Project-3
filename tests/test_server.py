import jwt
import pytest
from fastapi.testclient import TestClient

from app.main import app, keystore

client = TestClient(app)


def get_jwks():
    r = client.get("/.well-known/jwks.json")
    assert r.status_code == 200
    return r.json()


def test_jwks_only_contains_unexpired_key():
    jwks = get_jwks()
    kids = [k["kid"] for k in jwks["keys"]]

    assert keystore.active_key().kid in kids
    assert keystore.expired_key().kid not in kids


def test_auth_returns_valid_jwt_signed_by_active_key_and_kid_in_header():
    r = client.post("/auth")
    assert r.status_code == 200
    token = r.json()["token"]

    header = jwt.get_unverified_header(token)
    assert header["kid"] == keystore.active_key().kid

    jwks = get_jwks()
    jwk = next(k for k in jwks["keys"] if k["kid"] == header["kid"])
    public_key = jwt.algorithms.RSAAlgorithm.from_jwk(jwk)

    payload = jwt.decode(token, public_key, algorithms=["RS256"])
    assert payload["sub"] == "fake-user"


def test_auth_expired_query_param_issues_expired_token_and_not_in_jwks():
    r = client.post("/auth?expired=true")
    assert r.status_code == 200
    token = r.json()["token"]

    header = jwt.get_unverified_header(token)
    assert header["kid"] == keystore.expired_key().kid

    jwks = get_jwks()
    kids = [k["kid"] for k in jwks["keys"]]
    assert header["kid"] not in kids

    pub = keystore.expired_key().private_key.public_key()

    # Should raise expired signature error normally
    with pytest.raises(jwt.ExpiredSignatureError):
        jwt.decode(token, pub, algorithms=["RS256"])

    # Should verify signature if we ignore expiration
    payload = jwt.decode(token, pub, algorithms=["RS256"], options={"verify_exp": False})
    assert payload["sub"] == "fake-user"


def test_http_methods_status_codes():
    r = client.get("/auth")
    assert r.status_code == 405

    r = client.post("/jwks")
    assert r.status_code == 405

