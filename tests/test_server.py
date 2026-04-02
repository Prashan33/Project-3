import itertools
import sqlite3
from uuid import UUID

import jwt


def test_register_success(client, app_module):
    response = client.post("/register", json={"username": "alice", "email": "alice@example.com"})

    assert response.status_code == 201
    payload = response.json()
    assert payload["username"] == "alice"
    assert payload["email"] == "alice@example.com"
    UUID(payload["password"])

    with sqlite3.connect(app_module.db.db_path) as conn:
        row = conn.execute(
            """
            SELECT username, email, password_hash, date_registered, last_login
            FROM users
            WHERE username = ?
            """,
            ("alice",),
        ).fetchone()

    assert row is not None
    assert row[0] == "alice"
    assert row[1] == "alice@example.com"
    assert row[2].startswith("$argon2")
    assert payload["password"] not in row[2]
    assert row[3] is not None
    assert row[4] is None


def test_duplicate_registration_returns_conflict(client):
    payload = {"username": "alice", "email": "alice@example.com"}

    first_response = client.post("/register", json=payload)
    second_response = client.post("/register", json=payload)

    assert first_response.status_code == 201
    assert second_response.status_code == 409


def test_auth_success_returns_signed_jwt(client, app_module):
    register_response = client.post("/register", json={"username": "bob", "email": "bob@example.com"})
    password = register_response.json()["password"]

    response = client.post("/auth", json={"username": "bob", "password": password})

    assert response.status_code == 200
    token = response.json()["token"]
    header = jwt.get_unverified_header(token)
    assert header["kid"] == app_module.db.get_active_signing_key().kid

    jwks_response = client.get("/.well-known/jwks.json")
    jwk = next(key for key in jwks_response.json()["keys"] if key["kid"] == header["kid"])
    public_key = jwt.algorithms.RSAAlgorithm.from_jwk(jwk)
    payload = jwt.decode(token, public_key, algorithms=["RS256"])
    assert payload["sub"] == "bob"


def test_auth_failure_with_wrong_password_returns_401(client, app_module):
    register_response = client.post("/register", json={"username": "carol", "email": "carol@example.com"})
    assert register_response.status_code == 201

    response = client.post("/auth", json={"username": "carol", "password": "wrong-password"})

    assert response.status_code == 401
    assert app_module.db.get_auth_logs() == []


def test_well_known_jwks_returns_only_valid_keys(client, app_module):
    response = client.get("/.well-known/jwks.json")

    assert response.status_code == 200
    keys = response.json()["keys"]
    assert keys
    returned_kids = {key["kid"] for key in keys}
    valid_kids = {key.kid for key in app_module.db.get_valid_public_keys()}

    assert returned_kids == valid_kids


def test_successful_auth_adds_auth_log_row(client, app_module):
    register_response = client.post("/register", json={"username": "dave", "email": "dave@example.com"})
    password = register_response.json()["password"]

    auth_response = client.post("/auth", json={"username": "dave", "password": password})

    assert auth_response.status_code == 200
    logs = app_module.db.get_auth_logs()
    assert len(logs) == 1
    assert logs[0]["user_id"] == app_module.db.get_user_by_username("dave").id
    assert logs[0]["request_ip"] == "testclient"
    assert logs[0]["request_timestamp"] is not None


def test_auth_rate_limiter_returns_429_after_ten_requests(client, monkeypatch):
    register_response = client.post("/register", json={"username": "erin", "email": "erin@example.com"})
    password = register_response.json()["password"]
    timestamps = itertools.chain([100.0] * 11, [101.5])

    monkeypatch.setattr("app.rate_limiter.monotonic", lambda: next(timestamps))

    for _ in range(10):
        response = client.post("/auth", json={"username": "erin", "password": password})
        assert response.status_code == 200

    rate_limited_response = client.post("/auth", json={"username": "erin", "password": password})
    assert rate_limited_response.status_code == 429


def test_private_keys_are_encrypted_in_database(app_module):
    rows = app_module.db.encrypted_key_rows()

    assert rows
    for row in rows:
        encrypted_key = row["key"]
        assert b"BEGIN PRIVATE KEY" not in encrypted_key
        assert row["kid"] is not None
