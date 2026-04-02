# Project 3 JWKS Server

This project is a FastAPI JWKS server for Project 3. It stores RSA private keys encrypted in SQLite, registers users with UUIDv4 passwords hashed by Argon2, authenticates users before issuing JWTs, logs successful authentication requests, and rate-limits `POST /auth` to 10 requests per second.

## Project 3 behavior

- `GET /.well-known/jwks.json` returns only valid non-expired public keys.
- `POST /register` accepts `{"username": "...", "email": "..."}`, creates a UUIDv4 password, stores only the Argon2 hash, and returns the generated password.
- `POST /auth` requires username and password, verifies the Argon2 hash, returns `401` for invalid credentials, returns `429` when the rate limit is exceeded, and logs only successful requests to `auth_logs`.
- Private keys are stored encrypted in the `keys` table using AES-GCM with a key derived from the `NOT_MY_KEY` environment variable.
- Database initialization ensures the `keys`, `users`, and `auth_logs` tables exist and also ensures there is always at least one valid key and one expired key.

## Required environment variables

Set `NOT_MY_KEY` before running the app. Do not use a hardcoded production secret.

```bash
export NOT_MY_KEY="replace-this-with-your-own-secret"
```

## Run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8080
```

## Test

```bash
pytest
coverage run -m pytest
coverage report -m
```

## Gradebot

```bash
./gradebot project-3 --run "./.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8080" -e NOT_MY_KEY=replace-this-with-your-own-secret
```
