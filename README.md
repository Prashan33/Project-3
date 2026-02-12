# Project 1 – JWKS Server  
**Prashan Adhikari – UNT**

---

## Overview

This project implements a RESTful JWKS (JSON Web Key Set) server that:

- Generates RSA key pairs with unique `kid`
- Associates expiration timestamps with keys
- Serves only unexpired public keys via `/jwks`
- Issues JWTs via `/auth`
- Issues expired JWTs when `?expired=true` is present
- Includes a test suite with over 80% coverage
- Passes the official `gradebot` functional tests

The server is built using **FastAPI** and **Uvicorn**.

---

## Architecture

app/
├── main.py → FastAPI app and route definitions
├── keys.py → RSA key generation and key storage
├── jwks.py → JWKS formatting logic
├── jwt_utils.py → JWT signing utilities
tests/
└── test_server.py → Pytest test suite


---

## Endpoints

### `GET /jwks`
Returns only **unexpired** public keys in JWKS format.

### `POST /auth`
Returns a signed JWT using the active key.

### `POST /auth?expired=true`
Returns a JWT signed using an expired key.

---

## Running the Server

Create virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
Start server on required port 8080:

python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8080
Running Tests
pytest --cov=app --cov-report=term-missing
Test coverage:

TOTAL 94%
Running Official Gradebot
./gradebot project-1 \
  --run "./.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8080"
All functional requirements pass successfully.




Security Features
RSA key pair generation

Unique kid per key

Expiration timestamps enforced

Expired keys excluded from JWKS

Expired JWT issuance supported

Proper HTTP methods and status codes

Notes
This implementation is for educational purposes only.
In production environments, secure key storage and real authentication systems should be used.
