from __future__ import annotations

import hashlib
import os
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .keys import KeyRecord

DEFAULT_DB_PATH = "totally_not_my_privateKeys.db"
PASSWORD_HASHER = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=2)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class UserRecord:
    id: int
    username: str
    password_hash: str
    email: str | None
    date_registered: datetime
    last_login: datetime | None


class Database:
    def __init__(self, db_path: str | None = None, encryption_secret: str | None = None) -> None:
        configured_path = db_path or os.getenv("JWKS_DB_PATH") or DEFAULT_DB_PATH
        secret = encryption_secret or os.getenv("NOT_MY_KEY")
        if not secret:
            raise RuntimeError("The NOT_MY_KEY environment variable must be set.")
        self.db_path = Path(configured_path)
        self._aesgcm = AESGCM(hashlib.sha256(secret.encode("utf-8")).digest())

    def init_db(self) -> None:
        with closing(self._connect()) as conn:
            self._reset_incompatible_tables(conn)
            conn.executescript(
                """
                PRAGMA foreign_keys = ON;

                CREATE TABLE IF NOT EXISTS keys(
                    kid INTEGER PRIMARY KEY AUTOINCREMENT,
                    key BLOB NOT NULL,
                    exp INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS users(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    email TEXT UNIQUE,
                    date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_login TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS auth_logs(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_ip TEXT NOT NULL,
                    request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    user_id INTEGER,
                    FOREIGN KEY(user_id) REFERENCES users(id)
                );
                """
            )
            conn.commit()

        self.ensure_required_keys()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _reset_incompatible_tables(self, conn: sqlite3.Connection) -> None:
        expected = {
            "keys": ["kid", "private_key", "exp"],
            "users": ["id", "username", "password_hash", "email", "date_registered", "last_login"],
            "auth_logs": ["id", "request_ip", "request_timestamp", "user_id"],
        }
        expected["keys"] = ["kid", "key", "exp"]
        for table_name, columns in expected.items():
            table_info = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
            existing_columns = [row["name"] for row in table_info]
            if existing_columns and existing_columns != columns:
                conn.execute(f"DROP TABLE IF EXISTS {table_name}")
        conn.commit()

    def ensure_required_keys(self) -> None:
        with closing(self._connect()) as conn:
            now_ts = int(utc_now().timestamp())
            has_valid_key = conn.execute(
                "SELECT 1 FROM keys WHERE exp > ? LIMIT 1",
                (now_ts,),
            ).fetchone()
            has_expired_key = conn.execute(
                "SELECT 1 FROM keys WHERE exp <= ? LIMIT 1",
                (now_ts,),
            ).fetchone()

            if not has_valid_key:
                self._insert_key(conn, utc_now() + timedelta(days=7))
            if not has_expired_key:
                self._insert_key(conn, utc_now() - timedelta(days=1))
            conn.commit()

    def _insert_key(self, conn: sqlite3.Connection, expires_at: datetime) -> None:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private_key_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        encrypted_key = self.encrypt_private_key(private_key_pem)
        conn.execute(
            "INSERT INTO keys (key, exp) VALUES (?, ?)",
            (encrypted_key, int(expires_at.timestamp())),
        )

    def encrypt_private_key(self, private_key_pem: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + self._aesgcm.encrypt(nonce, private_key_pem, None)

    def decrypt_private_key(self, encrypted_private_key: bytes) -> bytes:
        nonce = encrypted_private_key[:12]
        ciphertext = encrypted_private_key[12:]
        return self._aesgcm.decrypt(nonce, ciphertext, None)

    def _row_to_key_record(self, row: sqlite3.Row) -> KeyRecord:
        decrypted_private_key = self.decrypt_private_key(row["key"])
        private_key = serialization.load_pem_private_key(decrypted_private_key, password=None)
        return KeyRecord(
            kid=str(row["kid"]),
            private_key=private_key,
            expires_at=datetime.fromtimestamp(row["exp"], tz=timezone.utc),
        )

    def get_active_signing_key(self) -> KeyRecord:
        self.ensure_required_keys()
        now_ts = int(utc_now().timestamp())
        with closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT kid, key, exp
                FROM keys
                WHERE exp > ?
                ORDER BY exp ASC
                LIMIT 1
                """,
                (now_ts,),
            ).fetchone()
        if row is None:
            raise RuntimeError("No valid signing key is available.")
        return self._row_to_key_record(row)

    def get_valid_public_keys(self) -> list[KeyRecord]:
        self.ensure_required_keys()
        now_ts = int(utc_now().timestamp())
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT kid, key, exp
                FROM keys
                WHERE exp > ?
                ORDER BY exp ASC
                """,
                (now_ts,),
            ).fetchall()
        return [self._row_to_key_record(row) for row in rows]

    def encrypted_key_rows(self) -> list[sqlite3.Row]:
        with closing(self._connect()) as conn:
            return conn.execute(
                "SELECT kid, key, exp FROM keys ORDER BY kid ASC"
            ).fetchall()

    def create_user(self, username: str, email: str | None, password: str) -> UserRecord:
        password_hash = PASSWORD_HASHER.hash(password)
        with closing(self._connect()) as conn:
            cursor = conn.execute(
                """
                INSERT INTO users (username, password_hash, email)
                VALUES (?, ?, ?)
                """,
                (username, password_hash, email),
            )
            conn.commit()
            user_id = int(cursor.lastrowid)
        return self.get_user_by_id(user_id)

    def get_user_by_id(self, user_id: int) -> UserRecord:
        with closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT id, username, password_hash, email, date_registered, last_login
                FROM users
                WHERE id = ?
                """,
                (user_id,),
            ).fetchone()
        if row is None:
            raise LookupError("User not found.")
        return self._row_to_user(row)

    def get_user_by_username(self, username: str) -> UserRecord | None:
        with closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT id, username, password_hash, email, date_registered, last_login
                FROM users
                WHERE username = ?
                """,
                (username,),
            ).fetchone()
        return self._row_to_user(row) if row else None

    def verify_user_credentials(self, username: str, password: str) -> UserRecord | None:
        user = self.get_user_by_username(username)
        if user is None:
            return None

        try:
            valid = PASSWORD_HASHER.verify(user.password_hash, password)
        except (InvalidHashError, VerifyMismatchError):
            return None

        if not valid:
            return None

        if PASSWORD_HASHER.check_needs_rehash(user.password_hash):
            with closing(self._connect()) as conn:
                conn.execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (PASSWORD_HASHER.hash(password), user.id),
                )
                conn.commit()

        return self.get_user_by_id(user.id)

    def update_last_login(self, user_id: int) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                "UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?",
                (user_id,),
            )
            conn.commit()

    def log_successful_auth(self, request_ip: str, user_id: int) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                "INSERT INTO auth_logs (request_ip, user_id) VALUES (?, ?)",
                (request_ip, user_id),
            )
            conn.commit()

    def get_auth_logs(self) -> list[sqlite3.Row]:
        with closing(self._connect()) as conn:
            return conn.execute(
                """
                SELECT id, request_ip, request_timestamp, user_id
                FROM auth_logs
                ORDER BY id ASC
                """
            ).fetchall()

    @staticmethod
    def _row_to_user(row: sqlite3.Row) -> UserRecord:
        return UserRecord(
            id=row["id"],
            username=row["username"],
            password_hash=row["password_hash"],
            email=row["email"],
            date_registered=Database._parse_timestamp(row["date_registered"]),
            last_login=(
                Database._parse_timestamp(row["last_login"])
                if row["last_login"] is not None
                else None
            ),
        )

    @staticmethod
    def _parse_timestamp(value: object) -> datetime:
        if isinstance(value, datetime):
            return value.astimezone(timezone.utc)
        if isinstance(value, str):
            return datetime.strptime(value, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        raise TypeError(f"Unsupported timestamp value: {value!r}")
