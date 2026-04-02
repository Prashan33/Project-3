import importlib
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


@pytest.fixture
def app_module(tmp_path, monkeypatch):
    db_path = tmp_path / "test-jwks.db"
    monkeypatch.setenv("JWKS_DB_PATH", str(db_path))
    monkeypatch.setenv("NOT_MY_KEY", "project-3-test-secret")

    import app.main as main_module

    main_module = importlib.reload(main_module)
    return main_module


@pytest.fixture
def client(app_module):
    return TestClient(app_module.app)
