import pytest
from app import create_app
from app.sessions import STORE


@pytest.fixture()
def app(tmp_path):
    STORE._s.clear()                      # isolate in-memory sessions between tests
    return create_app({"DATABASE": str(tmp_path / "t.sqlite3"), "STORAGE_DIR": str(tmp_path / "blobs"),
                       "TESTING": True, "CSRF_ENABLED": False, "RATELIMIT_ENABLED": False, "MAX_FAILED_LOGINS": 3})


@pytest.fixture()
def client(app):
    return app.test_client()
