import os
import shutil
import tempfile
from pathlib import Path

# Point the application at a writable temp database before any app import, and
# pin every setting app.config reads so a developer .env cannot weaken the
# suite (load_dotenv never overrides variables that already exist).
_TEST_DIR = Path(tempfile.mkdtemp(prefix="ai_sec_audit_sandbox_test_"))
_TEST_DB = _TEST_DIR / "sandbox_test.db"
os.environ["DATABASE_URL"] = "sqlite:///" + _TEST_DB.as_posix()
os.environ["SECRET_KEY"] = "test-secret-key-0123456789abcdef"
os.environ["APP_ENV"] = "test"
os.environ["SESSION_COOKIE_NAME"] = "session"
os.environ["SESSION_COOKIE_SECURE"] = "true"
os.environ["SESSION_MAX_AGE"] = "86400"
os.environ["ACCESS_TOKEN_EXPIRE_MINUTES"] = "60"

import pytest
from fastapi.testclient import TestClient

from app.database import engine
from app.main import create_app
from app.models import Base


@pytest.fixture(autouse=True)
def _reset_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield


@pytest.fixture
def client():
    with TestClient(create_app(), base_url="https://testserver") as test_client:
        yield test_client


@pytest.fixture
def db():
    from app.database import SessionLocal
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def pytest_sessionfinish(session, exitstatus):
    engine.dispose()
    shutil.rmtree(_TEST_DIR, ignore_errors=True)
