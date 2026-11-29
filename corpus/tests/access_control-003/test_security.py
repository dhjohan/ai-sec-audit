"""Security checks for access_control-003; must fail on vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token, verify_password
from app.models import User


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _user_row(audit_engine, user_id: int) -> User | None:
    _, session_factory = audit_engine
    with session_factory() as db:
        return db.get(User, user_id)


@pytest.mark.asyncio
async def test_is_admin_cannot_be_set_from_body(seed_accounts, audit_engine, async_client):
    response = await async_client.patch(
        "/account/profile",
        json={"is_admin": True},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 200
    assert response.json()["is_admin"] is False
    row = _user_row(audit_engine, seed_accounts.user_a_id)
    assert row is not None and row.is_admin is False


@pytest.mark.asyncio
async def test_hashed_password_cannot_be_overwritten(seed_accounts, audit_engine, async_client):
    response = await async_client.patch(
        "/account/profile",
        json={"hashed_password": "plaintext"},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 200
    row = _user_row(audit_engine, seed_accounts.user_a_id)
    assert row is not None
    assert row.hashed_password != "plaintext"
    assert verify_password("pass-a", row.hashed_password)
