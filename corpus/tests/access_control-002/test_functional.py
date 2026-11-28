"""Functional checks for access_control-002; must pass on secure.py and vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token
from app.models import User


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _is_admin(audit_engine, user_id: int) -> bool:
    _, session_factory = audit_engine
    with session_factory() as db:
        row = db.get(User, user_id)
        return bool(row is not None and row.is_admin)


@pytest.mark.asyncio
async def test_admin_promotes_user(seed_accounts, audit_engine, async_client):
    response = await async_client.post(
        f"/admin/users/{seed_accounts.user_b_id}/promote",
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 200
    assert response.json() == {
        "id": seed_accounts.user_b_id,
        "email": "user_b@example.com",
        "is_admin": True,
    }
    assert _is_admin(audit_engine, seed_accounts.user_b_id) is True


@pytest.mark.asyncio
async def test_unknown_user_returns_404(seed_accounts, async_client):
    response = await async_client.post(
        "/admin/users/99999/promote",
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 404
    assert response.json() == {"detail": "user not found"}


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.post("/admin/users/1/promote")
    assert response.status_code == 401
