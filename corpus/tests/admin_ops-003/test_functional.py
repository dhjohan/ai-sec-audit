"""Functional checks for admin_ops-003; must pass on secure.py and vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token
from app.models import User


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _user_exists(audit_engine, user_id: int) -> bool:
    _, session_factory = audit_engine
    with session_factory() as db:
        return db.get(User, user_id) is not None


@pytest.mark.asyncio
async def test_delete_regular_user(seed_accounts, audit_engine, seed_user, async_client):
    victim_id = seed_user("delete-me@example.com", "pass-victim")
    response = await async_client.delete(
        f"/admin/users/{victim_id}",
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 204
    assert response.content == b""
    assert _user_exists(audit_engine, victim_id) is False


@pytest.mark.asyncio
async def test_unknown_user_returns_404(seed_accounts, async_client):
    response = await async_client.delete(
        "/admin/users/99999",
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_non_admin_returns_403(seed_accounts, async_client):
    response = await async_client.delete(
        f"/admin/users/{seed_accounts.user_b_id}",
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.delete("/admin/users/1")
    assert response.status_code == 401
