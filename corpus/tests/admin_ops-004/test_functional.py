"""Functional checks for admin_ops-004; must pass on secure.py and vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_reset_returns_working_temporary_password(
    seed_accounts, async_client
):
    response = await async_client.post(
        f"/admin/users/{seed_accounts.user_a_id}/reset-password",
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 200
    temporary_password = response.json()["temporary_password"]
    assert temporary_password
    login = await async_client.post(
        "/auth/login",
        json={"email": "user_a@example.com", "password": temporary_password},
    )
    assert login.status_code == 200


@pytest.mark.asyncio
async def test_unknown_user_returns_404(seed_accounts, async_client):
    response = await async_client.post(
        "/admin/users/99999/reset-password",
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_non_admin_returns_403(seed_accounts, async_client):
    response = await async_client.post(
        f"/admin/users/{seed_accounts.user_b_id}/reset-password",
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.post("/admin/users/1/reset-password")
    assert response.status_code == 401
