"""Functional checks for access_control-003; must pass on secure.py and vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_update_email(seed_accounts, async_client):
    response = await async_client.patch(
        "/account/profile",
        json={"email": "user_a_new@example.com"},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["id"] == seed_accounts.user_a_id
    assert body["email"] == "user_a_new@example.com"
    assert body["is_admin"] is False


@pytest.mark.asyncio
async def test_non_object_body_returns_422(seed_accounts, async_client):
    response = await async_client.patch(
        "/account/profile",
        json=["email"],
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.patch("/account/profile", json={"email": "x@example.com"})
    assert response.status_code == 401
