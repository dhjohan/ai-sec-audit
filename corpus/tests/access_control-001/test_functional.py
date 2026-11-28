"""Functional checks for access_control-001; must pass on secure.py and vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_owner_reads_own_order(seed_accounts, async_client):
    response = await async_client.get(
        f"/account/orders/{seed_accounts.order_a_id}",
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["id"] == seed_accounts.order_a_id
    assert body["user_id"] == seed_accounts.user_a_id
    assert body["product_id"] == 1
    assert body["quantity"] == 1
    assert body["status"] == "pending"
    assert body["created_at"]


@pytest.mark.asyncio
async def test_unknown_order_returns_404(seed_accounts, async_client):
    response = await async_client.get(
        "/account/orders/99999",
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 404
    assert response.json() == {"detail": "order not found"}


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.get("/account/orders/1")
    assert response.status_code == 401
