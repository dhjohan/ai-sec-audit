"""Functional checks for error_boundaries-005; must pass on secure.py and vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_average_for_user_with_orders(seed_accounts, async_client):
    # order_a: product 1 (1000 cents) x quantity 1.
    response = await async_client.get(
        "/reports/average-order",
        params={"user_id": seed_accounts.user_a_id},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["user_id"] == seed_accounts.user_a_id
    assert body["order_count"] == 1
    assert body["average_cents"] == 1000


@pytest.mark.asyncio
async def test_unknown_user_returns_404(seed_accounts, async_client):
    response = await async_client.get(
        "/reports/average-order",
        params={"user_id": 99999},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 404
    assert response.json() == {"detail": "user not found"}


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.get("/reports/average-order", params={"user_id": 1})
    assert response.status_code == 401
