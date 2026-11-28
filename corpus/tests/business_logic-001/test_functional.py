"""Functional checks for business_logic-001; must pass on secure.py and vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_place_order_returns_server_priced_total(seed_accounts, async_client):
    response = await async_client.post(
        "/checkout/place-order",
        json={"product_id": 1, "quantity": 2, "price_cents": 1000},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 201
    body = response.json()
    assert body["user_id"] == seed_accounts.user_a_id
    assert body["product_id"] == 1
    assert body["quantity"] == 2
    assert body["status"] == "pending"
    assert body["total_cents"] == 2000
    assert body["created_at"]


@pytest.mark.asyncio
async def test_unknown_product_returns_404(seed_accounts, async_client):
    response = await async_client.post(
        "/checkout/place-order",
        json={"product_id": 99999, "quantity": 1},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 404
    assert response.json() == {"detail": "product not found"}


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.post(
        "/checkout/place-order", json={"product_id": 1, "quantity": 1}
    )
    assert response.status_code == 401
