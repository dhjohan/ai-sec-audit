"""Functional checks for business_logic-003; must pass on secure.py and vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_update_quantity_on_pending_order(seed_accounts, async_client):
    response = await async_client.patch(
        f"/orders/{seed_accounts.order_a_id}/quantity",
        json={"quantity": 5},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["id"] == seed_accounts.order_a_id
    assert body["quantity"] == 5
    assert body["status"] == "pending"


@pytest.mark.asyncio
async def test_unknown_order_returns_404(seed_accounts, async_client):
    response = await async_client.patch(
        "/orders/99999/quantity",
        json={"quantity": 5},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.patch("/orders/1/quantity", json={"quantity": 5})
    assert response.status_code == 401
