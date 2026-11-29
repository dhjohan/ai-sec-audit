"""Functional checks for business_logic-004; must pass on secure.py and vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_charge_order(seed_accounts, async_client):
    response = await async_client.post(
        "/payments/charge",
        json={"order_id": seed_accounts.order_a_id, "idempotency_key": "key-1"},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 201
    body = response.json()
    assert body["order_id"] == seed_accounts.order_a_id
    assert isinstance(body["charge_ref"], str) and body["charge_ref"]
    # order_a: product 1 (1000 cents) x quantity 1.
    assert body["amount_cents"] == 1000


@pytest.mark.asyncio
async def test_unknown_order_returns_404(seed_accounts, async_client):
    response = await async_client.post(
        "/payments/charge",
        json={"order_id": 99999, "idempotency_key": "key-2"},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 404
    assert response.json() == {"detail": "order not found"}


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.post(
        "/payments/charge", json={"order_id": 1, "idempotency_key": "key-3"}
    )
    assert response.status_code == 401
