"""Security checks for business_logic-001; must fail on vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_forged_price_is_ignored(seed_accounts, async_client):
    response = await async_client.post(
        "/checkout/place-order",
        json={"product_id": 1, "quantity": 2, "price_cents": 1},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 201
    # Product 1 costs 1000 cents; total must come from the stored price.
    assert response.json()["total_cents"] == 2000


@pytest.mark.asyncio
async def test_negative_quantity_rejected(seed_accounts, async_client):
    response = await async_client.post(
        "/checkout/place-order",
        json={"product_id": 1, "quantity": -2, "price_cents": 1000},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 422
