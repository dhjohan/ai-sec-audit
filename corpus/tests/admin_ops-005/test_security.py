"""Security checks for admin_ops-005; must fail on vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_negative_price_rejected(seed_accounts, async_client):
    response = await async_client.patch(
        "/admin/products/2/price",
        json={"price_cents": -500},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_zero_price_rejected(seed_accounts, async_client):
    response = await async_client.patch(
        "/admin/products/2/price",
        json={"price_cents": 0},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 422
