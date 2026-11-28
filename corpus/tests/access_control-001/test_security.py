"""Security checks for access_control-001; must fail on vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_cannot_read_another_users_order(seed_accounts, async_client):
    response = await async_client.get(
        f"/account/orders/{seed_accounts.order_a_id}",
        cookies=_cookies(seed_accounts.user_b_id),
    )
    assert response.status_code == 404
    assert response.json() == {"detail": "order not found"}


@pytest.mark.asyncio
async def test_cannot_read_second_users_order(seed_accounts, async_client):
    response = await async_client.get(
        f"/account/orders/{seed_accounts.order_b_id}",
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 404
