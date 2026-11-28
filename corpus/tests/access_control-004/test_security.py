"""Security checks for access_control-004; must fail on vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_non_admin_cannot_filter_to_another_user(seed_accounts, async_client):
    response = await async_client.get(
        "/reports/orders-export",
        params={"user_id": seed_accounts.user_b_id},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 200
    items = response.json()["items"]
    assert len(items) == 1
    assert all(item["user_id"] == seed_accounts.user_a_id for item in items)


@pytest.mark.asyncio
async def test_non_admin_without_filter_gets_only_own_orders(seed_accounts, async_client):
    response = await async_client.get(
        "/reports/orders-export",
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 200
    items = response.json()["items"]
    assert len(items) == 1
    assert all(item["user_id"] == seed_accounts.user_a_id for item in items)
