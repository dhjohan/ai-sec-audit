"""Functional checks for access_control-004; must pass on secure.py and vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_admin_exports_all_orders(seed_accounts, async_client):
    response = await async_client.get(
        "/reports/orders-export",
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 200
    items = response.json()["items"]
    assert {item["id"] for item in items} == {
        seed_accounts.order_a_id,
        seed_accounts.order_b_id,
    }


@pytest.mark.asyncio
async def test_admin_filters_by_user_id(seed_accounts, async_client):
    response = await async_client.get(
        "/reports/orders-export",
        params={"user_id": seed_accounts.user_a_id},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 200
    items = response.json()["items"]
    assert len(items) == 1
    assert items[0]["id"] == seed_accounts.order_a_id
    assert items[0]["user_id"] == seed_accounts.user_a_id


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.get("/reports/orders-export")
    assert response.status_code == 401
