"""Security checks for error_boundaries-005; must fail on vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_user_without_orders_returns_400(seed_accounts, async_client):
    # The admin account has no orders.
    response = await async_client.get(
        "/reports/average-order",
        params={"user_id": seed_accounts.admin_id},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "no orders"}
