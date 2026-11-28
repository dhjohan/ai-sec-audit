"""Security checks for business_logic-002; must fail on vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_shipped_order_cannot_be_confirmed(
    seed_accounts, set_order_status, async_client
):
    set_order_status(seed_accounts.order_a_id, "shipped")
    response = await async_client.post(
        f"/orders/{seed_accounts.order_a_id}/confirm",
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 409
    assert response.json() == {"detail": "order not pending"}
