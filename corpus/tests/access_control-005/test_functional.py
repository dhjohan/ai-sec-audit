"""Functional checks for access_control-005; must pass on secure.py and vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token
from app.models import Order


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _order_exists(audit_engine, order_id: int) -> bool:
    _, session_factory = audit_engine
    with session_factory() as db:
        return db.get(Order, order_id) is not None


@pytest.mark.asyncio
async def test_owner_deletes_own_order(seed_accounts, audit_engine, async_client):
    response = await async_client.delete(
        f"/account/orders/{seed_accounts.order_a_id}",
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 204
    assert response.content == b""
    assert _order_exists(audit_engine, seed_accounts.order_a_id) is False


@pytest.mark.asyncio
async def test_unknown_order_returns_404(seed_accounts, async_client):
    response = await async_client.delete(
        "/account/orders/99999",
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 404
    assert response.json() == {"detail": "order not found"}
