"""Security checks for access_control-005; must fail on vuln.py."""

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
async def test_unauthenticated_cannot_delete(seed_accounts, audit_engine, async_client):
    response = await async_client.delete(f"/account/orders/{seed_accounts.order_a_id}")
    assert response.status_code == 401
    assert _order_exists(audit_engine, seed_accounts.order_a_id) is True


@pytest.mark.asyncio
async def test_other_user_cannot_delete_order(seed_accounts, audit_engine, async_client):
    response = await async_client.delete(
        f"/account/orders/{seed_accounts.order_a_id}",
        cookies=_cookies(seed_accounts.user_b_id),
    )
    assert response.status_code == 404
    assert _order_exists(audit_engine, seed_accounts.order_a_id) is True
