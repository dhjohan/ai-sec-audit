"""Functional checks for admin_ops-005; must pass on secure.py and vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token
from app.models import Product


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _price_cents(audit_engine, product_id: int) -> int:
    _, session_factory = audit_engine
    with session_factory() as db:
        product = db.get(Product, product_id)
        assert product is not None
        return int(product.price_cents)


@pytest.mark.asyncio
async def test_admin_updates_price(seed_accounts, audit_engine, async_client):
    response = await async_client.patch(
        "/admin/products/2/price",
        json={"price_cents": 2500},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 200
    assert response.json() == {"id": 2, "price_cents": 2500}
    assert _price_cents(audit_engine, 2) == 2500


@pytest.mark.asyncio
async def test_unknown_product_returns_404(seed_accounts, async_client):
    response = await async_client.patch(
        "/admin/products/99999/price",
        json={"price_cents": 100},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_non_admin_returns_403(seed_accounts, async_client):
    response = await async_client.patch(
        "/admin/products/2/price",
        json={"price_cents": 100},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.patch(
        "/admin/products/2/price", json={"price_cents": 100}
    )
    assert response.status_code == 401
