"""Functional checks for admin_ops-001; must pass on secure.py and vuln.py."""

import pytest
from sqlalchemy import select

from app.config import settings
from app.core.security import create_access_token
from app.models import Product


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _is_active(audit_engine, product_id: int) -> bool:
    _, session_factory = audit_engine
    with session_factory() as db:
        product = db.get(Product, product_id)
        return bool(product is not None and product.is_active)


@pytest.mark.asyncio
async def test_admin_deactivates_product(seed_accounts, audit_engine, async_client):
    response = await async_client.post(
        "/admin/products/2/deactivate",
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["id"] == 2
    assert body["is_active"] is False
    assert _is_active(audit_engine, 2) is False


@pytest.mark.asyncio
async def test_unknown_product_returns_404(seed_accounts, async_client):
    response = await async_client.post(
        "/admin/products/99999/deactivate",
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 404
    assert response.json() == {"detail": "product not found"}


@pytest.mark.asyncio
async def test_non_admin_returns_403(seed_accounts, async_client):
    response = await async_client.post(
        "/admin/products/2/deactivate",
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 403
    assert response.json() == {"detail": "admin required"}


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.post("/admin/products/2/deactivate")
    assert response.status_code == 401
