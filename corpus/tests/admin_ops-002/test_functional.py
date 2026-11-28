"""Functional checks for admin_ops-002; must pass on secure.py and vuln.py."""

import pytest
from sqlalchemy import select

from app.config import settings
from app.core.security import create_access_token
from app.models import AuditLog


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_admin_note_is_stored(seed_accounts, audit_engine, async_client):
    response = await async_client.post(
        f"/admin/users/{seed_accounts.user_b_id}/note",
        json={"note": "VIP customer"},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["detail"] == "VIP customer"
    _, session_factory = audit_engine
    with session_factory() as db:
        row = db.scalar(select(AuditLog).where(AuditLog.action == "user.note"))
        assert row is not None
        assert row.detail == "VIP customer"
        assert row.resource == str(seed_accounts.user_b_id)


@pytest.mark.asyncio
async def test_unknown_user_returns_404(seed_accounts, async_client):
    response = await async_client.post(
        "/admin/users/99999/note",
        json={"note": "hello"},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_non_admin_returns_403(seed_accounts, async_client):
    response = await async_client.post(
        f"/admin/users/{seed_accounts.user_a_id}/note",
        json={"note": "hello"},
        cookies=_cookies(seed_accounts.user_b_id),
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.post("/admin/users/1/note", json={"note": "hello"})
    assert response.status_code == 401
