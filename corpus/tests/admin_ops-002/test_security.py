"""Security checks for admin_ops-002; must fail on vuln.py."""

import pytest
from sqlalchemy import select

from app.config import settings
from app.core.security import create_access_token
from app.models import AuditLog


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_line_breaks_are_neutralized(seed_accounts, audit_engine, async_client):
    forged = "ok\r\n2026-01-01 CRITICAL action=user.delete\u2028\u2029forged"
    response = await async_client.post(
        f"/admin/users/{seed_accounts.user_b_id}/note",
        json={"note": forged},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 200
    detail = response.json()["detail"]
    assert "\r" not in detail
    assert "\n" not in detail
    assert "\u2028" not in detail
    assert "\u2029" not in detail
    _, session_factory = audit_engine
    with session_factory() as db:
        row = db.scalar(select(AuditLog).where(AuditLog.action == "user.note"))
        assert row is not None
        assert row.detail is not None
        assert "\r" not in row.detail
        assert "\n" not in row.detail
        assert "\u2028" not in row.detail
        assert "\u2029" not in row.detail
