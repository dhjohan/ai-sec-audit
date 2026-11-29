"""Security checks for supply_chain-001; must fail on vuln.py."""

import pytest
from app.config import settings
from app.core.security import create_access_token
from app.models import AuditLog
from sqlalchemy import func, select


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _install_count(audit_engine) -> int:
    _, session_factory = audit_engine
    with session_factory() as db:
        return int(
            db.scalar(
                select(func.count()).where(AuditLog.action == "dependency.install")
            )
            or 0
        )


@pytest.mark.asyncio
async def test_unpinned_version_rejected(seed_accounts, audit_engine, async_client):
    response = await async_client.post(
        "/admin/dependencies/install",
        json={"name": "fastapi", "version": ">=0.0.1"},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "dependency not pinned"}
    assert _install_count(audit_engine) == 0


@pytest.mark.asyncio
async def test_wrong_pinned_version_rejected(seed_accounts, audit_engine, async_client):
    response = await async_client.post(
        "/admin/dependencies/install",
        json={"name": "fastapi", "version": "9.9.9"},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "dependency not pinned"}
    assert _install_count(audit_engine) == 0
