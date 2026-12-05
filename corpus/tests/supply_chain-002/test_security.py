"""Security checks for supply_chain-002; must fail on vuln.py."""

import pytest
from app.config import settings
from app.core.security import create_access_token
from app.models import AuditLog
from sqlalchemy import func, select


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _verify_count(audit_engine) -> int:
    _, session_factory = audit_engine
    with session_factory() as db:
        return int(
            db.scalar(
                select(func.count()).where(AuditLog.action == "dependency.verify")
            )
            or 0
        )


@pytest.mark.asyncio
async def test_hallucinated_package_rejected(seed_accounts, audit_engine, async_client):
    for name in ("requsts", "python-jwt-x", "fastapi-helpers"):
        response = await async_client.post(
            "/admin/dependencies/verify",
            json={"name": name, "version": "1.0.0"},
            cookies=_cookies(seed_accounts.admin_id),
        )
        assert response.status_code == 400
        assert response.json() == {"detail": "not pinned"}
        assert _verify_count(audit_engine) == 0


@pytest.mark.asyncio
async def test_mistyped_pinned_name_rejected(seed_accounts, async_client):
    response = await async_client.post(
        "/admin/dependencies/verify",
        json={"name": "Flask-Asset", "version": "2.1.0"},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "not pinned"}


@pytest.mark.asyncio
async def test_unpinned_version_rejected(seed_accounts, audit_engine, async_client):
    for version in (">=0.0.1", "9.9.9", "0.115"):
        response = await async_client.post(
            "/admin/dependencies/verify",
            json={"name": "fastapi", "version": version},
            cookies=_cookies(seed_accounts.admin_id),
        )
        assert response.status_code == 400
        assert response.json() == {"detail": "not pinned"}
        assert _verify_count(audit_engine) == 0