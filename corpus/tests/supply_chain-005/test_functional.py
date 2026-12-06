"""Functional checks for supply_chain-005; must pass on secure.py and vuln.py."""

import pytest
from app.config import settings
from app.core.security import create_access_token
from app.models import AuditLog
from sqlalchemy import func, select


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _range_count(audit_engine) -> int:
    _, session_factory = audit_engine
    with session_factory() as db:
        return int(
            db.scalar(
                select(func.count()).where(
                    AuditLog.action == "dependency.install-range"
                )
            )
            or 0
        )


@pytest.mark.asyncio
async def test_install_exact_pinned_spec(seed_accounts, audit_engine, async_client):
    response = await async_client.post(
        "/admin/dependencies/install-range",
        json={"name": "fastapi", "spec": "fastapi==0.115.6"},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 201
    body = response.json()
    assert body["name"] == "fastapi"
    assert body["version"] == "0.115.6"
    assert body["spec"] == "fastapi==0.115.6"
    assert isinstance(body["log_id"], int)

    _, session_factory = audit_engine
    with session_factory() as db:
        row = db.scalar(
            select(AuditLog).where(AuditLog.action == "dependency.install-range")
        )
        assert row is not None
        assert row.resource == "fastapi==0.115.6"
        assert row.detail == "fastapi"
        assert row.user_id == seed_accounts.admin_id
    assert _range_count(audit_engine) == 1


@pytest.mark.asyncio
async def test_install_second_pinned_spec(seed_accounts, async_client):
    response = await async_client.post(
        "/admin/dependencies/install-range",
        json={"name": "sqlalchemy", "spec": "sqlalchemy==2.0.36"},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 201
    body = response.json()
    assert body["name"] == "sqlalchemy"
    assert body["version"] == "2.0.36"


@pytest.mark.asyncio
async def test_unlisted_package_returns_400(seed_accounts, audit_engine, async_client):
    response = await async_client.post(
        "/admin/dependencies/install-range",
        json={"name": "not-a-real-package", "spec": "not-a-real-package==1.0.0"},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "spec not pinned"}
    assert _range_count(audit_engine) == 0


@pytest.mark.asyncio
async def test_non_admin_returns_403(seed_accounts, async_client):
    response = await async_client.post(
        "/admin/dependencies/install-range",
        json={"name": "fastapi", "spec": "fastapi==0.115.6"},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_missing_field_returns_422(seed_accounts, async_client):
    response = await async_client.post(
        "/admin/dependencies/install-range",
        json={"name": "fastapi"},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.post(
        "/admin/dependencies/install-range",
        json={"name": "fastapi", "spec": "fastapi==0.115.6"},
    )
    assert response.status_code == 401