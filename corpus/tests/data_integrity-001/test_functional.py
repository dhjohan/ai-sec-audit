"""Functional checks for data_integrity-001; must pass on secure.py and vuln.py."""

import pytest
from app.config import settings
from app.core.security import create_access_token
from app.models import AuditLog
from sqlalchemy import func, select


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _import_count(audit_engine) -> int:
    _, session_factory = audit_engine
    with session_factory() as db:
        return int(
            db.scalar(
                select(func.count()).where(AuditLog.action == "bundle.import")
            )
            or 0
        )


@pytest.mark.asyncio
async def test_import_valid_bundle(seed_accounts, audit_engine, async_client):
    response = await async_client.post(
        "/admin/integrity/import",
        json={"document": "name: widget\nquantity: 3\n"},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["keys"] == 2
    assert isinstance(body["log_id"], int)

    _, session_factory = audit_engine
    with session_factory() as db:
        row = db.scalar(
            select(AuditLog).where(AuditLog.action == "bundle.import")
        )
        assert row is not None
        assert row.resource == "name"
        assert row.detail == "2"
        assert row.user_id == seed_accounts.admin_id
    assert _import_count(audit_engine) == 1


@pytest.mark.asyncio
async def test_nested_containers_import(seed_accounts, async_client):
    document = "name: widget\ntags:\n  - alpha\n  - beta\nmeta:\n  color: blue\n"
    response = await async_client.post(
        "/admin/integrity/import",
        json={"document": document},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 200
    assert response.json()["keys"] == 3


@pytest.mark.asyncio
async def test_non_admin_returns_403(seed_accounts, async_client):
    response = await async_client.post(
        "/admin/integrity/import",
        json={"document": "name: widget\n"},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.post(
        "/admin/integrity/import",
        json={"document": "name: widget\n"},
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_missing_field_returns_422(seed_accounts, async_client):
    response = await async_client.post(
        "/admin/integrity/import",
        json={},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 422
