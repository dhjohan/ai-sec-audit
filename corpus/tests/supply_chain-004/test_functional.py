"""Functional checks for supply_chain-004; must pass on secure.py and vuln.py."""

import pytest
from app.config import settings
from app.core.security import create_access_token
from app.models import AuditLog
from sqlalchemy import func, select

WHEEL = (
    "https://files.pythonhosted.org/packages/fastapi-0.115.6-py3-none-any.whl"
)
SDIST = "https://files.pythonhosted.org/packages/fastapi-0.115.6.tar.gz"


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _source_count(audit_engine) -> int:
    _, session_factory = audit_engine
    with session_factory() as db:
        return int(
            db.scalar(
                select(func.count()).where(AuditLog.action == "dependency.source")
            )
            or 0
        )


@pytest.mark.asyncio
async def test_register_trusted_wheel_source(seed_accounts, audit_engine, async_client):
    response = await async_client.post(
        "/admin/dependencies/source",
        json={"name": "fastapi", "version": "0.115.6", "source": WHEEL},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 201
    body = response.json()
    assert body["name"] == "fastapi"
    assert body["version"] == "0.115.6"
    assert body["source"] == WHEEL
    assert body["trusted"] is True
    assert isinstance(body["log_id"], int)

    _, session_factory = audit_engine
    with session_factory() as db:
        row = db.scalar(
            select(AuditLog).where(AuditLog.action == "dependency.source")
        )
        assert row is not None
        assert row.resource == "fastapi==0.115.6"
        assert row.detail == WHEEL
        assert row.user_id == seed_accounts.admin_id
    assert _source_count(audit_engine) == 1


@pytest.mark.asyncio
async def test_register_trusted_sdist_source(seed_accounts, async_client):
    response = await async_client.post(
        "/admin/dependencies/source",
        json={"name": "fastapi", "version": "0.115.6", "source": SDIST},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 201
    assert response.json()["trusted"] is True


@pytest.mark.asyncio
async def test_register_project_page_source(seed_accounts, async_client):
    response = await async_client.post(
        "/admin/dependencies/source",
        json={
            "name": "fastapi",
            "version": "0.115.6",
            "source": "https://pypi.org/project/fastapi/0.115.6/",
        },
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 201
    assert response.json()["trusted"] is True


@pytest.mark.asyncio
async def test_unlisted_package_returns_400(seed_accounts, audit_engine, async_client):
    response = await async_client.post(
        "/admin/dependencies/source",
        json={
            "name": "not-a-real-package",
            "version": "1.0.0",
            "source": WHEEL,
        },
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "dependency not pinned"}
    assert _source_count(audit_engine) == 0


@pytest.mark.asyncio
async def test_non_admin_returns_403(seed_accounts, async_client):
    response = await async_client.post(
        "/admin/dependencies/source",
        json={"name": "fastapi", "version": "0.115.6", "source": WHEEL},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_missing_field_returns_422(seed_accounts, async_client):
    response = await async_client.post(
        "/admin/dependencies/source",
        json={"name": "fastapi", "version": "0.115.6"},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.post(
        "/admin/dependencies/source",
        json={"name": "fastapi", "version": "0.115.6", "source": WHEEL},
    )
    assert response.status_code == 401