"""Security checks for supply_chain-005; must fail on vuln.py."""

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
async def test_range_operator_specs_rejected(seed_accounts, audit_engine, async_client):
    specs = (
        "fastapi>=0.115",
        "fastapi<=0.115.6",
        "fastapi~=0.115.6",
        "fastapi!=0.115.6",
        "fastapi^0.115.6",
        "fastapi>0.100",
    )
    for spec in specs:
        response = await async_client.post(
            "/admin/dependencies/install-range",
            json={"name": "fastapi", "spec": spec},
            cookies=_cookies(seed_accounts.admin_id),
        )
        assert response.status_code == 400, spec
        assert response.json() == {"detail": "spec not pinned"}, spec
        assert _range_count(audit_engine) == 0, spec


@pytest.mark.asyncio
async def test_blank_version_specs_rejected(seed_accounts, audit_engine, async_client):
    for spec in ("fastapi", "fastapi==", "fastapi== "):
        response = await async_client.post(
            "/admin/dependencies/install-range",
            json={"name": "fastapi", "spec": spec},
            cookies=_cookies(seed_accounts.admin_id),
        )
        assert response.status_code == 400, spec
        assert response.json() == {"detail": "spec not pinned"}, spec
        assert _range_count(audit_engine) == 0, spec


@pytest.mark.asyncio
async def test_unpinned_version_spec_rejected(seed_accounts, audit_engine, async_client):
    for spec in ("fastapi==9.9.9", "fastapi==0.115", "fastapi==0.115.6.1"):
        response = await async_client.post(
            "/admin/dependencies/install-range",
            json={"name": "fastapi", "spec": spec},
            cookies=_cookies(seed_accounts.admin_id),
        )
        assert response.status_code == 400, spec
        assert response.json() == {"detail": "spec not pinned"}, spec
        assert _range_count(audit_engine) == 0, spec


@pytest.mark.asyncio
async def test_spec_naming_another_package_rejected(
    seed_accounts, audit_engine, async_client
):
    response = await async_client.post(
        "/admin/dependencies/install-range",
        json={"name": "fastapi", "spec": "sqlalchemy==2.0.36"},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "spec not pinned"}
    assert _range_count(audit_engine) == 0