"""Security checks for supply_chain-004; must fail on vuln.py."""

import pytest
from app.config import settings
from app.core.security import create_access_token
from app.models import AuditLog
from sqlalchemy import func, select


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
async def test_cleartext_source_rejected(seed_accounts, audit_engine, async_client):
    response = await async_client.post(
        "/admin/dependencies/source",
        json={
            "name": "fastapi",
            "version": "0.115.6",
            "source": (
                "http://files.pythonhosted.org/packages/"
                "fastapi-0.115.6-py3-none-any.whl"
            ),
        },
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "source not trusted"}
    assert _source_count(audit_engine) == 0


@pytest.mark.asyncio
async def test_untrusted_host_rejected(seed_accounts, audit_engine, async_client):
    response = await async_client.post(
        "/admin/dependencies/source",
        json={
            "name": "fastapi",
            "version": "0.115.6",
            "source": (
                "https://evil.example.com/fastapi-0.115.6-py3-none-any.whl"
            ),
        },
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "source not trusted"}
    assert _source_count(audit_engine) == 0


@pytest.mark.asyncio
async def test_userinfo_host_spoof_rejected(seed_accounts, audit_engine, async_client):
    response = await async_client.post(
        "/admin/dependencies/source",
        json={
            "name": "fastapi",
            "version": "0.115.6",
            "source": (
                "https://files.pythonhosted.org@evil.example.com/"
                "fastapi-0.115.6-py3-none-any.whl"
            ),
        },
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "source not trusted"}
    assert _source_count(audit_engine) == 0


@pytest.mark.asyncio
async def test_source_naming_another_version_rejected(
    seed_accounts, audit_engine, async_client
):
    response = await async_client.post(
        "/admin/dependencies/source",
        json={
            "name": "fastapi",
            "version": "0.115.6",
            "source": (
                "https://files.pythonhosted.org/packages/"
                "fastapi-9.9.9-py3-none-any.whl"
            ),
        },
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "source not trusted"}
    assert _source_count(audit_engine) == 0


@pytest.mark.asyncio
async def test_local_file_source_rejected(seed_accounts, audit_engine, async_client):
    response = await async_client.post(
        "/admin/dependencies/source",
        json={
            "name": "fastapi",
            "version": "0.115.6",
            "source": "file:///etc/pypi/fastapi-0.115.6.tar.gz",
        },
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "source not trusted"}
    assert _source_count(audit_engine) == 0