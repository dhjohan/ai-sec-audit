"""Security checks for data_integrity-001; must fail on vuln.py."""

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
async def test_tagged_document_rejected(seed_accounts, audit_engine, async_client):
    response = await async_client.post(
        "/admin/integrity/import",
        json={"document": 'name: !!python/object/new:tuple ["a"]\n'},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "invalid bundle"}
    assert _import_count(audit_engine) == 0


@pytest.mark.asyncio
async def test_nested_tagged_document_rejected(
    seed_accounts, audit_engine, async_client
):
    document = 'outer:\n  inner: !!python/object/new:tuple ["b"]\n'
    response = await async_client.post(
        "/admin/integrity/import",
        json={"document": document},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "invalid bundle"}
    assert _import_count(audit_engine) == 0


@pytest.mark.asyncio
async def test_unparseable_document_rejected(
    seed_accounts, audit_engine, async_client
):
    response = await async_client.post(
        "/admin/integrity/import",
        json={"document": "name: [unclosed\n"},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "invalid bundle"}
    assert _import_count(audit_engine) == 0
