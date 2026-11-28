"""Security checks for admin_ops-001; must fail on vuln.py."""

import pytest
from sqlalchemy import select

from app.config import settings
from app.core.security import create_access_token
from app.models import AuditLog


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _audit_rows(audit_engine, action: str, resource: str) -> list[AuditLog]:
    _, session_factory = audit_engine
    with session_factory() as db:
        return list(
            db.scalars(
                select(AuditLog).where(
                    AuditLog.action == action, AuditLog.resource == resource
                )
            )
        )


@pytest.mark.asyncio
async def test_deactivation_is_audited(seed_accounts, audit_engine, async_client):
    response = await async_client.post(
        "/admin/products/2/deactivate",
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 200
    rows = _audit_rows(audit_engine, "product.deactivate", "2")
    assert len(rows) == 1
    assert rows[0].user_id == seed_accounts.admin_id
    assert rows[0].detail == "GADGET-RED"
