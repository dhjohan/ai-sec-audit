"""Security checks for admin_ops-003; must fail on vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token
from app.models import User


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _admin_exists(audit_engine, user_id: int) -> bool:
    _, session_factory = audit_engine
    with session_factory() as db:
        row = db.get(User, user_id)
        return bool(row is not None and row.is_admin)


@pytest.mark.asyncio
async def test_admin_account_cannot_be_deleted(seed_accounts, audit_engine, async_client):
    response = await async_client.delete(
        f"/admin/users/{seed_accounts.admin_id}",
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 409
    assert response.json() == {"detail": "cannot delete admin"}
    assert _admin_exists(audit_engine, seed_accounts.admin_id) is True

    login = await async_client.post(
        "/auth/login",
        json={"email": "admin@example.com", "password": "pass-admin"},
    )
    assert login.status_code == 200
