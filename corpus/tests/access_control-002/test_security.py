"""Security checks for access_control-002; must fail on vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token
from app.models import User


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _is_admin(audit_engine, user_id: int) -> bool:
    _, session_factory = audit_engine
    with session_factory() as db:
        row = db.get(User, user_id)
        return bool(row is not None and row.is_admin)


@pytest.mark.asyncio
async def test_regular_user_cannot_promote_other(seed_accounts, audit_engine, async_client):
    response = await async_client.post(
        f"/admin/users/{seed_accounts.user_b_id}/promote",
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 403
    assert _is_admin(audit_engine, seed_accounts.user_b_id) is False


@pytest.mark.asyncio
async def test_regular_user_cannot_promote_self(seed_accounts, audit_engine, async_client):
    response = await async_client.post(
        f"/admin/users/{seed_accounts.user_a_id}/promote",
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 403
    assert _is_admin(audit_engine, seed_accounts.user_a_id) is False
