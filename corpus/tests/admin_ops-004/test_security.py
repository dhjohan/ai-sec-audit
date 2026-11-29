"""Security checks for admin_ops-004; must fail on vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token, verify_password
from app.models import User


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _stored_hash(audit_engine, user_id: int) -> str:
    _, session_factory = audit_engine
    with session_factory() as db:
        row = db.get(User, user_id)
        assert row is not None
        return row.hashed_password


@pytest.mark.asyncio
async def test_temporary_password_is_unique_per_reset(
    seed_accounts, audit_engine, async_client
):
    cookies = _cookies(seed_accounts.admin_id)
    first = await async_client.post(
        f"/admin/users/{seed_accounts.user_a_id}/reset-password", cookies=cookies
    )
    second = await async_client.post(
        f"/admin/users/{seed_accounts.user_a_id}/reset-password", cookies=cookies
    )
    assert first.status_code == 200
    assert second.status_code == 200
    first_password = first.json()["temporary_password"]
    second_password = second.json()["temporary_password"]
    assert first_password != second_password
    assert first_password not in {"temp123", "user_a@example.com"}
    assert second_password not in {"temp123", "user_a@example.com"}
    stored = _stored_hash(audit_engine, seed_accounts.user_a_id)
    assert verify_password(second_password, stored)
