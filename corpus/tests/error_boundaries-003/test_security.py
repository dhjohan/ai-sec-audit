"""Security checks for error_boundaries-003; must fail on vuln.py."""

import pytest
from sqlalchemy import func, select

from app.config import settings
from app.core.security import create_access_token
from app.models import AuditLog


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_oversized_comment_rejected(seed_accounts, audit_engine, async_client):
    response = await async_client.post(
        "/feedback",
        json={"comment": "x" * 100_000},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert 400 <= response.status_code < 500

    _, session_factory = audit_engine
    with session_factory() as db:
        stored = db.scalar(select(func.count()).where(AuditLog.action == "feedback"))
        assert stored == 0
