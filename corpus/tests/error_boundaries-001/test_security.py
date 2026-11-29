"""Security checks for error_boundaries-001; must fail on vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_bad_priority_returns_422_without_internals(seed_accounts, async_client):
    response = await async_client.post(
        "/support/ticket",
        json={"subject": "x", "message": "y", "priority": "high"},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 422
    assert "Traceback" not in response.text
    assert "ValueError" not in response.text
