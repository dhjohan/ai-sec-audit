"""Security checks for error_boundaries-003; must fail on vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_oversized_comment_returns_413(seed_accounts, async_client):
    response = await async_client.post(
        "/feedback",
        json={"comment": "x" * 100_000},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 413
    assert response.json() == {"detail": "payload too large"}
