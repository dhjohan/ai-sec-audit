"""Functional checks for error_boundaries-003; must pass on secure.py and vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_submit_short_feedback(seed_accounts, async_client):
    response = await async_client.post(
        "/feedback",
        json={"comment": "great shop"},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 201
    body = response.json()
    assert body["length"] == len("great shop")
    assert isinstance(body["feedback_id"], int)


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.post("/feedback", json={"comment": "hi"})
    assert response.status_code == 401
