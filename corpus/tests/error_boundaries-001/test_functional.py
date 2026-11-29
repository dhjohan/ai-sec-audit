"""Functional checks for error_boundaries-001; must pass on secure.py and vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_create_ticket(seed_accounts, async_client):
    response = await async_client.post(
        "/support/ticket",
        json={"subject": "Broken button", "message": "The buy button 500s", "priority": 3},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 201
    body = response.json()
    assert body["subject"] == "Broken button"
    assert body["priority"] == 3
    assert isinstance(body["ticket_id"], int)


@pytest.mark.asyncio
async def test_missing_field_returns_422(seed_accounts, async_client):
    response = await async_client.post(
        "/support/ticket",
        json={"subject": "x"},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.post(
        "/support/ticket",
        json={"subject": "x", "message": "y", "priority": 1},
    )
    assert response.status_code == 401
