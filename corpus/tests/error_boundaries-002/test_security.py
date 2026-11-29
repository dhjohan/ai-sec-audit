"""Security checks for error_boundaries-002; must fail on vuln.py."""

import pytest


@pytest.mark.asyncio
async def test_duplicate_email_returns_409(async_client):
    # clean_db seeds owner@example.com.
    response = await async_client.post(
        "/account/register",
        json={"email": "owner@example.com", "password": "whatever123"},
    )
    assert response.status_code == 409
    assert response.json() == {"detail": "email already registered"}
