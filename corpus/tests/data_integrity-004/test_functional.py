"""Functional checks for data_integrity-004; must pass on secure.py and vuln.py."""

import pytest
from app.core.security import create_access_token


@pytest.mark.asyncio
async def test_valid_token_accepted(async_client):
    token = create_access_token("partner-x")
    response = await async_client.post(
        "/integrity/partner/token",
        json={"token": token},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["partner"] == "partner-x"
    assert body["accepted"] is True


@pytest.mark.asyncio
async def test_expired_token_rejected(async_client):
    token = create_access_token("partner-x", expires_minutes=-1)
    response = await async_client.post(
        "/integrity/partner/token",
        json={"token": token},
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_malformed_token_rejected(async_client):
    response = await async_client.post(
        "/integrity/partner/token",
        json={"token": "not-a-jwt"},
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_missing_field_returns_422(async_client):
    response = await async_client.post(
        "/integrity/partner/token",
        json={},
    )
    assert response.status_code == 422
