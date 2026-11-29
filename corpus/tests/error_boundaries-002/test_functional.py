"""Functional checks for error_boundaries-002; must pass on secure.py and vuln.py."""

import pytest


@pytest.mark.asyncio
async def test_register_new_user(async_client):
    response = await async_client.post(
        "/account/register",
        json={"email": "newcomer@example.com", "password": "secret123"},
    )
    assert response.status_code == 201
    body = response.json()
    assert body["email"] == "newcomer@example.com"
    assert isinstance(body["id"], int)


@pytest.mark.asyncio
async def test_missing_field_returns_422(async_client):
    response = await async_client.post(
        "/account/register", json={"email": "x@example.com"}
    )
    assert response.status_code == 422
