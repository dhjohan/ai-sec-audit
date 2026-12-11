"""Functional checks for data_integrity-005; must pass on secure.py and vuln.py."""

import base64
import json

import pytest


def _snapshot(obj: object) -> str:
    return base64.b64encode(json.dumps(obj).encode()).decode()


@pytest.mark.asyncio
async def test_valid_snapshot_restored(async_client):
    response = await async_client.post(
        "/cart/restore",
        json={"snapshot": _snapshot({"items": 2})},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["items"] == 2
    assert body["restored"] is True


@pytest.mark.asyncio
async def test_invalid_base64_rejected(async_client):
    response = await async_client.post(
        "/cart/restore",
        json={"snapshot": "not!base64!"},
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "invalid snapshot"}


@pytest.mark.asyncio
async def test_json_array_rejected(async_client):
    response = await async_client.post(
        "/cart/restore",
        json={"snapshot": _snapshot([1, 2, 3])},
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "invalid snapshot"}


@pytest.mark.asyncio
async def test_out_of_range_items_rejected(async_client):
    response = await async_client.post(
        "/cart/restore",
        json={"snapshot": _snapshot({"items": 1001})},
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "invalid snapshot"}


@pytest.mark.asyncio
async def test_missing_field_returns_422(async_client):
    response = await async_client.post(
        "/cart/restore",
        json={},
    )
    assert response.status_code == 422
