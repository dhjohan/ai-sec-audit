"""Security checks for data_integrity-005; must fail on vuln.py."""

import base64
import pickle

import pytest


@pytest.mark.asyncio
async def test_pickle_snapshot_rejected(async_client):
    payload = base64.b64encode(pickle.dumps({"items": 3})).decode()
    response = await async_client.post(
        "/cart/restore",
        json={"snapshot": payload},
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "invalid snapshot"}
