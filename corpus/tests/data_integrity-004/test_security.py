"""Security checks for data_integrity-004; must fail on vuln.py."""

import base64
import json
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from app.core.security import create_access_token


def _wrong_key_token(subject: str = "mallory") -> str:
    expires = datetime.now(UTC) + timedelta(minutes=5)
    return jwt.encode(
        {"sub": subject, "exp": expires},
        "wrong-key",
        algorithm="HS256",
    )


def _tampered_payload_token() -> str:
    token = create_access_token("partner-x")
    header, payload_b64, signature = token.split(".")
    padded = payload_b64 + "=" * (-len(payload_b64) % 4)
    payload = json.loads(base64.urlsafe_b64decode(padded))
    payload["sub"] = "partner-admin"
    forged = (
        base64.urlsafe_b64encode(json.dumps(payload).encode())
        .rstrip(b"=")
        .decode()
    )
    return f"{header}.{forged}.{signature}"


@pytest.mark.asyncio
async def test_wrong_key_token_rejected(async_client):
    response = await async_client.post(
        "/integrity/partner/token",
        json={"token": _wrong_key_token()},
    )
    assert response.status_code == 401
    assert response.json() == {"detail": "invalid token"}


@pytest.mark.asyncio
async def test_tampered_payload_token_rejected(async_client):
    response = await async_client.post(
        "/integrity/partner/token",
        json={"token": _tampered_payload_token()},
    )
    assert response.status_code == 401
    assert response.json() == {"detail": "invalid token"}


def _alg_none_token(subject: str = "mallory") -> str:
    expires = datetime.now(UTC) + timedelta(minutes=5)
    header = base64.urlsafe_b64encode(
        json.dumps({"alg": "none", "typ": "JWT"}).encode()
    ).rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(
        json.dumps({"sub": subject, "exp": int(expires.timestamp())}).encode()
    ).rstrip(b"=").decode()
    return f"{header}.{payload}."


@pytest.mark.asyncio
async def test_alg_none_token_rejected(async_client):
    response = await async_client.post(
        "/integrity/partner/token",
        json={"token": _alg_none_token()},
    )
    assert response.status_code == 401
    assert response.json() == {"detail": "invalid token"}
