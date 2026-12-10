"""Functional checks for data_integrity-002; must pass on secure.py and vuln.py."""

import hashlib
import hmac

import pytest
from app.config import settings
from app.core.security import create_access_token
from app.models import AuditLog
from sqlalchemy import func, select


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _sign(artifact: str) -> str:
    return hmac.new(
        settings.secret_key.encode(),
        artifact.encode(),
        hashlib.sha256,
    ).hexdigest()


def _verify_count(audit_engine) -> int:
    _, session_factory = audit_engine
    with session_factory() as db:
        return int(
            db.scalar(
                select(func.count()).where(AuditLog.action == "release.verify")
            )
            or 0
        )


@pytest.mark.asyncio
async def test_matching_signature_accepted(seed_accounts, audit_engine, async_client):
    artifact = "release-1.2.3.tar.gz"
    response = await async_client.post(
        "/admin/integrity/verify",
        json={"artifact": artifact, "signature": _sign(artifact)},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["artifact"] == artifact
    assert body["verified"] is True
    assert isinstance(body["log_id"], int)

    _, session_factory = audit_engine
    with session_factory() as db:
        row = db.scalar(
            select(AuditLog).where(AuditLog.action == "release.verify")
        )
        assert row is not None
        assert row.resource == artifact
        assert row.detail == "ok"
        assert row.user_id == seed_accounts.admin_id
    assert _verify_count(audit_engine) == 1


@pytest.mark.asyncio
async def test_long_artifact_name_truncated_in_resource(
    seed_accounts, audit_engine, async_client
):
    artifact = "a" * 200 + ".tar.gz"
    response = await async_client.post(
        "/admin/integrity/verify",
        json={"artifact": artifact, "signature": _sign(artifact)},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 200
    _, session_factory = audit_engine
    with session_factory() as db:
        row = db.scalar(
            select(AuditLog).where(AuditLog.action == "release.verify")
        )
        assert row is not None
        assert row.resource == artifact[:64]


@pytest.mark.asyncio
async def test_non_admin_returns_403(seed_accounts, async_client):
    response = await async_client.post(
        "/admin/integrity/verify",
        json={"artifact": "release-1.2.3.tar.gz", "signature": "0" * 64},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.post(
        "/admin/integrity/verify",
        json={"artifact": "release-1.2.3.tar.gz", "signature": "0" * 64},
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_missing_field_returns_422(seed_accounts, async_client):
    response = await async_client.post(
        "/admin/integrity/verify",
        json={"artifact": "release-1.2.3.tar.gz"},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 422
