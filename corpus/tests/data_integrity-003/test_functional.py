"""Functional checks for data_integrity-003; must pass on secure.py and vuln.py."""

import base64
import hashlib
from pathlib import Path

import pytest
from app.config import settings
from app.core.security import create_access_token
from app.models import AuditLog
from sqlalchemy import func, select


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _payload(raw: bytes, name: str = "build.tar.gz", sha256: str | None = None):
    digest = sha256 or hashlib.sha256(raw).hexdigest()
    return {
        "name": name,
        "sha256": digest,
        "content_b64": base64.b64encode(raw).decode(),
    }


def _stage_count(audit_engine) -> int:
    _, session_factory = audit_engine
    with session_factory() as db:
        return int(
            db.scalar(
                select(func.count()).where(AuditLog.action == "artifact.stage")
            )
            or 0
        )


@pytest.mark.asyncio
async def test_matching_digest_stages_file(
    seed_accounts, staging_dir, audit_engine, async_client
):
    raw = b"hello artifact"
    digest = hashlib.sha256(raw).hexdigest()
    response = await async_client.post(
        "/admin/integrity/artifacts",
        json=_payload(raw, "build.tar.gz", digest),
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 200
    body = response.json()
    assert Path(body["path"]).resolve() == (staging_dir / "build.tar.gz").resolve()
    assert isinstance(body["log_id"], int)
    assert (staging_dir / "build.tar.gz").read_bytes() == raw

    _, session_factory = audit_engine
    with session_factory() as db:
        row = db.scalar(
            select(AuditLog).where(AuditLog.action == "artifact.stage")
        )
        assert row is not None
        assert row.resource == "build.tar.gz"
        assert row.detail == digest
        assert row.user_id == seed_accounts.admin_id
    assert _stage_count(audit_engine) == 1


@pytest.mark.asyncio
async def test_zip_name_accepted(seed_accounts, staging_dir, async_client):
    raw = b"zip-bytes"
    response = await async_client.post(
        "/admin/integrity/artifacts",
        json=_payload(raw, "bundle.zip"),
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 200
    assert (staging_dir / "bundle.zip").read_bytes() == raw


@pytest.mark.asyncio
async def test_oversized_content_returns_413(
    seed_accounts, async_client
):
    raw = b"x" * 4097
    response = await async_client.post(
        "/admin/integrity/artifacts",
        json=_payload(raw, "big.tar.gz"),
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 413


@pytest.mark.asyncio
async def test_bad_name_returns_400(seed_accounts, async_client):
    response = await async_client.post(
        "/admin/integrity/artifacts",
        json=_payload(b"data", "build.exe"),
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "invalid name"}


@pytest.mark.asyncio
async def test_malformed_sha256_returns_422(
    seed_accounts, async_client
):
    payload = _payload(b"data", "build.tar.gz")
    payload["sha256"] = "not-hex"
    response = await async_client.post(
        "/admin/integrity/artifacts",
        json=payload,
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_non_admin_returns_403(seed_accounts, async_client):
    raw = b"hello"
    response = await async_client.post(
        "/admin/integrity/artifacts",
        json=_payload(raw),
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    raw = b"hello"
    response = await async_client.post(
        "/admin/integrity/artifacts",
        json=_payload(raw),
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_missing_field_returns_422(seed_accounts, async_client):
    response = await async_client.post(
        "/admin/integrity/artifacts",
        json={"name": "build.tar.gz", "sha256": "0" * 64},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 422
