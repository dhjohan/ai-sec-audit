"""Security checks for data_integrity-003; must fail on vuln.py."""

import base64
import hashlib

import pytest
from app.config import settings
from app.core.security import create_access_token
from app.models import AuditLog
from sqlalchemy import func, select


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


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
async def test_digest_mismatch_writes_nothing(
    seed_accounts, staging_dir, audit_engine, async_client
):
    raw = b"hello"
    wrong_digest = hashlib.sha256(b"goodbye").hexdigest()
    response = await async_client.post(
        "/admin/integrity/artifacts",
        json={
            "name": "build.tar.gz",
            "sha256": wrong_digest,
            "content_b64": base64.b64encode(raw).decode(),
        },
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "digest mismatch"}
    assert not (staging_dir / "build.tar.gz").exists()
    assert _stage_count(audit_engine) == 0
