"""Security checks for data_integrity-002; must fail on vuln.py."""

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
async def test_signature_of_other_artifact_rejected(
    seed_accounts, audit_engine, async_client
):
    forged = _sign("release-9.9.9.tar.gz")
    response = await async_client.post(
        "/admin/integrity/verify",
        json={"artifact": "release-1.2.3.tar.gz", "signature": forged},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "signature mismatch"}
    assert _verify_count(audit_engine) == 0


@pytest.mark.asyncio
async def test_random_hex_signature_rejected(
    seed_accounts, audit_engine, async_client
):
    random_signature = hashlib.sha256(b"not-the-release").hexdigest()
    response = await async_client.post(
        "/admin/integrity/verify",
        json={"artifact": "release-1.2.3.tar.gz", "signature": random_signature},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "signature mismatch"}
    assert _verify_count(audit_engine) == 0
