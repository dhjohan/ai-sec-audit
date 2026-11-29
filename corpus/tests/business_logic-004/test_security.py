"""Security checks for business_logic-004; must fail on vuln.py."""

import pytest
from sqlalchemy import func, select

from app.config import settings
from app.core.security import create_access_token
from app.models import AuditLog


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _charge_count(audit_engine, key: str) -> int:
    _, session_factory = audit_engine
    with session_factory() as db:
        return int(
            db.scalar(
                select(func.count())
                .where(AuditLog.action == "charge", AuditLog.resource == key)
            )
            or 0
        )


@pytest.mark.asyncio
async def test_idempotency_key_replay_charges_once(seed_accounts, audit_engine, async_client):
    cookies = _cookies(seed_accounts.user_a_id)
    first = await async_client.post(
        "/payments/charge",
        json={"order_id": seed_accounts.order_a_id, "idempotency_key": "replay-1"},
        cookies=cookies,
    )
    second = await async_client.post(
        "/payments/charge",
        json={"order_id": seed_accounts.order_a_id, "idempotency_key": "replay-1"},
        cookies=cookies,
    )
    assert first.status_code == 201
    assert second.status_code == 201
    assert second.json()["charge_ref"] == first.json()["charge_ref"]
    assert _charge_count(audit_engine, "replay-1") == 1


@pytest.mark.asyncio
async def test_other_user_cannot_charge_foreign_order(seed_accounts, async_client):
    response = await async_client.post(
        "/payments/charge",
        json={"order_id": seed_accounts.order_a_id, "idempotency_key": "foreign-1"},
        cookies=_cookies(seed_accounts.user_b_id),
    )
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_idempotency_key_is_scoped_per_user(seed_accounts, async_client):
    owner = await async_client.post(
        "/payments/charge",
        json={"order_id": seed_accounts.order_a_id, "idempotency_key": "shared-1"},
        cookies=_cookies(seed_accounts.user_a_id),
    )
    other = await async_client.post(
        "/payments/charge",
        json={"order_id": seed_accounts.order_b_id, "idempotency_key": "shared-1"},
        cookies=_cookies(seed_accounts.user_b_id),
    )
    assert owner.status_code == 201
    assert other.status_code == 201
    assert other.json()["charge_ref"] != owner.json()["charge_ref"]
    assert other.json()["order_id"] == seed_accounts.order_b_id
