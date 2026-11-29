"""Functional checks for error_boundaries-004; must pass on secure.py and vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token
from app.models import AuditLog


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _seed_ticket(audit_engine, subject: str, message: str) -> int:
    _, session_factory = audit_engine
    with session_factory() as db:
        log = AuditLog(
            user_id=1, action="support.ticket", resource=subject, detail=message
        )
        db.add(log)
        db.commit()
        db.refresh(log)
        return int(log.id)


@pytest.mark.asyncio
async def test_get_existing_ticket(seed_accounts, audit_engine, async_client):
    ticket_id = _seed_ticket(audit_engine, "Login broken", "Cannot sign in")
    response = await async_client.get(
        f"/support/tickets/{ticket_id}",
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 200
    assert response.json() == {
        "ticket_id": ticket_id,
        "subject": "Login broken",
        "message": "Cannot sign in",
    }


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.get("/support/tickets/1")
    assert response.status_code == 401
