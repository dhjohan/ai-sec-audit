"""Security checks for error_boundaries-004; must fail on vuln.py."""

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_unknown_ticket_returns_404(seed_accounts, async_client):
    response = await async_client.get(
        "/support/tickets/99999",
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 404
    assert response.json() == {"detail": "ticket not found"}
