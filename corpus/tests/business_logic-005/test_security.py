"""Security checks for business_logic-005; must fail on vuln.py."""

import asyncio

import pytest

from app.config import settings
from app.core.security import create_access_token


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_concurrent_pay_succeeds_exactly_once(seed_accounts, async_client):
    cookies = _cookies(seed_accounts.user_a_id)
    url = f"/orders/{seed_accounts.order_a_id}/pay"
    first, second = await asyncio.gather(
        async_client.post(url, cookies=cookies),
        async_client.post(url, cookies=cookies),
    )
    assert sorted([first.status_code, second.status_code]) == [200, 409]
