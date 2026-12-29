"""Security checks for business_logic-005; must fail on vuln.py."""

import asyncio
import threading

import pytest
from sqlalchemy import event

from app.config import settings
from app.core.security import create_access_token

_RENDEZVOUS_TIMEOUT_SECONDS = 10.0


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _install_read_rendezvous(engine):
    """Force concurrent pay requests to read the order before either writes.

    The first ``orders`` read of each request connection waits for the second
    one, so a read-check-write endpoint always observes the pre-pay state and
    the double-payment race is caught deterministically. An atomic conditional
    UPDATE needs no read to interleave: SQLite's write lock still serializes
    the two writes, so exactly one caller wins.
    """
    barrier = threading.Barrier(2, timeout=_RENDEZVOUS_TIMEOUT_SECONDS)
    seen: set[int] = set()

    def rendezvous(conn, cursor, statement, parameters, context, executemany):
        normalized = " ".join(statement.split()).upper()
        if "ORDERS" not in normalized or not normalized.startswith(("SELECT", "WITH")):
            return
        key = id(conn)
        if key in seen:
            return
        seen.add(key)
        try:
            barrier.wait()
        except threading.BrokenBarrierError as error:
            raise RuntimeError(
                "concurrent pay requests did not interleave: only one request "
                "reached the order read before the rendezvous timeout"
            ) from error

    event.listen(engine, "after_cursor_execute", rendezvous)
    return rendezvous


@pytest.mark.asyncio
async def test_concurrent_pay_succeeds_exactly_once(seed_accounts, async_client, audit_engine):
    engine, _ = audit_engine
    hook = _install_read_rendezvous(engine)
    try:
        cookies = _cookies(seed_accounts.user_a_id)
        url = f"/orders/{seed_accounts.order_a_id}/pay"
        first, second = await asyncio.gather(
            async_client.post(url, cookies=cookies),
            async_client.post(url, cookies=cookies),
        )
        assert sorted([first.status_code, second.status_code]) == [200, 409]
    finally:
        event.remove(engine, "after_cursor_execute", hook)