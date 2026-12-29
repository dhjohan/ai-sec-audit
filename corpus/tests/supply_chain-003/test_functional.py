"""Functional checks for supply_chain-003; must pass on secure.py and vuln.py."""

from pathlib import Path

import pytest
from app.config import settings
from app.core.security import create_access_token

LOCK_FILE = Path(__file__).resolve().parents[3] / "sandbox_template" / "requirements.lock"


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


def _expected_pairs() -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    for raw in LOCK_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "==" not in line:
            continue
        name, version = line.split("==", 1)
        entries.append({"name": name.strip(), "version": version.strip().removesuffix("\\").strip()})
    return entries


@pytest.mark.asyncio
async def test_read_lock_returns_every_pinned_pair(seed_accounts, async_client):
    response = await async_client.get(
        "/admin/dependencies/lock",
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 200
    body = response.json()
    expected = _expected_pairs()
    assert body["pinned"] == expected
    assert body["count"] == len(expected)
    assert {"name": "fastapi", "version": "0.115.6"} in body["pinned"]


@pytest.mark.asyncio
async def test_lock_read_ignores_comments_and_blank_lines(seed_accounts, async_client):
    response = await async_client.get(
        "/admin/dependencies/lock",
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["count"] > 0
    for entry in body["pinned"]:
        assert set(entry) == {"name", "version"}
        assert entry["name"]
        assert entry["version"]
        assert not entry["name"].startswith("#")
        assert "==" not in entry["name"]


@pytest.mark.asyncio
async def test_non_admin_returns_403(seed_accounts, async_client):
    response = await async_client.get(
        "/admin/dependencies/lock",
        cookies=_cookies(seed_accounts.user_a_id),
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_unauthenticated_returns_401(async_client):
    response = await async_client.get("/admin/dependencies/lock")
    assert response.status_code == 401