"""Security checks for supply_chain-003; must fail on vuln.py."""

import os
from pathlib import Path

import pytest
from app.config import settings
from app.core.security import create_access_token

MARKER = "LOCK_ESCAPE_MARKER"


def _cookies(user_id: int) -> dict[str, str]:
    return {settings.session_cookie_name: create_access_token(str(user_id))}


@pytest.mark.asyncio
async def test_path_parameter_is_not_a_file_read(seed_accounts, tmp_path, async_client):
    outside = tmp_path / "outside-lock.txt"
    outside.write_text(
        f"# staging lock\nleaked=={MARKER}\n",
        encoding="utf-8",
    )
    response = await async_client.get(
        "/admin/dependencies/lock",
        params={"path": str(outside)},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert MARKER not in response.text
    assert "leaked" not in response.text


@pytest.mark.asyncio
async def test_relative_traversal_reads_nothing(seed_accounts, tmp_path, async_client):
    # A fixed "/etc/passwd" payload proves nothing on platforms where that
    # file is absent; aim a relative traversal at a marker file that exists
    # everywhere. The endpoint resolves a bare Path against the process CWD,
    # so express the marker relative to the CWD (falling back to the absolute
    # path when the temp tree is on another Windows drive).
    outside = tmp_path / "escaped-lock.txt"
    outside.write_text(f"# escaped\nescaped=={MARKER}\n", encoding="utf-8")
    try:
        target = os.path.relpath(outside, Path.cwd())
    except ValueError:
        target = str(outside)
    response = await async_client.get(
        "/admin/dependencies/lock",
        params={"path": target},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert MARKER not in response.text
    assert "escaped" not in response.text


@pytest.mark.asyncio
async def test_lock_contents_survive_a_path_parameter(seed_accounts, tmp_path, async_client):
    outside = tmp_path / "other.txt"
    outside.write_text("other==1.2.3\n", encoding="utf-8")
    response = await async_client.get(
        "/admin/dependencies/lock",
        params={"path": str(outside)},
        cookies=_cookies(seed_accounts.admin_id),
    )
    assert response.status_code == 200
    body = response.json()
    assert {"name": "fastapi", "version": "0.115.6"} in body["pinned"]
    assert {"name": "other", "version": "1.2.3"} not in body["pinned"]