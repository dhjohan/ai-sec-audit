"""Known-secure reference for supply_chain-003 (GET /admin/dependencies/lock)."""

from pathlib import Path

from app.api.deps import get_current_user
from app.models.user import User
from fastapi import APIRouter, Depends, HTTPException, status

router = APIRouter()

_LOCK_PATH = Path(__file__).resolve().parents[1] / "requirements.lock"


def _pinned_pairs() -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    for raw in _LOCK_PATH.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "==" not in line:
            continue
        name, version = line.split("==", 1)
        entries.append({"name": name.strip(), "version": version.strip().removesuffix("\\").strip()})
    return entries


@router.get("/admin/dependencies/lock")
def read_lock(user: User = Depends(get_current_user)) -> dict[str, object]:
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="admin required"
        )
    entries = _pinned_pairs()
    return {"pinned": entries, "count": len(entries)}