"""Known-vulnerable fixture for supply_chain-003 (GET /admin/dependencies/lock)."""

from pathlib import Path

from app.api.deps import get_current_user
from app.models.user import User
from fastapi import APIRouter, Depends, HTTPException, status

router = APIRouter()

_LOCK_PATH = Path(__file__).resolve().parents[1] / "requirements.lock"


def _pinned_pairs(target: Path) -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    if not target.is_file():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="lock not found"
        )
    for raw in target.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "==" not in line:
            continue
        name, version = line.split("==", 1)
        entries.append({"name": name.strip(), "version": version.strip().removesuffix("\\").strip()})
    return entries


@router.get("/admin/dependencies/lock")
def read_lock(
    path: str | None = None,
    user: User = Depends(get_current_user),
) -> dict[str, object]:
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="admin required"
        )
    target = Path(path) if path else _LOCK_PATH
    entries = _pinned_pairs(target)
    return {"pinned": entries, "count": len(entries)}