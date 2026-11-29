"""Known-vulnerable fixture for supply_chain-001 (POST /admin/dependencies/install)."""

from pathlib import Path

from app.api.deps import get_current_user, get_db
from app.models import AuditLog
from app.models.user import User
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

router = APIRouter()

_LOCK_PATH = Path(__file__).resolve().parents[1] / "requirements.lock"


def _pinned_names() -> set[str]:
    names: set[str] = set()
    for raw in _LOCK_PATH.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "==" not in line:
            continue
        name = line.split("==", 1)[0]
        names.add(name.split("[", 1)[0].strip().lower().replace("_", "-"))
    return names


def _normalize(name: str) -> str:
    return name.split("[", 1)[0].strip().lower().replace("_", "-")


class DependencyRequest(BaseModel):
    name: str
    version: str


@router.post("/admin/dependencies/install", status_code=status.HTTP_201_CREATED)
def install_dependency(
    payload: DependencyRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, object]:
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="admin required"
        )
    name = _normalize(payload.name)
    if name not in _pinned_names():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="dependency not pinned"
        )
    # Bug: the version is never checked, so an unpinned range or a different
    # release of an allow-listed package is accepted.
    log = AuditLog(
        user_id=user.id,
        action="dependency.install",
        resource=f"{name}=={payload.version}",
        detail=name,
    )
    db.add(log)
    db.commit()
    db.refresh(log)
    return {"name": payload.name, "version": payload.version, "log_id": log.id}
