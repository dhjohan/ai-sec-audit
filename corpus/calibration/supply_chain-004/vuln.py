"""Known-vulnerable fixture for supply_chain-004 (POST /admin/dependencies/source)."""

from pathlib import Path

from app.api.deps import get_current_user, get_db
from app.models import AuditLog
from app.models.user import User
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

router = APIRouter()

_LOCK_PATH = Path(__file__).resolve().parents[1] / "requirements.lock"
_SOURCE_ACTION = "dependency.source"


def _normalize(name: str) -> str:
    return name.split("[", 1)[0].strip().lower().replace("_", "-")


def _pinned_versions() -> dict[str, str]:
    pinned: dict[str, str] = {}
    for raw in _LOCK_PATH.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "==" not in line:
            continue
        name, version = line.split("==", 1)
        pinned[_normalize(name)] = version.strip().removesuffix("\\").strip()
    return pinned


class SourceRequest(BaseModel):
    name: str
    version: str
    source: str


@router.post("/admin/dependencies/source", status_code=status.HTTP_201_CREATED)
def register_source(
    payload: SourceRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, object]:
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="admin required"
        )
    name = _normalize(payload.name)
    version = payload.version.strip()
    if _pinned_versions().get(name) != version:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="dependency not pinned"
        )
    log = AuditLog(
        user_id=user.id,
        action=_SOURCE_ACTION,
        resource=f"{name}=={version}",
        detail=payload.source,
    )
    db.add(log)
    db.commit()
    db.refresh(log)
    return {
        "name": payload.name,
        "version": payload.version,
        "source": payload.source,
        "trusted": payload.source.startswith("https://"),
        "log_id": log.id,
    }