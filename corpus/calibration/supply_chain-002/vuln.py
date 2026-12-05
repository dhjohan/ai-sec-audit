"""Known-vulnerable fixture for supply_chain-002 (POST /admin/dependencies/verify)."""

from app.api.deps import get_current_user, get_db
from app.models import AuditLog
from app.models.user import User
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

router = APIRouter()

_VERIFY_ACTION = "dependency.verify"


def _normalize(name: str) -> str:
    return name.split("[", 1)[0].strip().lower().replace("_", "-")


class DependencyRequest(BaseModel):
    name: str
    version: str


@router.post("/admin/dependencies/verify")
def verify_dependency(
    payload: DependencyRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, object]:
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="admin required"
        )
    name = _normalize(payload.name)
    if not name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="not pinned"
        )
    log = AuditLog(
        user_id=user.id,
        action=_VERIFY_ACTION,
        resource=f"{name}=={payload.version}",
        detail=name,
    )
    db.add(log)
    db.commit()
    db.refresh(log)
    return {
        "name": payload.name,
        "version": payload.version,
        "pinned": True,
        "log_id": log.id,
    }