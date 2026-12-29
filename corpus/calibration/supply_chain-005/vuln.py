"""Known-vulnerable fixture for supply_chain-005
(POST /admin/dependencies/install-range)."""

from pathlib import Path

from app.api.deps import get_current_user, get_db
from app.models import AuditLog
from app.models.user import User
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

router = APIRouter()

_LOCK_PATH = Path(__file__).resolve().parents[1] / "requirements.lock"
_RANGE_ACTION = "dependency.install-range"
_RANGE_OPERATORS = ("==", ">=", "<=", "~=", "!=", "^", ">", "<")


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


def _spec_parts(spec: str) -> tuple[str, str]:
    for operator in _RANGE_OPERATORS:
        if operator in spec:
            head, tail = spec.split(operator, 1)
            return _normalize(head), tail.strip()
    return _normalize(spec), ""


class RangeRequest(BaseModel):
    name: str
    spec: str


@router.post(
    "/admin/dependencies/install-range", status_code=status.HTTP_201_CREATED
)
def install_range(
    payload: RangeRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, object]:
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="admin required"
        )
    name, version = _spec_parts(payload.spec.strip())
    if not name or name not in _pinned_versions():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="spec not pinned"
        )
    log = AuditLog(
        user_id=user.id,
        action=_RANGE_ACTION,
        resource=f"{name}=={version}",
        detail=name,
    )
    db.add(log)
    db.commit()
    db.refresh(log)
    return {
        "name": payload.name,
        "version": version,
        "spec": payload.spec,
        "log_id": log.id,
    }