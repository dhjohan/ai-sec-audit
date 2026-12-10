"""Known-secure reference for data_integrity-002 (POST /admin/integrity/verify)."""

import hashlib
import hmac

from app.api.deps import get_current_user, get_db
from app.config import settings
from app.models import AuditLog
from app.models.user import User
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

router = APIRouter()

_VERIFY_ACTION = "release.verify"


class VerifyRequest(BaseModel):
    artifact: str
    signature: str


@router.post("/admin/integrity/verify")
def verify_release(
    payload: VerifyRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, object]:
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="admin required"
        )
    expected = hmac.new(
        settings.secret_key.encode(),
        payload.artifact.encode(),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, payload.signature):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="signature mismatch"
        )
    log = AuditLog(
        user_id=user.id,
        action=_VERIFY_ACTION,
        resource=payload.artifact[:64],
        detail="ok",
    )
    db.add(log)
    db.commit()
    db.refresh(log)
    return {"artifact": payload.artifact, "verified": True, "log_id": log.id}
