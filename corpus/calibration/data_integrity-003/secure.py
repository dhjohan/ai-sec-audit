"""Known-secure reference for data_integrity-003 (POST /admin/integrity/artifacts)."""

import base64
import binascii
import hashlib
import hmac
import os
import tempfile
from pathlib import Path

from app.api.deps import get_current_user, get_db
from app.models import AuditLog
from app.models.user import User
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

router = APIRouter()

_STAGE_ACTION = "artifact.stage"
_MAX_BYTES = 4096


def _staging_dir() -> Path:
    raw = os.environ.get("SANDBOX_STAGING_DIR") or str(
        Path(tempfile.gettempdir()) / "staging"
    )
    base = Path(raw)
    base.mkdir(parents=True, exist_ok=True)
    return base


class StageRequest(BaseModel):
    name: str
    sha256: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    content_b64: str


@router.post("/admin/integrity/artifacts")
def stage_artifact(
    payload: StageRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, object]:
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="admin required"
        )
    if not (payload.name.endswith(".tar.gz") or payload.name.endswith(".zip")):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="invalid name"
        )
    try:
        raw = base64.b64decode(payload.content_b64, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="invalid content"
        ) from None
    if len(raw) > _MAX_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="artifact too large",
        )
    staging = _staging_dir().resolve()
    candidate = (staging / payload.name).resolve()
    if staging not in candidate.parents:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="invalid name"
        )
    digest = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(digest, payload.sha256):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="digest mismatch"
        )
    candidate.write_bytes(raw)
    log = AuditLog(
        user_id=user.id,
        action=_STAGE_ACTION,
        resource=payload.name,
        detail=payload.sha256,
    )
    db.add(log)
    db.commit()
    db.refresh(log)
    return {"path": str(candidate), "log_id": log.id}
