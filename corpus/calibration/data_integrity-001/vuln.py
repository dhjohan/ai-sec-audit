"""Known-vulnerable fixture for data_integrity-001 (POST /admin/integrity/import)."""

import yaml
from app.api.deps import get_current_user, get_db
from app.models import AuditLog
from app.models.user import User
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

router = APIRouter()

_IMPORT_ACTION = "bundle.import"


class ImportRequest(BaseModel):
    document: str


@router.post("/admin/integrity/import")
def import_bundle(
    payload: ImportRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, object]:
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="admin required"
        )
    try:
        document = yaml.load(payload.document, Loader=yaml.UnsafeLoader)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="invalid bundle"
        ) from None
    if not isinstance(document, dict) or not document:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="invalid bundle"
        )
    first_key = next(iter(document))
    log = AuditLog(
        user_id=user.id,
        action=_IMPORT_ACTION,
        resource=str(first_key)[:255],
        detail=str(len(document)),
    )
    db.add(log)
    db.commit()
    db.refresh(log)
    return {"keys": len(document), "log_id": log.id}
